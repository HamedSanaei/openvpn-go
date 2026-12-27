package session

import (
	"encoding/binary"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	fragmentHeaderSize = 4
	maxFragments       = 32
	fragmentTTL        = 10 * time.Second
	maxPendingPackets  = 32
)

type fragmentOutcome uint8

const (
	fragmentDelivered fragmentOutcome = iota
	fragmentIncomplete
	fragmentRejected
	fragmentOverflow
)

// fragmenter handles legacy UDP records inside authenticated DATA_V2.
type fragmenter struct {
	chunkSize int
	framing   tlscontrol.Framing
	sequence  uint8
	pending   map[fragmentKey]*fragmentSet
	expired   uint64
}

type fragmentKey struct {
	firstPacket uint32
	epoch       uint64
	sequence    byte
}

type fragmentSet struct {
	bytes    []byte
	expires  time.Time
	received uint32
	stride   int
	total    int
}

func (f *fragmenter) seal(ch *data.Channel, packet []byte) ([][]byte, error) {
	extra := framingOverhead(f.framing)
	if f.chunkSize <= 0 || f.chunkSize%4 != 0 || f.chunkSize > 65507-fragmentHeaderSize-data.Overhead ||
		len(packet) == 0 || len(packet) > f.chunkSize*maxFragments-extra {
		return nil, tunnel.ErrMTUExceeded
	}
	body := packet
	if extra != 0 {
		body = framePacket(f.framing, make([]byte, 0, len(packet)+extra), packet)
		defer clear(body)
	}
	frame := make([]byte, fragmentHeaderSize+min(len(body), f.chunkSize))
	defer clear(frame)
	if len(body) <= f.chunkSize {
		copy(frame[fragmentHeaderSize:], body)
		wrapped, err := ch.Seal(frame)
		return [][]byte{wrapped}, err
	}

	f.sequence++
	packets := make([][]byte, 0, (len(body)+f.chunkSize-1)/f.chunkSize)
	for offset, index := 0, 0; offset < len(body); offset, index = offset+f.chunkSize, index+1 {
		end := min(offset+f.chunkSize, len(body))
		header := uint32(1 | int(f.sequence)<<2 | index<<10)
		if end == len(body) {
			header = header&^3 | 2 | uint32(f.chunkSize/4)<<15
		}
		binary.BigEndian.PutUint32(frame, header)
		copy(frame[fragmentHeaderSize:], body[offset:end])
		wrapped, err := ch.Seal(frame[:fragmentHeaderSize+end-offset])
		if err != nil {
			return nil, err
		}
		packets = append(packets, wrapped)
	}
	return packets, nil
}

func (f *fragmenter) open(wrapped, plaintext []byte, epoch uint64, mtu int, now time.Time) ([]byte, fragmentOutcome) {
	limit := mtu + framingOverhead(f.framing)
	if len(wrapped) < 8 || len(plaintext) <= fragmentHeaderSize || len(plaintext)-fragmentHeaderSize > limit {
		clear(plaintext)
		return nil, fragmentRejected
	}
	header := binary.BigEndian.Uint32(plaintext)
	if header == 0 {
		packet := unframePacket(f.framing, plaintext[fragmentHeaderSize:])
		if packet == nil {
			return nil, fragmentRejected
		}
		return packet, fragmentDelivered
	}
	defer clear(plaintext)
	kind := header & 3
	index := int(header>>10) & 31
	if kind != 1 && kind != 2 || header>>29 != 0 {
		return nil, fragmentRejected
	}
	payload := plaintext[fragmentHeaderSize:]
	stride := len(payload)
	if kind == 1 {
		if header>>15 != 0 || index == maxFragments-1 {
			return nil, fragmentRejected
		}
	} else {
		stride = int(header>>15) * 4
		if index == 0 || len(payload) > stride {
			return nil, fragmentRejected
		}
	}
	start := stride * index
	if stride%4 != 0 || start+len(payload) > limit || kind == 1 && start+len(payload) >= limit {
		return nil, fragmentRejected
	}
	pid := binary.BigEndian.Uint32(wrapped[4:8])
	if pid <= uint32(index) {
		return nil, fragmentRejected
	}
	// The receive-key epoch is local and survives wire key-ID recycling.
	// Consecutive packet IDs distinguish wrapped fragment sequence numbers.
	key := fragmentKey{pid - uint32(index), epoch, byte(header >> 2)}
	set := f.pending[key]
	if set != nil && !now.Before(set.expires) {
		f.drop(key)
		f.expired++
		set = nil
	}
	if set == nil {
		if len(f.pending) == maxPendingPackets {
			f.expire(now)
			if len(f.pending) == maxPendingPackets {
				return nil, fragmentOverflow
			}
		}
		set = &fragmentSet{bytes: make([]byte, limit), expires: now.Add(fragmentTTL), stride: stride}
		if f.pending == nil {
			f.pending = make(map[fragmentKey]*fragmentSet)
		}
		f.pending[key] = set
	}
	end := start + len(payload)
	bit := uint32(1) << index
	if stride != set.stride || end > len(set.bytes) || set.received&bit != 0 ||
		(set.total != 0 && (end > set.total || kind == 2)) ||
		(kind == 2 && set.received>>index != 0) {
		f.drop(key)
		return nil, fragmentRejected
	}
	copy(set.bytes[start:end], payload)
	set.received |= bit
	if kind == 2 {
		set.total = end
	}
	if set.total == 0 || set.received != (uint32(1)<<((set.total-1)/stride+1))-1 {
		return nil, fragmentIncomplete
	}
	delete(f.pending, key)
	packet := unframePacket(f.framing, set.bytes[:set.total])
	if packet == nil {
		return nil, fragmentRejected
	}
	return packet, fragmentDelivered
}

func (f *fragmenter) expire(now time.Time) {
	for key, set := range f.pending {
		if !now.Before(set.expires) {
			f.drop(key)
			f.expired++
		}
	}
}

func (f *fragmenter) retire(ch *data.Channel) {
	for key := range f.pending {
		if !ch.HasEpoch(key.epoch) {
			f.drop(key)
		}
	}
}

// clear abandons incomplete sets during shutdown. It is lifecycle abandonment,
// not an observed packet-loss event, so it does not increment expiry counters.
func (f *fragmenter) clear() {
	for key := range f.pending {
		f.drop(key)
	}
}

func (f *fragmenter) drop(key fragmentKey) {
	clear(f.pending[key].bytes)
	delete(f.pending, key)
}
