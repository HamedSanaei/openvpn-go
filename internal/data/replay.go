package data

import "time"

const (
	replaySize = 64
	replayAge  = 15 * time.Second
)

// ReplayPolicy bounds reordering of authenticated UDP data. Zero fields
// independently select the defaults. Replay protection is always enabled.
type ReplayPolicy struct {
	// Packets is the exclusive limit on the distance below the highest
	// authenticated ID. Valid values are 1..64, default 64.
	Packets int
	// MaxAge limits the time since the first higher authenticated ID.
	// Valid values are whole seconds from 1 to 15, default 15 seconds.
	MaxAge time.Duration
}

func ValidReplayPolicy(p ReplayPolicy) bool {
	return p.Packets >= 0 && p.Packets <= replaySize &&
		p.MaxAge >= 0 && p.MaxAge <= replayAge && p.MaxAge%time.Second == 0
}

func (p ReplayPolicy) resolved(udp bool) ReplayPolicy {
	if !udp {
		// A window of one permits only strictly increasing IDs.
		p.Packets = 1
	} else if p.Packets == 0 {
		p.Packets = replaySize
	}
	if p.MaxAge == 0 {
		p.MaxAge = replayAge
	}
	return p
}

// Each receive generation has its own bitmap and fixed-size deadline ring.
// The channel's immutable policy may narrow the usable part of the ring.
type replay struct {
	high uint32
	seen uint64
	gaps [replaySize]time.Time
}

func (r *replay) admissible(id uint32, policy ReplayPolicy, now time.Time) bool {
	if id == 0 {
		return false
	}
	if id > r.high {
		return true
	}
	distance := r.high - id
	return distance < uint32(policy.Packets) && r.seen&(uint64(1)<<distance) == 0 &&
		!now.After(r.gaps[id%replaySize])
}

// commit is called only after successful AEAD authentication.
func (r *replay) commit(id uint32, policy ReplayPolicy, now time.Time) {
	if id <= r.high {
		r.seen |= uint64(1) << (r.high - id)
		return
	}
	if jump := id - r.high; jump > 1 && policy.Packets > 1 {
		start := id - min(jump-1, uint32(policy.Packets-1))
		deadline := now.Add(policy.MaxAge)
		for hole := start; hole < id; hole++ {
			r.gaps[hole%replaySize] = deadline
		}
	}
	r.seen = 1 | r.seen<<(id-r.high)
	r.high = id
}
