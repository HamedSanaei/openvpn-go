package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/observability"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
)

const (
	DefaultDataQueueSize = 32
	MaxDataQueueSize     = 128
)

// DropStats counts bounded transport and control-lane discard reasons.
type DropStats struct {
	ControlLaneOverflow  uint64
	TransportShortBuffer uint64
	TransportOversize    uint64
	TransportEmpty       uint64
	MalformedHeader      uint64
	UnexpectedDataFormat uint64
}

type muxDropCounters struct {
	controlLaneOverflow  atomic.Uint64
	transportShortBuffer atomic.Uint64
	transportOversize    atomic.Uint64
	transportEmpty       atomic.Uint64
	malformedHeader      atomic.Uint64
	unexpectedDataFormat atomic.Uint64
}

func (c *muxDropCounters) snapshot() DropStats {
	return DropStats{
		ControlLaneOverflow: c.controlLaneOverflow.Load(), TransportShortBuffer: c.transportShortBuffer.Load(),
		TransportOversize: c.transportOversize.Load(), TransportEmpty: c.transportEmpty.Load(),
		MalformedHeader: c.malformedHeader.Load(), UnexpectedDataFormat: c.unexpectedDataFormat.Load(),
	}
}

// Mux separates data datagrams from reliable control traffic. The connection
// has a single reader and all writers share the same cancellable send gate.
type Mux struct {
	raw        transport.PacketConn
	protection *frameProtection
	limit      int
	chunkSize  int
	udp        bool
	dataV1     bool

	ctx       context.Context
	cancel    context.CancelFunc
	done      chan struct{}
	send      chan struct{}
	data      chan []byte
	dataQueue observability.Queue
	drops     muxDropCounters
	resets    chan Reset

	mu             sync.Mutex
	lanes          [8]*lane
	local          wire.SessionID
	peer           wire.SessionID
	expect         uint8
	txKey          uint8
	ackLane        *lane // Previous UDP lane can finish ACKs until the next reset is received.
	readErr        error
	server         bool
	serverProt     ServerProtection
	initial        chan *Stream
	serverAccepted bool
	serverStream   *Stream
}

// ServerPrebound carries state already verified by a stateless UDP cookie
// exchange so lane 0 starts bound without an extra reset round-trip.
type ServerPrebound struct {
	Protection     Protection
	Local          wire.SessionID
	Peer           wire.SessionID
	InitialCounter uint32
	InitialTime    uint32
	FirstPacket    []byte
}

type Reset struct {
	KeyID uint8
	raw   []byte
}

// ControlChunkSize validates the outbound control frame budget.
func (p Protection) ControlChunkSize(limit int) (int, error) {
	c := newCodec(p, 0)
	frameLimit, header := min(limit, 1250), c.overhead()+maxControlHeader
	if frameLimit <= header || len(p.wrapped) > frameLimit-header {
		return 0, ErrProtection
	}
	return frameLimit - header, nil
}

func NewMux(packets transport.PacketConn, protection Protection, limit int, udp bool, capacity int) (*Mux, error) {
	return NewMuxForDataFormat(packets, protection, limit, udp, capacity, false)
}

func NewMuxForDataFormat(packets transport.PacketConn, protection Protection, limit int, udp bool, capacity int, dataV1 bool) (*Mux, error) {
	m, err := newMux(packets, protection, limit, udp, capacity, dataV1)
	if err != nil {
		return nil, err
	}
	go m.read()
	return m, nil
}

// NewServerMux prepares plain outer control framing for one inbound server
// session. A validated client reset creates the sole initial lane.
func NewServerMux(packets transport.PacketConn, limit int, udp bool, capacity int) (*Mux, error) {
	return NewServerMuxWithProtection(packets, ServerProtection{}, limit, udp, capacity, nil)
}

// NewServerMuxWithProtection prepares server outer control framing with
// optional tls-auth, tls-crypt, or tls-crypt-v2 protection and an optional
// stateless-cookie prebound initial stream.
func NewServerMuxWithProtection(packets transport.PacketConn, prot ServerProtection, limit int, udp bool, capacity int, prebound *ServerPrebound) (*Mux, error) {
	if capacity < 0 || capacity > MaxDataQueueSize {
		return nil, ErrProtection
	}
	if capacity == 0 {
		capacity = DefaultDataQueueSize
	}
	chunkSize, err := prot.ControlChunkSize(limit)
	if err != nil {
		return nil, err
	}
	baseProt := prot.base
	if prebound != nil {
		if prebound.Local == (wire.SessionID{}) || prebound.Peer == (wire.SessionID{}) {
			return nil, ErrReliable
		}
		baseProt = prebound.Protection
	}
	ts := uint32(time.Now().Unix())
	c := newCodec(baseProt, ts)
	if prebound != nil {
		c.counter = prebound.InitialCounter
		if prebound.InitialTime != 0 {
			c.timestamp = prebound.InitialTime
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Mux{
		raw: rawOrNil(packets), limit: limit, chunkSize: chunkSize, udp: udp,
		protection: &frameProtection{codec: c},
		ctx:        ctx, cancel: cancel, done: make(chan struct{}), send: make(chan struct{}, 1),
		data: make(chan []byte, capacity), resets: make(chan Reset, 1),
		server: true, serverProt: prot, initial: make(chan *Stream, 1),
	}
	if prebound != nil {
		m.serverAccepted = true
		m.local, m.peer = prebound.Local, prebound.Peer
		stream, err := m.startWithOptions(0, prebound.Local, prebound.Peer, bytes.Clone(prebound.FirstPacket), true, false, true)
		if err != nil {
			cancel()
			close(m.done)
			return nil, err
		}
		m.serverStream = stream
		m.initial <- stream
	}
	go m.read()
	return m, nil
}

func rawOrNil(p transport.PacketConn) transport.PacketConn { return p }

func newMux(packets transport.PacketConn, protection Protection, limit int, udp bool, capacity int, dataV1 bool) (*Mux, error) {
	if capacity < 0 || capacity > MaxDataQueueSize {
		return nil, ErrProtection
	}
	if capacity == 0 {
		capacity = DefaultDataQueueSize
	}
	chunkSize, err := protection.ControlChunkSize(limit)
	if err != nil {
		return nil, err
	}
	c := newCodec(protection, uint32(time.Now().Unix()))
	ctx, cancel := context.WithCancel(context.Background())
	return &Mux{
		raw: packets, limit: limit, chunkSize: chunkSize, udp: udp, dataV1: dataV1,
		protection: &frameProtection{codec: c},
		ctx:        ctx, cancel: cancel, done: make(chan struct{}), send: make(chan struct{}, 1),
		data: make(chan []byte, capacity), resets: make(chan Reset, 1),
	}, nil
}

func (m *Mux) StartInitial() (*Stream, error) {
	var local wire.SessionID
	if _, err := rand.Read(local[:]); err != nil || local == (wire.SessionID{}) {
		return nil, ErrReliable
	}
	return m.start(0, local, wire.SessionID{}, nil, false)
}

// AcceptInitial waits for the first valid client reset and returns the server
// reliable stream. The initial reset is installed in its lane before later
// packets can be dispatched, including on TCP.
func (m *Mux) AcceptInitial(ctx context.Context) (*Stream, error) {
	if !m.server {
		return nil, ErrReliable
	}
	select {
	case stream := <-m.initial:
		if err := stream.WaitReady(ctx); err != nil {
			stream.Close()
			return nil, err
		}
		return stream, nil
	case <-m.done:
		return nil, m.Err()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Err returns the terminal transport cause once the reader has stopped.
func (m *Mux) Err() error {
	select {
	case <-m.done:
		return m.terminalError()
	default:
		return nil
	}
}

func (m *Mux) Expect(stream *Stream, id uint8) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.local, m.peer, m.expect = stream.local, stream.peer, id
}

func (m *Mux) StartRekey(id uint8, first Reset) (*Stream, error) {
	m.mu.Lock()
	local, peer, expect := m.local, m.peer, m.expect
	m.mu.Unlock()
	if id == 0 || id != expect || peer == (wire.SessionID{}) || (first.KeyID != 0 && first.KeyID != id) {
		return nil, ErrReliable
	}
	return m.start(id, local, peer, first.raw, false)
}

// StartServerRekey opens the next server control generation for either a
// peer-initiated (first.KeyID == id) or server-initiated (first.KeyID == 0)
// soft reset.
func (m *Mux) StartServerRekey(id uint8, first Reset) (*Stream, error) {
	if !m.server {
		return nil, ErrReliable
	}
	m.mu.Lock()
	local, peer, expect := m.local, m.peer, m.expect
	m.mu.Unlock()
	if id == 0 || id != expect || peer == (wire.SessionID{}) || (first.KeyID != 0 && first.KeyID != id) {
		return nil, ErrReliable
	}
	return m.startWithOptions(id, local, peer, first.raw, true, first.KeyID == 0, false)
}

// RelayReset forwards a reset that was queued immediately before its lane was
// opened by a local rekey. TCP cannot rely on receiving another copy.
func (m *Mux) RelayReset(reset Reset) {
	if reset.KeyID == 0 {
		return
	}
	m.mu.Lock()
	l := m.lanes[reset.KeyID]
	m.mu.Unlock()
	if l != nil {
		l.deliver(reset.raw)
	}
}

func (m *Mux) start(id uint8, local, peer wire.SessionID, prepend []byte, server bool) (*Stream, error) {
	return m.startWithOptions(id, local, peer, prepend, server, false, false)
}

func (m *Mux) startWithOptions(id uint8, local, peer wire.SessionID, prepend []byte, server, serverInit, prebound bool) (*Stream, error) {
	l := &lane{mux: m, id: id, input: make(chan []byte, windowSize), closed: make(chan struct{})}
	m.mu.Lock()
	if m.ctx.Err() != nil {
		m.mu.Unlock()
		return nil, ErrTransport
	}
	if m.lanes[id] != nil {
		m.mu.Unlock()
		return nil, ErrReliable
	}
	if prepend != nil {
		l.input <- prepend
	}
	if m.udp && id != 0 && prepend == nil {
		m.ackLane = m.lanes[m.txKey]
	}
	m.lanes[id] = l
	m.txKey = id
	m.mu.Unlock()

	d := newDriver(l, m.protection, m.udp)
	d.server = server
	d.serverInit = serverInit
	d.prebound = prebound
	if prebound {
		d.bound = true
		d.sendID = 1
		d.recvID = 1
	}
	if m.dataV1 {
		d.ackLimit = 4
	}
	d.local, d.peer, d.keyID = local, peer, id
	return startStream(d, m.limit, m.chunkSize, func() {
		m.mu.Lock()
		if m.txKey == id && m.lanes[id] == l {
			m.ackLane = nil
		}
		m.mu.Unlock()
	}), nil
}

func (m *Mux) Data() <-chan []byte { return m.data }

func (m *Mux) DataQueueStats() observability.QueueStats { return m.dataQueue.Stats() }

func (m *Mux) DropStats() DropStats { return m.drops.snapshot() }

func (m *Mux) Resets() <-chan Reset { return m.resets }

func (m *Mux) Done() <-chan struct{} { return m.done }

func (m *Mux) Close() {
	m.cancel()
	<-m.done
	m.mu.Lock()
	stream := m.serverStream
	m.mu.Unlock()
	if stream != nil {
		stream.Close()
	}
	for {
		select {
		case <-m.initial:
		default:
			return
		}
	}
}

func (m *Mux) Write(ctx context.Context, packet []byte) error {
	return m.write(ctx, packet, nil)
}

func (m *Mux) write(ctx context.Context, packet []byte, control *lane) error {
	select {
	case m.send <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	case <-m.ctx.Done():
		return m.terminalError()
	}
	defer func() { <-m.send }()
	if m.ctx.Err() != nil {
		return m.terminalError()
	}
	if control != nil {
		m.mu.Lock()
		current := m.txKey == control.id && m.lanes[control.id] == control
		previousACK := m.ackLane == control && len(packet) != 0 && wire.Opcode(packet[0]>>3) == wire.ACK
		m.mu.Unlock()
		if !current && !previousACK {
			return nil
		}
	}
	return m.raw.WritePacket(ctx, packet)
}

func (m *Mux) terminalError() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.readErr != nil {
		return m.readErr
	}
	return net.ErrClosed
}

func (m *Mux) read() {
	defer close(m.done)
	defer m.cancel()
	buffer := make([]byte, m.limit)
	for m.ctx.Err() == nil {
		n, err := m.raw.ReadPacket(m.ctx, buffer)
		if err != nil {
			if m.udp && discardedDatagram(err) {
				switch {
				case errors.Is(err, io.ErrShortBuffer):
					m.drops.transportShortBuffer.Add(1)
				case errors.Is(err, transport.ErrPacketTooLarge):
					m.drops.transportOversize.Add(1)
				case errors.Is(err, transport.ErrEmptyPacket):
					m.drops.transportEmpty.Add(1)
				}
				continue
			}
			m.mu.Lock()
			m.readErr = controlIOError(m.ctx, err)
			m.mu.Unlock()
			return
		}
		if n < 1 {
			m.drops.transportEmpty.Add(1)
			continue
		}
		if n > len(buffer) {
			m.drops.malformedHeader.Add(1)
			continue
		}
		packet := buffer[:n]
		h, err := wire.ParseHeader(packet)
		if err != nil {
			m.drops.malformedHeader.Add(1)
			continue
		}
		if h.IsData() {
			if h.Opcode == wire.DataV1 && m.dataV1 || h.Opcode == wire.DataV2 && !m.dataV1 {
				depth := len(m.data)
				if depth == cap(m.data) {
					m.dataQueue.Drop(depth)
				} else {
					m.data <- bytes.Clone(packet)
					m.dataQueue.Observe(max(1, len(m.data)))
				}
			} else {
				m.drops.unexpectedDataFormat.Add(1)
			}
			continue
		}

		m.mu.Lock()
		l, expected, local, peer := m.lanes[h.KeyID], m.expect, m.local, m.peer
		m.mu.Unlock()
		if l != nil {
			l.deliver(packet)
		} else if m.server && h.KeyID == 0 && m.isInitialResetOpcode(h.Opcode) && l == nil {
			m.acceptServerReset(packet)
		} else if h.KeyID != 0 && h.KeyID == expected && h.Opcode == wire.SoftReset && len(m.resets) == 0 {
			p, counter, timestamp, err := m.protection.open(packet)
			if err == nil && p.ID == 0 && len(p.Payload) == 0 && p.Sender == peer &&
				(p.ACKCount == 0 || p.ACKTarget == local) && m.protection.mayAccept(counter, timestamp) {
				m.mu.Lock()
				if h.KeyID == m.expect {
					m.txKey = h.KeyID
				}
				m.mu.Unlock()
				m.resets <- Reset{KeyID: h.KeyID, raw: bytes.Clone(packet)}
			}
		}
	}
}

func (m *Mux) isInitialResetOpcode(op wire.Opcode) bool {
	if m.serverProt.mode == TLSCryptV2 {
		return op == wire.ClientV3
	}
	return op == wire.ClientReset
}

func (m *Mux) acceptServerReset(packet []byte) {
	m.mu.Lock()
	accepted := m.serverAccepted
	m.mu.Unlock()
	if accepted {
		return
	}
	p, counter, timestamp, sessionProt, err := m.serverProt.OpenInitial(packet)
	if err != nil || !validServerResetForMode(p, m.serverProt.mode) {
		return
	}
	if m.serverProt.mode != TLSCryptV2 && !m.protection.mayAccept(counter, timestamp) {
		return
	}
	var local wire.SessionID
	if _, err := rand.Read(local[:]); err != nil || local == (wire.SessionID{}) {
		m.mu.Lock()
		m.readErr = ErrReliable
		m.mu.Unlock()
		m.cancel()
		return
	}
	m.mu.Lock()
	if m.serverAccepted {
		m.mu.Unlock()
		return
	}
	m.serverAccepted = true
	m.mu.Unlock()
	if m.serverProt.mode == TLSCryptV2 {
		m.protection.mu.Lock()
		m.protection.codec = newCodec(sessionProt, uint32(time.Now().Unix()))
		m.protection.mu.Unlock()
	}
	stream, err := m.start(0, local, p.Sender, bytes.Clone(packet), true)
	if err != nil {
		return
	}
	m.mu.Lock()
	m.serverStream = stream
	m.mu.Unlock()
	select {
	case m.initial <- stream:
	default:
		stream.Close()
	}
}

func validServerReset(p wire.ControlPacket) bool {
	return validServerResetForMode(p, Plain)
}

func validServerResetForMode(p wire.ControlPacket, mode Mode) bool {
	want := wire.ClientReset
	if mode == TLSCryptV2 {
		want = wire.ClientV3
	}
	return p.Opcode == want && p.KeyID == 0 && p.Sender != (wire.SessionID{}) &&
		p.ID == 0 && p.ACKCount == 0 && len(p.Payload) == 0
}

type lane struct {
	mux    *Mux
	id     uint8
	input  chan []byte
	closed chan struct{}
	once   sync.Once
}

func (l *lane) deliver(packet []byte) {
	if l.mux.udp && len(l.input) == cap(l.input) {
		l.mux.drops.controlLaneOverflow.Add(1)
		return
	}
	select {
	case l.input <- bytes.Clone(packet):
	case <-l.closed:
	case <-l.mux.ctx.Done():
	}
}

func (l *lane) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	select {
	case in := <-l.input:
		if len(in) > len(dst) {
			return 0, io.ErrShortBuffer
		}
		return copy(dst, in), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-l.closed:
		return 0, net.ErrClosed
	case <-l.mux.ctx.Done():
		return 0, l.mux.terminalError()
	}
}

func (l *lane) WritePacket(ctx context.Context, packet []byte) error {
	return l.mux.write(ctx, packet, l)
}

func (l *lane) Close() error {
	l.once.Do(func() {
		close(l.closed)
		l.mux.mu.Lock()
		l.mux.lanes[l.id] = nil
		if l.mux.ackLane == l {
			l.mux.ackLane = nil
		}
		l.mux.mu.Unlock()
	})
	return nil
}
