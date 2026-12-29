package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const statelessWriteDeadline = 50 * time.Millisecond

// Raw datagrams can be dropped before a session exists or any frame has
// been authenticated. Keep this accounting independent of session lifetimes.
type udpQueueCounters struct {
	full     atomic.Uint64
	shutdown atomic.Uint64
}

type udpDispatcher struct {
	ctx        context.Context
	socket     net.PacketConn
	udpConn    *net.UDPConn
	limit      int
	queueSize  int
	onUnbound  func(packet []byte, remote net.Addr)
	mu         sync.Mutex
	peers      map[string]*udpPeer
	byAddrPort map[netip.AddrPort]*udpPeer
	writeGate  chan struct{}
	queueDrops *udpQueueCounters
}

type udpEndpoint struct {
	remote      net.Addr
	addrPort    netip.AddrPort
	hasAddrPort bool
	stopped     bool
}

type udpPeer struct {
	dispatcher *udpDispatcher
	key        string
	remote     net.Addr
	addrPort   netip.AddrPort
	hasAddr    bool
	endpoint   atomic.Pointer[udpEndpoint]
	queue      chan []byte
	closed     chan struct{}
	// stopped is protected by dispatcher.mu together with key, remote,
	// addrPort and dispatcher.peers/byAddrPort. It synchronizes stop with
	// endpoint enqueue and migration so no producer can enqueue after final
	// queue drain.
	stopped  bool
	stopOnce sync.Once
	once     sync.Once

	// Per-peer write cancellation watcher reused while WritePacket holds
	// dispatcher.writeGate. Avoids per-packet AfterFunc/channel allocations
	// and redundant SetWriteDeadline calls on un-interrupted writes.
	writeMu           sync.Mutex
	writeWatchChan    <-chan struct{}
	writeWatchStop    func() bool
	writeWatchGen     uint64
	writeActive       bool
	writeInterrupting bool
	writeInterrupted  chan struct{}
}

func newUDPDispatcher(ctx context.Context, socket net.PacketConn, limit int) *udpDispatcher {
	udpConn, _ := socket.(*net.UDPConn)
	var byAddrPort map[netip.AddrPort]*udpPeer
	if udpConn != nil {
		byAddrPort = make(map[netip.AddrPort]*udpPeer, 16)
	}
	return &udpDispatcher{
		ctx:        ctx,
		socket:     socket,
		udpConn:    udpConn,
		limit:      limit,
		queueSize:  control.DefaultDataQueueSize,
		peers:      make(map[string]*udpPeer, 16),
		byAddrPort: byAddrPort,
		writeGate:  make(chan struct{}, 1),
		queueDrops: &udpQueueCounters{},
	}
}

func (d *udpDispatcher) readLoop() error {
	// A full datagram buffer avoids platform-dependent UDP truncation
	// reporting; the configured logical limit is enforced below.
	buffer := make([]byte, transport.MaxPacketSize+1)
	var backoff time.Duration
	for d.ctx.Err() == nil {
		var n int
		var remote net.Addr
		var ap netip.AddrPort
		var err error
		if d.udpConn != nil {
			n, ap, err = d.udpConn.ReadFromUDPAddrPort(buffer)
		} else {
			n, remote, err = d.socket.ReadFrom(buffer)
		}
		if err != nil {
			if d.ctx.Err() != nil {
				return nil
			}
			if errors.Is(err, io.ErrShortBuffer) || errors.Is(err, transport.ErrPacketTooLarge) {
				continue // wrapper-reported local datagram truncation
			}
			if isTransientNetError(err) {
				if backoff == 0 {
					backoff = initialAcceptBackoff
				} else {
					backoff = min(backoff*2, maxAcceptBackoff)
				}
				timer := time.NewTimer(backoff)
				select {
				case <-d.ctx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
				continue
			}
			return err
		}
		backoff = 0
		if d.udpConn != nil {
			if n <= 0 || n > d.limit || !ap.IsValid() {
				continue // empty, oversized or truncated datagram
			}
			ap = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
			d.mu.Lock()
			peer := d.byAddrPort[ap]
			if peer != nil {
				peer.enqueueLocked(buffer[:n])
				d.mu.Unlock()
				continue
			}
			d.mu.Unlock()
			if d.onUnbound != nil {
				d.onUnbound(buffer[:n], net.UDPAddrFromAddrPort(ap))
			}
			continue
		}
		if n <= 0 || n > d.limit || remote == nil {
			continue // empty, oversized or truncated datagram
		}
		key := addrKey(remote)
		d.mu.Lock()
		peer := d.peers[key]
		if peer != nil {
			peer.enqueueLocked(buffer[:n])
			d.mu.Unlock()
			continue
		}
		d.mu.Unlock()
		if d.onUnbound != nil {
			d.onUnbound(buffer[:n], remote)
		}
	}
	return nil
}

func (d *udpDispatcher) registerPeer(remote net.Addr) (*udpPeer, bool) {
	cloned := cloneAddr(remote)
	key := addrKey(cloned)
	peer := newUDPPeerWithQueue(d, cloned, key, d.queueSize)
	d.mu.Lock()
	if _, exists := d.peers[key]; exists {
		d.mu.Unlock()
		return nil, false
	}
	d.peers[key] = peer
	if d.byAddrPort != nil && peer.hasAddr {
		d.byAddrPort[peer.addrPort] = peer
	}
	d.mu.Unlock()
	return peer, true
}

func (d *udpDispatcher) release(peer *udpPeer) {
	d.mu.Lock()
	if d.peers[peer.key] == peer {
		delete(d.peers, peer.key)
	}
	if d.byAddrPort != nil && peer.hasAddr && d.byAddrPort[peer.addrPort] == peer {
		delete(d.byAddrPort, peer.addrPort)
	}
	d.mu.Unlock()
}

// floatEndpointAvailable checks that peer still owns its current endpoint and
// that key is a different, unowned endpoint. All endpoint state is read under
// dispatcher.mu; the caller may hold sessionsMu (documented lock order
// dataPlane.mu -> sessionsMu -> dispatcher.mu).
func (d *udpDispatcher) floatEndpointAvailable(peer *udpPeer, remote net.Addr) bool {
	target, ok := validateUDPFloatRemote(remote)
	if !ok {
		return false
	}
	return d.floatEndpointAvailableKey(peer, addrKey(target))
}

func (d *udpDispatcher) floatEndpointAvailableKey(peer *udpPeer, key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil || peer == nil || peer.dispatcher != d || peer.stopped ||
		d.peers[peer.key] != peer || key == peer.key {
		return false
	}
	return d.peers[key] == nil
}

// floatEndpointAllowed permits a target owned by the same peer (a queued
// candidate that observed an endpoint change before the first candidate
// completed) while still rejecting stopped peers, stale mappings and
// collisions with another owner.
func (d *udpDispatcher) floatEndpointAllowed(peer *udpPeer, remote net.Addr) bool {
	target, ok := validateUDPFloatRemote(remote)
	if !ok {
		return false
	}
	return d.floatEndpointAllowedKey(peer, addrKey(target))
}

func (d *udpDispatcher) floatEndpointAllowedKey(peer *udpPeer, key string) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil || peer == nil || peer.dispatcher != d || peer.stopped ||
		d.peers[peer.key] != peer {
		return false
	}
	if key == peer.key {
		return true
	}
	return d.peers[key] == nil
}

// tryEnqueueFloatCandidateLocked serializes the final endpoint/ownership
// recheck with the bounded candidate enqueue. The caller holds Server.sessionsMu
// for reading; lock order is Server.sessionsMu -> dispatcher.mu. It is never
// called from the UDP read loop while dispatcher.mu is already held.
func (d *udpDispatcher) tryEnqueueFloatCandidateLocked(session *serverSession, peer *udpPeer, key string, candidate udpFloatCandidate) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil || peer == nil || peer.dispatcher != d || peer.stopped ||
		d.peers[peer.key] != peer || key == peer.key || d.peers[key] != nil {
		return false
	}
	select {
	case session.floatCandidates <- candidate:
		return true
	default:
		return false
	}
}

// migratePeer atomically replaces this peer's endpoint mapping with a detached
// target endpoint, or commits an already-current endpoint as a no-op. It never
// replaces the peer, queue, mux or transport. The caller holds dataPlane.mu
// and sessionsMu; lock order is dataPlane.mu -> sessionsMu -> dispatcher.mu.
func (d *udpDispatcher) migratePeer(peer *udpPeer, remote net.Addr, sessionCtx context.Context) (changed bool, committed bool) {
	target, ok := validateUDPFloatRemote(remote)
	if !ok {
		return false, false
	}
	return d.migratePeerKey(peer, target, addrKey(target), sessionCtx)
}

func (d *udpDispatcher) migratePeerKey(peer *udpPeer, target net.Addr, key string, sessionCtx context.Context) (changed bool, committed bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.ctx.Err() != nil || contextCancellationCause(sessionCtx) != nil ||
		peer == nil || peer.dispatcher != d || peer.stopped ||
		d.peers[peer.key] != peer {
		return false, false
	}
	if key == peer.key {
		return false, true
	}
	if owner := d.peers[key]; owner != nil && owner != peer {
		return false, false
	}
	delete(d.peers, peer.key)
	if d.byAddrPort != nil && peer.hasAddr && d.byAddrPort[peer.addrPort] == peer {
		delete(d.byAddrPort, peer.addrPort)
	}
	ap, hasAddr := udpAddrPort(target)
	peer.key = key
	peer.remote = target
	peer.addrPort = ap
	peer.hasAddr = hasAddr
	peer.endpoint.Store(&udpEndpoint{
		remote:      target,
		addrPort:    ap,
		hasAddrPort: hasAddr,
	})
	d.peers[key] = peer
	if d.byAddrPort != nil && hasAddr {
		d.byAddrPort[ap] = peer
	}
	return true, true
}

func (d *udpDispatcher) peerCount() int {
	d.mu.Lock()
	n := len(d.peers)
	d.mu.Unlock()
	return n
}

// writeStateless emits a single best-effort stateless cookie challenge without
// ever blocking the UDP read loop under write congestion.
func (d *udpDispatcher) writeStateless(packet []byte, remote net.Addr) {
	if len(packet) == 0 || len(packet) > d.limit || remote == nil || d.ctx.Err() != nil {
		return
	}
	select {
	case d.writeGate <- struct{}{}:
	default:
		return
	}
	defer func() { <-d.writeGate }()
	if d.ctx.Err() != nil {
		return
	}
	_ = d.socket.SetWriteDeadline(time.Now().Add(statelessWriteDeadline))
	_, _ = d.socket.WriteTo(packet, remote)
	_ = d.socket.SetWriteDeadline(time.Time{})
}

func newUDPPeer(dispatcher *udpDispatcher, remote net.Addr) *udpPeer {
	return newUDPPeerWithQueue(dispatcher, remote, addrKey(remote), dispatcher.queueSize)
}

func newUDPPeerWithQueue(dispatcher *udpDispatcher, remote net.Addr, key string, queueSize int) *udpPeer {
	if queueSize <= 0 {
		queueSize = control.DefaultDataQueueSize
	}
	cloned := cloneAddr(remote)
	ap, hasAddr := udpAddrPort(cloned)
	p := &udpPeer{
		dispatcher:       dispatcher,
		key:              key,
		remote:           cloned,
		addrPort:         ap,
		hasAddr:          hasAddr,
		queue:            make(chan []byte, queueSize),
		closed:           make(chan struct{}),
		writeInterrupted: make(chan struct{}, 1),
	}
	p.endpoint.Store(&udpEndpoint{
		remote:      cloned,
		addrPort:    ap,
		hasAddrPort: hasAddr,
	})
	return p
}

func (p *udpPeer) enqueue(packet []byte) {
	p.dispatcher.mu.Lock()
	p.enqueueLocked(packet)
	p.dispatcher.mu.Unlock()
}

// enqueueLocked requires dispatcher.mu to be held. It checks stopped under the
// same lock used by stop and migration so no producer can enqueue after the
// final queue drain.
func (p *udpPeer) enqueueLocked(packet []byte) {
	if p.stopped {
		p.dispatcher.queueDrops.shutdown.Add(1)
		return
	}
	if len(p.queue) == cap(p.queue) {
		p.dispatcher.queueDrops.full.Add(1)
		return // bounded nonblocking enqueue
	}
	// All producers hold dispatcher.mu, so only a reader can change the
	// available capacity between the check above and this send.
	p.queue <- bytes.Clone(packet)
}

func (p *udpPeer) remoteString() string {
	p.dispatcher.mu.Lock()
	defer p.dispatcher.mu.Unlock()
	if p.remote == nil {
		return ""
	}
	return p.remote.String()
}

func (p *udpPeer) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if err := p.ready(ctx); err != nil {
		return 0, err
	}
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	case <-p.dispatcher.ctx.Done():
		return 0, p.dispatcher.ctx.Err()
	case <-ctx.Done():
		return 0, ctx.Err()
	case packet := <-p.queue:
		if len(packet) > len(dst) {
			clear(packet)
			return 0, io.ErrShortBuffer
		}
		n := copy(dst, packet)
		clear(packet)
		return n, nil
	}
}

func (p *udpPeer) WritePacket(ctx context.Context, packet []byte) error {
	if len(packet) == 0 {
		return transport.ErrEmptyPacket
	}
	if len(packet) > p.dispatcher.limit {
		return transport.ErrPacketTooLarge
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	select {
	case p.dispatcher.writeGate <- struct{}{}:
	case <-p.closed:
		return net.ErrClosed
	case <-p.dispatcher.ctx.Done():
		return p.dispatcher.ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.dispatcher.writeGate }()
	if err := p.ready(ctx); err != nil {
		return err
	}
	// Endpoint replacements publish a new immutable snapshot under
	// dispatcher.mu; an in-flight write may finish with the old snapshot.
	ep := p.endpoint.Load()
	if ep == nil || ep.stopped {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := p.dispatcher.ctx.Err(); err != nil {
			return err
		}
		return net.ErrClosed
	}
	if ep.remote == nil && (!ep.hasAddrPort || p.dispatcher.udpConn == nil) {
		return net.ErrClosed
	}
	watching := p.startWriteWatch(ctx)
	var n int
	var err error
	if p.dispatcher.udpConn != nil && ep.hasAddrPort {
		n, err = p.dispatcher.udpConn.WriteToUDPAddrPort(packet, ep.addrPort)
	} else {
		n, err = p.dispatcher.socket.WriteTo(packet, ep.remote)
	}
	if watching && p.stopWriteWatch() {
		if resetErr := p.dispatcher.socket.SetWriteDeadline(time.Time{}); err == nil && resetErr != nil {
			err = resetErr
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p.dispatcher.ctx.Err() != nil {
			return p.dispatcher.ctx.Err()
		}
		return err
	}
	if n != len(packet) {
		return io.ErrShortWrite
	}
	return nil
}

func (p *udpPeer) isClosed() bool {
	select {
	case <-p.closed:
		return true
	default:
		return false
	}
}

func (p *udpPeer) clearWriteWatch() {
	p.writeMu.Lock()
	oldStop := p.writeWatchStop
	p.writeWatchStop = nil
	p.writeWatchChan = nil
	p.writeWatchGen++
	p.writeMu.Unlock()
	if oldStop != nil {
		oldStop()
	}
}

func (p *udpPeer) clearIdleWriteWatch() {
	p.writeMu.Lock()
	if p.writeActive || p.writeWatchStop == nil {
		p.writeMu.Unlock()
		return
	}
	oldStop := p.writeWatchStop
	p.writeWatchStop = nil
	p.writeWatchChan = nil
	p.writeWatchGen++
	p.writeMu.Unlock()
	oldStop()
}

func (p *udpPeer) startWriteWatch(ctx context.Context) bool {
	doneCh := ctx.Done()
	if doneCh == nil {
		p.clearWriteWatch()
		return false
	}
	p.writeMu.Lock()
	if p.writeWatchChan == doneCh {
		p.writeActive = true
		p.writeInterrupting = false
		p.writeMu.Unlock()
		return true
	}
	oldStop := p.writeWatchStop
	p.writeWatchStop = nil
	p.writeWatchChan = doneCh
	p.writeWatchGen++
	gen := p.writeWatchGen
	p.writeActive = true
	p.writeInterrupting = false
	p.writeMu.Unlock()

	if oldStop != nil {
		oldStop()
	}
	stop := context.AfterFunc(ctx, func() {
		p.writeMu.Lock()
		if p.writeWatchGen != gen {
			p.writeMu.Unlock()
			return
		}
		p.writeWatchChan = nil
		p.writeWatchStop = nil
		if !p.writeActive {
			p.writeMu.Unlock()
			return
		}
		p.writeInterrupting = true
		p.writeMu.Unlock()

		_ = p.dispatcher.socket.SetWriteDeadline(time.Now())
		p.writeInterrupted <- struct{}{}
	})
	p.writeMu.Lock()
	if p.writeWatchGen == gen && p.writeWatchChan == doneCh {
		p.writeWatchStop = stop
	}
	p.writeMu.Unlock()
	return true
}

func (p *udpPeer) stopWriteWatch() bool {
	var oldStop func() bool
	p.writeMu.Lock()
	p.writeActive = false
	interrupting := p.writeInterrupting
	p.writeInterrupting = false
	if p.isClosed() && p.writeWatchStop != nil {
		oldStop = p.writeWatchStop
		p.writeWatchStop = nil
		p.writeWatchChan = nil
		p.writeWatchGen++
	}
	p.writeMu.Unlock()
	if oldStop != nil {
		oldStop()
	}
	if interrupting {
		<-p.writeInterrupted
		return true
	}
	return false
}

func (p *udpPeer) ready(ctx context.Context) error {
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
	}
	if err := p.dispatcher.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

// stop wakes active peer reads/writes and discards buffered datagrams while
// retaining the dispatcher endpoint entry until Close runs after workers exit.
// Enqueue and stop synchronize under dispatcher.mu so no producer can enqueue
// after the final queue drain.
func (p *udpPeer) stop() {
	p.stopOnce.Do(func() {
		p.dispatcher.mu.Lock()
		p.stopped = true
		p.endpoint.Store(&udpEndpoint{stopped: true})
		close(p.closed)
		if n := drainPacketChan(p.queue); n != 0 {
			p.dispatcher.queueDrops.shutdown.Add(uint64(n))
		}
		p.dispatcher.mu.Unlock()
		p.clearIdleWriteWatch()
	})
}

func (p *udpPeer) Close() error {
	p.stop()
	p.once.Do(func() {
		p.dispatcher.release(p)
	})
	return nil
}

func udpAddrPort(addr net.Addr) (netip.AddrPort, bool) {
	u, ok := addr.(*net.UDPAddr)
	if !ok || u == nil || u.Port <= 0 || u.Port > 65535 {
		return netip.AddrPort{}, false
	}
	ip, ok := netip.AddrFromSlice(u.IP)
	if !ok {
		return netip.AddrPort{}, false
	}
	ip = ip.Unmap()
	if u.Zone != "" {
		if ip.Is4() {
			return netip.AddrPort{}, false
		}
		ip = ip.WithZone(u.Zone)
	}
	return netip.AddrPortFrom(ip, uint16(u.Port)), true
}

func addrKey(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	return addr.Network() + "\x00" + addr.String()
}

func cloneAddr(addr net.Addr) net.Addr {
	switch value := addr.(type) {
	case *net.UDPAddr:
		clone := *value
		clone.IP = append(net.IP(nil), value.IP...)
		return &clone
	case *net.TCPAddr:
		clone := *value
		clone.IP = append(net.IP(nil), value.IP...)
		return &clone
	default:
		return addr
	}
}

func (s *Server) serveUDP(runCtx context.Context, packets tunnel.PacketConn) error {
	dispatcher := newUDPDispatcher(runCtx, s.socket, transport.DefaultPacketSize)
	dispatcher.queueSize = s.sessionQueue
	dispatcher.queueDrops = &s.udpQueueDrops
	dispatcher.onUnbound = func(packet []byte, remote net.Addr) {
		if s.allowUDPFloat && isUDPFloatPacket(packet) {
			s.handleUDPFloatCandidate(packet, remote)
			return
		}
		s.handleUDPUnbound(runCtx, packets, dispatcher, packet, remote)
	}
	// Start closes the socket on cancellation, unblocking ReadFrom. Return
	// fatal socket errors directly to serve so it cancels all sessions with
	// the same cause before waiting for them to release their reservations.
	return dispatcher.readLoop()
}

func (s *Server) handleUDPUnbound(runCtx context.Context, packets tunnel.PacketConn, dispatcher *udpDispatcher, packet []byte, remote net.Addr) {
	header, err := wire.ParseHeader(packet)
	if err != nil || header.KeyID != 0 {
		return
	}
	mode := s.controlProt.Mode()
	var isInitial, isContinuation bool
	if mode == control.TLSCryptV2 {
		switch header.Opcode {
		case wire.ClientV3:
			isInitial = true
		case wire.WrappedKey:
			isContinuation = true
		default:
			return
		}
	} else {
		switch header.Opcode {
		case wire.ClientReset:
			isInitial = true
		case wire.ACK, wire.Control:
			isContinuation = true
		default:
			return
		}
	}
	if isContinuation && s.admission.cookiePolicy == CookieDisabled {
		return
	}

	now := time.Now()
	if mode == control.Plain {
		if !s.admission.allowRate(remote, now) {
			return
		}
	} else {
		// Bound pre-verification cryptographic work globally before OpenInitial
		// without letting unverified remotes populate the verified per-IP table.
		// Line-rate floods cannot guarantee new admission, while established
		// peers continue being dispatched above and legitimate clients recover
		// as tokens refill.
		if !s.admission.allowPreAuth(now) {
			return
		}
	}

	s.preAuthOpens.Add(1)
	p, counter, _, sessionProt, err := s.controlProt.OpenInitial(packet)
	if err != nil {
		return
	}
	if mode != control.Plain && !s.admission.allowVerifiedIP(remote, now) {
		return
	}

	if isInitial {
		if p.KeyID != 0 || p.ID != 0 || p.ACKCount != 0 || len(p.Payload) != 0 || p.Sender == (wire.SessionID{}) {
			return
		}
		useCookie := s.admission.shouldUseCookie()
		if mode == control.TLSCryptV2 {
			supportsCookie := control.SupportsEarlyNegotiation(counter)
			if s.admission.cookiePolicy == CookieForced && !supportsCookie {
				return
			}
			if useCookie && supportsCookie {
				serverSID, bucket := s.cookies.generate(remote, p.Sender, now)
				reply, sealErr := control.SealStatelessServerReset(sessionProt, serverSID, p.Sender, uint32(bucket*cookieBucketSeconds), true)
				if sealErr == nil {
					dispatcher.writeStateless(reply, remote)
					s.statelessCookiesSent.Add(1)
				}
				return
			}
		} else if useCookie {
			serverSID, bucket := s.cookies.generate(remote, p.Sender, now)
			reply, sealErr := control.SealStatelessServerReset(sessionProt, serverSID, p.Sender, uint32(bucket*cookieBucketSeconds), false)
			if sealErr == nil {
				dispatcher.writeStateless(reply, remote)
				s.statelessCookiesSent.Add(1)
			}
			return
		}
		if !s.hasSessionCapacity() || !s.admission.tryAcquirePending() {
			return
		}
		peer, ok := dispatcher.registerPeer(remote)
		if !ok {
			s.admission.releasePending()
			return
		}
		peer.enqueue(packet)
		s.sessionWG.Go(func() {
			s.handleUDPCandidate(runCtx, packets, peer, nil)
		})
		return
	}

	// Stateless cookie continuation path.
	if p.KeyID != 0 || p.Sender == (wire.SessionID{}) || p.ACKCount == 0 ||
		!slices.Contains(p.ACKs[:p.ACKCount], uint32(0)) {
		return
	}
	if mode == control.TLSCryptV2 && (p.Opcode != wire.WrappedKey || p.ID != 1) {
		return
	}
	bucket, ok := s.cookies.verify(remote, p.Sender, p.ACKTarget, now)
	if !ok {
		return
	}
	if !s.hasSessionCapacity() || !s.admission.tryAcquirePending() {
		return
	}
	peer, registered := dispatcher.registerPeer(remote)
	if !registered {
		s.admission.releasePending()
		return
	}
	prebound := &control.ServerPrebound{
		Protection:     sessionProt,
		Local:          p.ACKTarget,
		Peer:           p.Sender,
		InitialCounter: 1,
		InitialTime:    uint32(bucket * cookieBucketSeconds),
		FirstPacket:    bytes.Clone(packet),
	}
	s.sessionWG.Go(func() {
		s.handleUDPCandidate(runCtx, packets, peer, prebound)
	})
}

func (s *Server) handleUDPCandidate(runCtx context.Context, packets tunnel.PacketConn, peer *udpPeer, prebound *control.ServerPrebound) {
	sessionCtx, cancelSession := context.WithCancelCause(runCtx)
	candidateCtx, cancelCandidate := s.candidateContext(sessionCtx)
	session, err := s.handshake(candidateCtx, sessionCtx, cancelSession, peer, "udp", peer.remoteString(), true, prebound)
	cancelCandidate()
	s.admission.releasePending()
	if err != nil {
		if errors.Is(context.Cause(sessionCtx), ErrSessionDisconnected) {
			err = ErrSessionDisconnected
		}
		cancelSession(err)
		s.candidateFailed(err)
		return
	}
	s.runSession(runCtx, packets, session)
}
