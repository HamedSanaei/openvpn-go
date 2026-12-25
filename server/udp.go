package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const statelessWriteDeadline = 50 * time.Millisecond

type udpDispatcher struct {
	ctx       context.Context
	socket    net.PacketConn
	limit     int
	queueSize int
	onUnbound func(packet []byte, remote net.Addr)
	mu        sync.Mutex
	peers     map[string]*udpPeer
	writeGate chan struct{}
	errs      chan error
	done      chan struct{}
}

type udpPeer struct {
	dispatcher *udpDispatcher
	key        string
	remote     net.Addr
	queue      chan []byte
	closed     chan struct{}
	stopOnce   sync.Once
	once       sync.Once
}

func newUDPDispatcher(ctx context.Context, socket net.PacketConn, limit int) *udpDispatcher {
	return &udpDispatcher{
		ctx:       ctx,
		socket:    socket,
		limit:     limit,
		queueSize: control.DefaultDataQueueSize,
		peers:     make(map[string]*udpPeer, 16),
		writeGate: make(chan struct{}, 1),
		errs:      make(chan error, 1),
		done:      make(chan struct{}),
	}
}

func (d *udpDispatcher) start() { go d.readLoop() }

func (d *udpDispatcher) readLoop() {
	defer close(d.done)
	// A full datagram buffer avoids platform-dependent UDP truncation
	// reporting; the configured logical limit is enforced below.
	buffer := make([]byte, transport.MaxPacketSize+1)
	var backoff time.Duration
	for d.ctx.Err() == nil {
		n, remote, err := d.socket.ReadFrom(buffer)
		if err != nil {
			if d.ctx.Err() != nil {
				return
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
					return
				case <-timer.C:
				}
				continue
			}
			select {
			case d.errs <- err:
			default:
			}
			return
		}
		backoff = 0
		if n <= 0 || n > d.limit || remote == nil {
			continue // empty, oversized or truncated datagram
		}
		key := addrKey(remote)
		d.mu.Lock()
		peer := d.peers[key]
		d.mu.Unlock()
		if peer != nil {
			peer.enqueue(buffer[:n])
			continue
		}
		if d.onUnbound != nil {
			d.onUnbound(buffer[:n], remote)
		}
	}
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
	d.mu.Unlock()
	return peer, true
}

func (d *udpDispatcher) release(peer *udpPeer) {
	d.mu.Lock()
	if d.peers[peer.key] == peer {
		delete(d.peers, peer.key)
	}
	d.mu.Unlock()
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
	return &udpPeer{
		dispatcher: dispatcher,
		key:        key,
		remote:     remote,
		queue:      make(chan []byte, queueSize),
		closed:     make(chan struct{}),
	}
}

func (p *udpPeer) enqueue(packet []byte) {
	select {
	case <-p.closed:
		return
	default:
	}
	if len(p.queue) == cap(p.queue) {
		return // bounded nonblocking enqueue
	}
	owned := bytes.Clone(packet)
	select {
	case p.queue <- owned:
	case <-p.closed:
		clear(owned)
	default:
		clear(owned)
	}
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
	if deadline, has := ctx.Deadline(); has {
		if err := p.dispatcher.socket.SetWriteDeadline(deadline); err != nil {
			return err
		}
	} else if err := p.dispatcher.socket.SetWriteDeadline(time.Time{}); err != nil {
		return err
	}
	done := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		_ = p.dispatcher.socket.SetWriteDeadline(time.Now())
	})
	n, err := p.dispatcher.socket.WriteTo(packet, p.remote)
	if !stop() {
		<-done
	}
	if resetErr := p.dispatcher.socket.SetWriteDeadline(time.Time{}); err == nil && resetErr != nil {
		err = resetErr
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
func (p *udpPeer) stop() {
	p.stopOnce.Do(func() {
		close(p.closed)
		for {
			select {
			case packet := <-p.queue:
				clear(packet)
			default:
				return
			}
		}
	})
}

func (p *udpPeer) Close() error {
	p.stop()
	p.once.Do(func() {
		p.dispatcher.release(p)
	})
	return nil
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
	dispatcherCtx, cancelDispatcher := context.WithCancel(runCtx)
	dispatcher := newUDPDispatcher(dispatcherCtx, s.socket, transport.DefaultPacketSize)
	dispatcher.queueSize = s.sessionQueue
	dispatcher.onUnbound = func(packet []byte, remote net.Addr) {
		s.handleUDPUnbound(runCtx, packets, dispatcher, packet, remote)
	}
	dispatcher.start()
	defer func() {
		cancelDispatcher()
		_ = s.closeOwnedTransport()
		<-dispatcher.done
	}()

	select {
	case <-runCtx.Done():
		return nil
	case err := <-dispatcher.errs:
		if runCtx.Err() != nil {
			return nil
		}
		return err
	}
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
			s.handleUDPCandidate(runCtx, packets, peer, nil, dispatcher.errs)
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
		s.handleUDPCandidate(runCtx, packets, peer, prebound, dispatcher.errs)
	})
}

func (s *Server) handleUDPCandidate(runCtx context.Context, packets tunnel.PacketConn, peer *udpPeer, prebound *control.ServerPrebound, udpErr <-chan error) {
	sessionCtx, cancelSession := context.WithCancelCause(runCtx)
	candidateCtx, cancelCandidate := s.candidateContext(sessionCtx)
	session, err := s.handshake(candidateCtx, sessionCtx, cancelSession, peer, "udp", peer.remote.String(), true, prebound, udpErr)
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
