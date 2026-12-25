package server

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	maintenanceInterval = 250 * time.Millisecond
	maxEarlyRekeyFrames = 16
	maxEarlyRekeyBytes  = 64 << 10
	maxEarlyRekeyAge    = time.Second
)

type serverSession struct {
	id                 uint64
	peerID             uint32
	network            string
	remote             string
	udp                bool
	raw                transport.PacketConn
	mux                *control.Mux
	link               *tlscontrol.ServerLink
	channel            *data.Channel
	info               tlscontrol.Negotiation
	identity           tlscontrol.ServerIdentity
	lease              addressLease
	mtu                int
	outbound           chan []byte
	rotate             chan struct{}
	udpErr             <-chan error
	writeDeadline      time.Duration
	releaseReservation func()

	outMu     sync.Mutex
	outClosed bool
}

func (s *serverSession) enqueueOutbound(packet []byte) {
	s.outMu.Lock()
	if s.outClosed {
		s.outMu.Unlock()
		return
	}
	if len(s.outbound) == cap(s.outbound) {
		s.outMu.Unlock()
		return // bounded nonblocking enqueue: one slow peer never stalls others
	}
	owned := bytes.Clone(packet)
	select {
	case s.outbound <- owned:
	default:
		clear(owned)
	}
	s.outMu.Unlock()
}

func (s *serverSession) markOutboundClosed() {
	s.outMu.Lock()
	s.outClosed = true
	s.outMu.Unlock()
}

func (s *serverSession) drainOutbound() {
	s.markOutboundClosed()
	for {
		select {
		case packet := <-s.outbound:
			if packet != nil {
				clear(packet)
			}
		default:
			return
		}
	}
}

func drainPacketChan(ch chan []byte) {
	for {
		select {
		case packet := <-ch:
			if packet != nil {
				clear(packet)
			}
		default:
			return
		}
	}
}

func (s *serverSession) requestRekey() {
	select {
	case s.rotate <- struct{}{}:
	default:
	}
}

type earlyFrame struct {
	packet   []byte
	deadline time.Time
}

type serverEarlyData struct {
	frames []earlyFrame
	bytes  int
}

func (q *serverEarlyData) expire(now time.Time) {
	n := 0
	for n < len(q.frames) && !now.Before(q.frames[n].deadline) {
		q.bytes -= len(q.frames[n].packet)
		clear(q.frames[n].packet)
		n++
	}
	if n != 0 {
		remaining := copy(q.frames, q.frames[n:])
		clear(q.frames[remaining:])
		q.frames = q.frames[:remaining]
	}
}

func (q *serverEarlyData) discard() {
	for _, frame := range q.frames {
		clear(frame.packet)
	}
	*q = serverEarlyData{}
}

func (q *serverEarlyData) add(packet []byte, now time.Time) bool {
	q.expire(now)
	if len(q.frames) >= maxEarlyRekeyFrames || len(packet) > maxEarlyRekeyBytes-q.bytes {
		return false
	}
	q.frames = append(q.frames, earlyFrame{packet: packet, deadline: now.Add(maxEarlyRekeyAge)})
	q.bytes += len(packet)
	return true
}

type serverControlEnd struct {
	link *tlscontrol.ServerLink
	err  error
}

type serverRekeyResult struct {
	keyID         uint8
	stream        *control.Stream
	link          *tlscontrol.ServerLink
	keys          crypt.DataKeys
	peerInitiated bool
	err           error
}

type dataPlane struct {
	mu           sync.Mutex
	server       *Server
	channel      *data.Channel
	info         tlscontrol.Negotiation
	lease        addressLease
	mtu          int
	lastSent     time.Time
	lastRecv     time.Time
	pendingKeyID uint8
	early        serverEarlyData
	promoted     chan []byte
	frame        []byte // owned by the single outbound writer
}

func (s *Server) runSession(ctx context.Context, packets tunnel.PacketConn, session *serverSession) {
	sessionCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(context.Canceled)
	fail := func(err error) {
		if err != nil {
			cancel(err)
		}
	}
	now := time.Now()
	plane := &dataPlane{
		server:   s,
		channel:  session.channel,
		info:     session.info,
		lease:    session.lease,
		mtu:      session.mtu,
		lastSent: now,
		lastRecv: now,
		promoted: make(chan []byte, maxEarlyRekeyFrames),
	}
	writeDeadline := session.writeDeadline
	if writeDeadline <= 0 {
		writeDeadline = defaultWriteDeadline
	}

	active := session.link
	var pending *control.Stream
	controlEnds := make(chan serverControlEnd, 2)
	rekeyResults := make(chan serverRekeyResult, 1)
	var workers sync.WaitGroup

	watch := func(link *tlscontrol.ServerLink) {
		workers.Go(func() {
			err := link.ReadUntilClosed()
			select {
			case controlEnds <- serverControlEnd{link: link, err: err}:
			case <-sessionCtx.Done():
			}
		})
	}
	watch(active)

	workers.Go(func() {
		plane.readNetwork(sessionCtx, session, packets, fail)
	})
	workers.Go(func() {
		plane.writeNetwork(sessionCtx, session, writeDeadline, fail)
	})

	startRekey := func(first control.Reset) {
		if pending != nil {
			if first.KeyID != 0 {
				session.mux.RelayReset(first)
			}
			return
		}
		plane.mu.Lock()
		nextID := data.NextKeyID(plane.channel.KeyID())
		if first.KeyID != 0 && first.KeyID != nextID {
			plane.mu.Unlock()
			return
		}
		plane.pendingKeyID = nextID
		currentInfo := plane.info
		plane.mu.Unlock()

		keepPrevious := first.KeyID == 0 && session.udp
		previous := active
		if !keepPrevious {
			previous.Close()
		}
		stream, err := session.mux.StartServerRekey(nextID, first)
		if err != nil {
			plane.mu.Lock()
			plane.pendingKeyID = 0
			plane.mu.Unlock()
			fail(err)
			return
		}
		pending = stream
		peerInitiated := first.KeyID != 0
		workers.Go(func() {
			rekeyCtx, cancelRekey := context.WithTimeout(sessionCtx, s.candidateLimit())
			defer cancelRekey()
			res := serverRekeyResult{keyID: nextID, stream: stream, peerInitiated: peerInitiated}
			if keepPrevious {
				if err := stream.WaitReady(rekeyCtx); err != nil {
					res.err = err
					select {
					case rekeyResults <- res:
					case <-sessionCtx.Done():
					}
					return
				}
				previous.Close()
			}
			res.link, res.err = tlscontrol.EstablishServerRekey(rekeyCtx, stream, s.serverRekeyOptions(session.network), currentInfo, session.identity)
			if res.err == nil {
				res.keys, res.err = res.link.DataKeys()
			}
			select {
			case rekeyResults <- res:
			default:
				if res.link != nil {
					res.link.Close()
				}
			}
		})
	}

	var nextRekey time.Time
	if s.rekeyInterval > 0 {
		nextRekey = now.Add(s.rekeyInterval)
	}
	maintenance := time.NewTicker(maintenanceInterval)
	defer maintenance.Stop()

	for {
		select {
		case <-sessionCtx.Done():
			goto shutdown
		case <-session.mux.Done():
			err := session.mux.Err()
			if err == nil {
				err = control.ErrTransport
			}
			fail(err)
		case reset := <-session.mux.Resets():
			startRekey(reset)
		case <-session.rotate:
			plane.mu.Lock()
			due := plane.channel.RekeyDue()
			plane.mu.Unlock()
			if due {
				startRekey(control.Reset{})
			}
		case res := <-rekeyResults:
			if res.err != nil {
				if res.stream != nil {
					res.stream.Close()
				}
				pending = nil
				fail(res.err)
				continue
			}
			promoteNow := time.Now()
			plane.mu.Lock()
			err := plane.channel.Promote(res.keyID, res.keys, promoteNow.Add(serverRekeyOverlap))
			if err == nil {
				if !res.peerInitiated && !session.udp {
					plane.channel.HoldPreviousTransmit(promoteNow.Add(min(timedTCPTransmitHandoff, s.candidateLimit())))
				}
				plane.info = res.link.Info
				plane.pendingKeyID = 0
			}
			plane.early.expire(promoteNow)
			earlyFrames := plane.early.frames
			plane.early = serverEarlyData{}
			plane.mu.Unlock()
			if err != nil {
				for _, f := range earlyFrames {
					clear(f.packet)
				}
				res.link.Close()
				pending = nil
				fail(err)
				continue
			}
			// Hand promoted early frames to the inbound worker without blocking
			// the supervisor on borrowed tunnel I/O.
			for _, f := range earlyFrames {
				select {
				case plane.promoted <- f.packet:
				case <-sessionCtx.Done():
					clear(f.packet)
				default:
					clear(f.packet)
				}
			}
			session.mux.Expect(res.stream, data.NextKeyID(res.keyID))
			active, pending = res.link, nil
			watch(active)
			if s.rekeyInterval > 0 {
				nextRekey = time.Now().Add(s.rekeyInterval)
			}
			if s.rekeyDone != nil {
				s.rekeyDone(session.id, res.keyID)
			}
		case end := <-controlEnds:
			if end.link == active && pending == nil {
				err := end.err
				if err == nil {
					err = control.ErrTransport
				}
				fail(err)
			}
		case err := <-session.udpErr:
			fail(err)
		case tickNow := <-maintenance.C:
			plane.mu.Lock()
			plane.channel.Retire(tickNow)
			plane.early.expire(tickNow)
			expired := plane.info.PingTimeout > 0 && tickNow.Sub(plane.lastRecv) >= plane.info.PingTimeout
			plane.mu.Unlock()
			if expired {
				fail(ErrPeerTimeout)
				continue
			}
			if s.rekeyInterval > 0 && pending == nil && !tickNow.Before(nextRekey) {
				startRekey(control.Reset{})
			}
		}
	}

shutdown:
	// If the server run context was already canceled (parent cancellation,
	// parent deadline, or explicit Close), preserve that shutdown cause over
	// teardown-induced transport errors emitted concurrently by sibling
	// cancel listeners (such as the UDP dispatcher context or owned-socket
	// close). While ctx remains live, worker failures (ErrPeerTimeout,
	// ErrRekeyUnsupported, data.ErrKeyLimit, control.ErrTransport, etc.) are
	// returned unmodified.
	terminal := context.Cause(sessionCtx)
	if ctx.Err() != nil {
		terminal = context.Cause(ctx)
	}
	if terminal == nil {
		terminal = ctx.Err()
	}
	cancel(terminal)
	// Stop tunnel routing and outbound enqueueing immediately while retaining
	// reservedCount, activeUsers, peerID, address lease and UDP endpoint
	// ownership until every session/rekey/forwarding worker has exited.
	s.unrouteSession(session)
	if pending != nil {
		pending.Close()
	}
	if active != nil {
		active.Close()
	}
	session.mux.Close()
	if peer, ok := session.raw.(*udpPeer); ok {
		peer.stop()
	} else {
		_ = session.raw.Close()
	}
	workers.Wait()
	if ctx.Err() == nil && errors.Is(terminal, control.ErrTransport) {
		select {
		case res := <-rekeyResults:
			if res.link != nil {
				res.link.Close()
			}
			if errors.Is(res.err, tlscontrol.ErrAuth) || errors.Is(res.err, tlscontrol.ErrCertificate) {
				terminal = res.err
			}
		default:
		}
	} else {
		select {
		case res := <-rekeyResults:
			if res.link != nil {
				res.link.Close()
			}
		default:
		}
	}
	session.drainOutbound()
	plane.mu.Lock()
	plane.early.discard()
	plane.mu.Unlock()
	drainPacketChan(plane.promoted)
	if peer, ok := session.raw.(*udpPeer); ok {
		_ = peer.Close()
	}
	if session.releaseReservation != nil {
		session.releaseReservation()
	}
	if s.sessionDone != nil {
		s.sessionDone(sessionExit{
			ID:     session.id,
			PeerID: session.peerID,
			UserID: session.identity.UserID,
			Err:    terminal,
		})
	}
}

func (d *dataPlane) readNetwork(ctx context.Context, session *serverSession, packets tunnel.PacketConn, fail func(error)) {
	inbound := session.mux.Data()
	for {
		// Drain promoted early-rekey frames ahead of newer mux packets to
		// preserve generation and replay ordering without blocking supervisor.
		select {
		case <-ctx.Done():
			return
		case packet := <-d.promoted:
			if packet != nil {
				d.processInbound(ctx, session, packets, packet, fail)
			}
			continue
		default:
		}
		select {
		case <-ctx.Done():
			return
		case packet := <-d.promoted:
			if packet != nil {
				d.processInbound(ctx, session, packets, packet, fail)
			}
		case packet := <-inbound:
			if packet != nil {
				d.processInbound(ctx, session, packets, packet, fail)
			}
		}
	}
}

func (d *dataPlane) processInbound(ctx context.Context, session *serverSession, packets tunnel.PacketConn, packet []byte, fail func(error)) {
	now := time.Now()
	d.mu.Lock()
	plain, _, err := d.channel.OpenOwned(packet, now)
	if errors.Is(err, data.ErrKeyID) && d.pendingKeyID != 0 && len(packet) > 0 && packet[0]&7 == d.pendingKeyID {
		buffered := d.early.add(packet, now)
		d.mu.Unlock()
		if !buffered {
			clear(packet)
		}
		return
	}
	keepalive, deliver, due := false, false, false
	if err == nil {
		keepalive = data.IsKeepalive(plain)
		deliver = !keepalive && validServerInbound(plain, d.mtu, d.lease)
		if keepalive || deliver {
			d.lastRecv = now
		}
		due = d.channel.RekeyDue()
	}
	d.mu.Unlock()
	if err != nil {
		clear(packet)
		return // packet-local data drop; transport/control failures are terminal
	}
	if due {
		session.requestRekey()
	}
	if keepalive || !deliver {
		clear(packet)
		return
	}
	if err := d.server.writeToTunnel(ctx, packets, plain); err != nil {
		clear(packet)
		if ctx.Err() != nil {
			return
		}
		fail(err)
		return
	}
	clear(packet)
}

func (d *dataPlane) writeNetwork(ctx context.Context, session *serverSession, writeDeadline time.Duration, fail func(error)) {
	keepalive := []byte(data.Keepalive)
	ticker := time.NewTicker(maintenanceInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-session.outbound:
			if packet == nil {
				continue
			}
			err := d.writePacket(ctx, session, writeDeadline, packet)
			clear(packet)
			if err != nil {
				if ctx.Err() == nil {
					fail(err)
				}
				return
			}
		case now := <-ticker.C:
			d.mu.Lock()
			pingDue := d.info.PingInterval > 0 && now.Sub(d.lastSent) >= d.info.PingInterval
			d.mu.Unlock()
			if pingDue {
				if err := d.writePacket(ctx, session, writeDeadline, keepalive); err != nil {
					if ctx.Err() == nil {
						fail(err)
					}
					return
				}
			}
		}
	}
}

func (d *dataPlane) writePacket(ctx context.Context, session *serverSession, writeDeadline time.Duration, plain []byte) error {
	// The write gate, sealing and transport write share one finite deadline.
	// A timed-out write is terminal so a partial TCP frame or packet ID is
	// never reused.
	writeCtx, cancel := context.WithTimeout(ctx, writeDeadline)
	defer cancel()
	d.mu.Lock()
	if d.frame == nil {
		d.frame = make([]byte, 0, d.mtu+data.Overhead)
	}
	packet, err := d.channel.SealInto(d.frame[:0], plain)
	due := err == nil && d.channel.RekeyDue()
	d.mu.Unlock()
	if due {
		session.requestRekey()
	}
	if err != nil {
		return err
	}
	if err := session.mux.Write(writeCtx, packet); err != nil {
		return err
	}
	d.mu.Lock()
	d.lastSent = time.Now()
	d.frame = packet[:0]
	d.mu.Unlock()
	return nil
}

func validServerInbound(packet []byte, mtu int, lease addressLease) bool {
	if len(packet) < 20 || len(packet) > mtu || !data.IsIP(packet) {
		return false
	}
	switch packet[0] >> 4 {
	case 4:
		if !lease.IPv4.IsValid() {
			return false
		}
		var source [4]byte
		copy(source[:], packet[12:16])
		return netip.AddrFrom4(source) == lease.IPv4.Addr()
	case 6:
		if !lease.IPv6.IsValid() || len(packet) < 40 {
			return false
		}
		var source [16]byte
		copy(source[:], packet[8:24])
		return netip.AddrFrom16(source) == lease.IPv6.Addr()
	default:
		return false
	}
}
