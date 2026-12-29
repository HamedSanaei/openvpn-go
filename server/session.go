package server

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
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

type sessionState uint8

const (
	sessionPending sessionState = iota
	sessionActive
	sessionClosing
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
	floatCandidates    chan udpFloatCandidate
	writeDeadline      time.Duration
	releaseReservation func()

	ctx    context.Context
	cancel context.CancelCauseFunc

	// Lifecycle metadata is protected by Server.sessionsMu.
	state          sessionState
	activated      bool
	connectedAt    time.Time
	endedAt        time.Time
	terminalReason string
	releaseOnce    sync.Once

	// Fixed-size per-session counters use atomics on the forwarding hot path.
	rxPackets            atomic.Uint64
	rxBytes              atomic.Uint64
	txPackets            atomic.Uint64
	txBytes              atomic.Uint64
	rekeys               atomic.Uint64
	invalidPayloadDrops  atomic.Uint64
	sourceOwnershipDrops atomic.Uint64
	authenticationDrops  atomic.Uint64
	outboundQueueDrops   atomic.Uint64
	earlyRekeyDrops      atomic.Uint64
	forwardingWriteDrops atomic.Uint64
	shutdownQueueDrops   atomic.Uint64

	outMu     sync.Mutex
	outClosed bool
}

// enqueueOutbound reports whether the selected session was still open for
// routing. A closed session rejects the packet without copying it or changing
// any session-local accounting after its final snapshot. An open session with
// a full queue accounts one queue-full drop and returns true so the caller does
// not misclassify it as a stale route miss.
func (s *serverSession) enqueueOutbound(packet []byte) bool {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if s.outClosed {
		return false
	}
	if len(s.outbound) == cap(s.outbound) {
		s.outboundQueueDrops.Add(1)
		return true // bounded nonblocking enqueue: one slow peer never stalls others
	}
	owned := bytes.Clone(packet)
	select {
	case s.outbound <- owned:
	default:
		clear(owned)
		s.outboundQueueDrops.Add(1)
	}
	return true
}

func (s *serverSession) markOutboundClosed() {
	s.outMu.Lock()
	s.outClosed = true
	s.outMu.Unlock()
}

func (s *serverSession) drainOutbound() int {
	s.markOutboundClosed()
	dropped := 0
	for {
		select {
		case packet := <-s.outbound:
			if packet != nil {
				clear(packet)
				dropped++
			}
		default:
			if dropped != 0 {
				s.shutdownQueueDrops.Add(uint64(dropped))
			}
			return dropped
		}
	}
}

func drainPacketChan(ch <-chan []byte) int {
	dropped := 0
	for {
		select {
		case packet := <-ch:
			if packet != nil {
				clear(packet)
				dropped++
			}
		default:
			return dropped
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

func (q *serverEarlyData) expire(now time.Time) int {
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
	return n
}

func (q *serverEarlyData) discard() int {
	dropped := len(q.frames)
	for _, frame := range q.frames {
		clear(frame.packet)
	}
	*q = serverEarlyData{}
	return dropped
}

func (q *serverEarlyData) add(packet []byte, now time.Time) (bool, int) {
	expired := q.expire(now)
	if len(q.frames) >= maxEarlyRekeyFrames || len(packet) > maxEarlyRekeyBytes-q.bytes {
		return false, expired
	}
	q.frames = append(q.frames, earlyFrame{packet: packet, deadline: now.Add(maxEarlyRekeyAge)})
	q.bytes += len(packet)
	return true, expired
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
	session      *serverSession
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
	sessionCtx, cancel := session.ctx, session.cancel
	if sessionCtx == nil {
		sessionCtx, cancel = context.WithCancelCause(ctx)
	}
	defer cancel(context.Canceled)
	fail := func(err error) {
		if err != nil {
			cancel(err)
		}
	}
	now := time.Now()
	plane := &dataPlane{
		server:   s,
		session:  session,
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
	// A typed rekey denial can race with peer transport teardown. Preserve it
	// so shutdown prefers the authenticated rejection over the teardown's
	// control.ErrTransport while the parent context remains live.
	var rekeyDenial error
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

	closeUnusedRekey := func(res serverRekeyResult) {
		if res.link != nil {
			res.link.Close()
		} else if res.stream != nil {
			res.stream.Close()
		}
		pending = nil
	}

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
				if errors.Is(res.err, tlscontrol.ErrAuth) || errors.Is(res.err, tlscontrol.ErrCertificate) {
					rekeyDenial = res.err
				}
				if res.stream != nil {
					res.stream.Close()
				}
				pending = nil
				fail(res.err)
				continue
			}
			if sessionCtx.Err() != nil {
				closeUnusedRekey(res)
				goto shutdown
			}
			promoteNow := time.Now()
			var holdPreviousUntil time.Time
			if !res.peerInitiated && !session.udp {
				holdPreviousUntil = promoteNow.Add(min(timedTCPTransmitHandoff, s.candidateLimit()))
			}
			promoted, err := plane.promoteRekeyResult(
				sessionCtx, res.keyID, res.keys, promoteNow.Add(serverRekeyOverlap),
				holdPreviousUntil, res.link.Info, promoteNow,
			)
			if !promoted && err == nil {
				closeUnusedRekey(res)
				goto shutdown
			}
			if err != nil {
				res.link.Close()
				pending = nil
				fail(err)
				continue
			}
			session.rekeys.Add(1)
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
		case tickNow := <-maintenance.C:
			plane.mu.Lock()
			plane.channel.Retire(tickNow)
			expiredEarly := plane.early.expire(tickNow)
			expired := plane.info.PingTimeout > 0 && tickNow.Sub(plane.lastRecv) >= plane.info.PingTimeout
			plane.mu.Unlock()
			if expiredEarly != 0 {
				session.earlyRekeyDrops.Add(uint64(expiredEarly))
			}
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
	s.unrouteSession(session, terminal)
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
				rekeyDenial = res.err
			}
		default:
		}
		if rekeyDenial != nil {
			terminal = rekeyDenial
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
	earlyDiscarded := plane.early.discard()
	plane.mu.Unlock()
	promotedDiscarded := drainPacketChan(plane.promoted)
	if earlyDiscarded+promotedDiscarded != 0 {
		session.earlyRekeyDrops.Add(uint64(earlyDiscarded + promotedDiscarded))
	}
	if floatDiscarded := drainUDPFloatCandidates(session.floatCandidates); floatDiscarded != 0 {
		s.udpFloatDrops.Add(uint64(floatDiscarded))
	}
	inboundQueuedDiscarded := drainPacketChan(session.mux.Data())
	if inboundQueuedDiscarded != 0 {
		session.shutdownQueueDrops.Add(uint64(inboundQueuedDiscarded))
	}
	if peer, ok := session.raw.(*udpPeer); ok {
		_ = peer.Close()
	}
	s.sessionsMu.Lock()
	if session.endedAt.IsZero() {
		session.endedAt = time.Now()
	}
	session.terminalReason = sessionTerminalReason(terminal)
	finalSnapshot := sessionSnapshotLocked(session)
	activated := session.activated
	s.sessionsMu.Unlock()
	if activated {
		s.deliverSessionClosed(finalSnapshot)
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

// promoteRekeyResult checks cancellation under the same plane lock that
// serializes key promotion, rejecting an already-observed canceled session
// without installing new keys or draining its early-frame queue for promotion.
func (d *dataPlane) promoteRekeyResult(ctx context.Context, keyID uint8, keys crypt.DataKeys, expires, holdPreviousUntil time.Time, info tlscontrol.Negotiation, now time.Time) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ctx.Err() != nil {
		return false, nil
	}
	if err := d.promoteLocked(keyID, keys, expires, holdPreviousUntil, info, ctx.Done(), now); err != nil {
		return false, err
	}
	return true, nil
}

// promoteLocked promotes one data generation and publishes its bounded batch
// of early frames atomically with respect to the inbound worker. The caller
// holds d.mu; channel publication is nonblocking and excess or canceled frames
// are cleared.
func (d *dataPlane) promoteLocked(keyID uint8, keys crypt.DataKeys, expires, holdPreviousUntil time.Time, info tlscontrol.Negotiation, canceled <-chan struct{}, now time.Time) error {
	err := d.channel.Promote(keyID, keys, expires)
	if err == nil {
		if !holdPreviousUntil.IsZero() {
			d.channel.HoldPreviousTransmit(holdPreviousUntil)
		}
		d.info = info
		d.pendingKeyID = 0
	}
	expired := d.early.expire(now)
	earlyFrames := d.early.frames
	d.early = serverEarlyData{}
	dropped := expired
	if err != nil {
		for i := range earlyFrames {
			clear(earlyFrames[i].packet)
		}
		dropped += len(earlyFrames)
		if d.session != nil && dropped != 0 {
			d.session.earlyRekeyDrops.Add(uint64(dropped))
		}
		return err
	}
	for i := range earlyFrames {
		packet := earlyFrames[i].packet
		select {
		case <-canceled:
			clear(packet)
			dropped++
			continue
		default:
		}
		select {
		case d.promoted <- packet:
		default:
			clear(packet)
			dropped++
		}
	}
	if d.session != nil && dropped != 0 {
		d.session.earlyRekeyDrops.Add(uint64(dropped))
	}
	return nil
}

type inboundDropKind uint8

const (
	inboundDropNone inboundDropKind = iota
	inboundDropAuthentication
	inboundDropInvalidPayload
	inboundDropSourceOwnership
)

type inboundOpenResult struct {
	plain     []byte
	keepalive bool
	deliver   bool
	due       bool
	err       error
	buffered  bool
	drop      inboundDropKind
}

// openInboundLocked authenticates and decodes packet while holding d.mu so
// key promotion/publication cannot interleave with a normal frame opening.
func (d *dataPlane) openInboundLocked(packet []byte, now time.Time) inboundOpenResult {
	plain, _, err := d.channel.OpenOwned(packet, now)
	if errors.Is(err, data.ErrKeyID) && d.pendingKeyID != 0 && len(packet) > 0 && packet[0]&7 == d.pendingKeyID {
		buffered, expired := d.early.add(packet, now)
		if d.session != nil {
			if expired != 0 {
				d.session.earlyRekeyDrops.Add(uint64(expired))
			}
			if !buffered {
				d.session.earlyRekeyDrops.Add(1)
			}
		}
		if !buffered {
			clear(packet)
		}
		return inboundOpenResult{buffered: true}
	}
	if err != nil {
		return inboundOpenResult{err: err, drop: inboundDropAuthentication}
	}
	keepalive := data.IsKeepalive(plain)
	due := d.channel.RekeyDue()
	if keepalive {
		d.lastRecv = now
		return inboundOpenResult{keepalive: true, due: due}
	}
	switch classifyServerInbound(plain, d.mtu, d.lease) {
	case inboundInvalidPayload:
		return inboundOpenResult{due: due, drop: inboundDropInvalidPayload}
	case inboundSourceOwnership:
		return inboundOpenResult{due: due, drop: inboundDropSourceOwnership}
	}
	d.lastRecv = now
	return inboundOpenResult{
		plain:   plain,
		deliver: true,
		due:     due,
	}
}

func (d *dataPlane) popPromotedLocked() ([]byte, bool) {
	for {
		select {
		case packet := <-d.promoted:
			if packet == nil {
				continue
			}
			return packet, true
		default:
			return nil, false
		}
	}
}

func (d *dataPlane) finishInbound(ctx context.Context, session *serverSession, packets tunnel.PacketConn, packet []byte, result inboundOpenResult, fail func(error)) {
	if result.buffered {
		return
	}
	if result.err != nil {
		session.authenticationDrops.Add(1)
		clear(packet)
		return // packet-local data drop; transport/control failures are terminal
	}
	if result.due {
		session.requestRekey()
	}
	switch result.drop {
	case inboundDropInvalidPayload:
		session.invalidPayloadDrops.Add(1)
	case inboundDropSourceOwnership:
		session.sourceOwnershipDrops.Add(1)
	}
	if result.keepalive || !result.deliver {
		clear(packet)
		return
	}
	if err := d.server.writeToTunnel(ctx, packets, result.plain); err != nil {
		session.forwardingWriteDrops.Add(1)
		clear(packet)
		if ctx.Err() == nil {
			fail(err)
		}
		return
	}
	session.rxPackets.Add(1)
	session.rxBytes.Add(uint64(len(result.plain)))
	clear(packet)
}

func (d *dataPlane) readNetwork(ctx context.Context, session *serverSession, packets tunnel.PacketConn, fail func(error)) {
	inbound := session.mux.Data()
	var retained []byte
	var pendingFloat *udpFloatCandidate
	// After a migration candidate is processed, give already-ready ordinary
	// bound traffic one deterministic opportunity before another candidate,
	// without blocking when only migration traffic is waiting.
	var preferBound bool
	defer func() {
		if retained != nil {
			clear(retained)
			session.shutdownQueueDrops.Add(1)
		}
		if pendingFloat != nil {
			clear(pendingFloat.packet)
			d.server.udpFloatDrops.Add(1)
		}
	}()
	for {
		if retained != nil {
			if ctx.Err() != nil {
				clear(retained)
				retained = nil
				session.shutdownQueueDrops.Add(1)
				return
			}
			// Re-check promoted frames under the same lock used for
			// promotion/publication before opening the retained normal frame.
			d.mu.Lock()
			if promoted, ok := d.popPromotedLocked(); ok {
				result := d.openInboundLocked(promoted, time.Now())
				d.mu.Unlock()
				d.finishInbound(ctx, session, packets, promoted, result, fail)
				continue
			}
			packet := retained
			result := d.openInboundLocked(packet, time.Now())
			retained = nil
			d.mu.Unlock()
			d.finishInbound(ctx, session, packets, packet, result, fail)
			continue
		}
		if pendingFloat != nil {
			if ctx.Err() != nil {
				clear(pendingFloat.packet)
				d.server.udpFloatDrops.Add(1)
				pendingFloat = nil
				return
			}
			d.mu.Lock()
			if promoted, ok := d.popPromotedLocked(); ok {
				result := d.openInboundLocked(promoted, time.Now())
				d.mu.Unlock()
				d.finishInbound(ctx, session, packets, promoted, result, fail)
				continue
			}
			// Process the queued migration candidate immediately after any
			// published promoted batch, before draining more normal frames.
			candidate := *pendingFloat
			pendingFloat = nil
			result, migrated := d.processUDPFloatCandidateLocked(ctx, session, candidate)
			d.mu.Unlock()
			if migrated {
				d.finishInbound(ctx, session, packets, candidate.packet, result, fail)
			} else {
				clear(candidate.packet)
			}
			preferBound = true
			continue
		}
		if preferBound {
			preferBound = false
			select {
			case packet := <-inbound:
				if packet != nil {
					retained = packet
					continue
				}
			default:
			}
		}
		if session.floatCandidates != nil {
			select {
			case candidate := <-session.floatCandidates:
				if candidate.packet == nil {
					continue
				}
				pendingFloat = &candidate
				continue
			default:
			}
		}
		select {
		case <-ctx.Done():
			return
		case packet := <-d.promoted:
			if packet == nil {
				continue
			}
			if ctx.Err() != nil {
				clear(packet)
				session.shutdownQueueDrops.Add(1)
				return
			}
			d.mu.Lock()
			result := d.openInboundLocked(packet, time.Now())
			d.mu.Unlock()
			d.finishInbound(ctx, session, packets, packet, result, fail)
		case packet := <-inbound:
			if packet == nil {
				continue
			}
			retained = packet
		case candidate := <-session.floatCandidates:
			if candidate.packet == nil {
				continue
			}
			pendingFloat = &candidate
		}
	}
}

func (d *dataPlane) writeNetwork(ctx context.Context, session *serverSession, writeDeadline time.Duration, fail func(error)) {
	keepalive := []byte(data.Keepalive)
	ticker := time.NewTicker(maintenanceInterval)
	defer ticker.Stop()
	var writeLimit control.WriteDeadline
	defer writeLimit.Close()
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-session.outbound:
			if packet == nil {
				continue
			}
			plainBytes := len(packet)
			err := d.writePacket(ctx, session, writeDeadline, &writeLimit, packet)
			clear(packet)
			if err != nil {
				session.forwardingWriteDrops.Add(1)
				if ctx.Err() == nil {
					fail(err)
				}
				return
			}
			session.txPackets.Add(1)
			session.txBytes.Add(uint64(plainBytes))
		case now := <-ticker.C:
			d.mu.Lock()
			pingDue := d.info.PingInterval > 0 && now.Sub(d.lastSent) >= d.info.PingInterval
			d.mu.Unlock()
			if pingDue {
				if err := d.writePacket(ctx, session, writeDeadline, &writeLimit, keepalive); err != nil {
					if ctx.Err() == nil {
						fail(err)
					}
					return
				}
			}
		}
	}
}

func (d *dataPlane) writePacket(ctx context.Context, session *serverSession, writeDeadline time.Duration, writeLimit *control.WriteDeadline, plain []byte) error {
	// The write gate, sealing and transport write share one finite deadline.
	// A timed-out write is terminal so a partial TCP frame or packet ID is
	// never reused.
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
	writeCtx, err := writeLimit.Arm(ctx, nil, writeDeadline)
	if err != nil {
		return err
	}
	err = session.mux.Write(writeCtx, packet)
	writeLimit.Disarm()
	if err != nil {
		return err
	}
	d.mu.Lock()
	d.lastSent = time.Now()
	d.frame = packet[:0]
	d.mu.Unlock()
	return nil
}

type inboundValidation uint8

const (
	inboundValid inboundValidation = iota
	inboundInvalidPayload
	inboundSourceOwnership
)

func classifyServerInbound(packet []byte, mtu int, lease addressLease) inboundValidation {
	if len(packet) < 20 || len(packet) > mtu || !data.IsIP(packet) {
		return inboundInvalidPayload
	}
	switch packet[0] >> 4 {
	case 4:
		if !lease.IPv4.IsValid() {
			return inboundSourceOwnership
		}
		var source [4]byte
		copy(source[:], packet[12:16])
		if netip.AddrFrom4(source) != lease.IPv4.Addr() {
			return inboundSourceOwnership
		}
		return inboundValid
	case 6:
		if !lease.IPv6.IsValid() || len(packet) < 40 {
			return inboundSourceOwnership
		}
		var source [16]byte
		copy(source[:], packet[8:24])
		if netip.AddrFrom16(source) != lease.IPv6.Addr() {
			return inboundSourceOwnership
		}
		return inboundValid
	default:
		return inboundInvalidPayload
	}
}

func validServerInbound(packet []byte, mtu int, lease addressLease) bool {
	return classifyServerInbound(packet, mtu, lease) == inboundValid
}
