package server

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
)

// ErrSessionDisconnected is the stable terminal cause used when a caller
// requests targeted termination through DisconnectSession or DisconnectUser.
var ErrSessionDisconnected = errors.New("OpenVPN server session disconnected")

var errServerSessionPolicy = errors.New("OpenVPN server session policy denied")

// SessionPolicy optionally applies caller-owned account policy after
// authentication and reservation, and before initial PUSH_REPLY/data
// activation and before installing rekey data keys. Returning an error denies
// the operation; arbitrary error text is never exposed to the peer. Implementations
// must honor context cancellation, return promptly, be concurrency-safe, and
// must not call blocking Server lifecycle methods.
type SessionPolicy func(ctx context.Context, userID string) error

// SessionSnapshot is a detached, value-only view of one server session.
// Live counters use the server's perspective: RX counts authenticated client
// packets successfully written to the borrowed tunnel; TX counts server tunnel
// packets successfully written to the client transport. Those transport writes
// do not prove remote application receipt. Repeated snapshots are cumulative;
// aggregate them by delta using the server-instance identity and stable ID,
// never by summing cumulative values directly. A final snapshot delivered to
// OnSessionClosed is immutable: closed-owner rejections are server-level route
// misses and never mutate session-local counters after final accounting.
type SessionSnapshot struct {
	// ID is stable across rekey and is local to this Server instance. It is
	// never reused during the lifetime of the server instance.
	ID      uint64
	UserID  string
	PeerID  uint32
	IPv4    netip.Addr
	IPv6    netip.Addr
	Network string
	Online  bool
	// ConnectedAt is set when the session becomes active; it is zero for an
	// authorized pending session that never completed activation.
	ConnectedAt time.Time
	// EndedAt is set when shutdown starts and is present on final snapshots.
	EndedAt time.Time

	// RX counts authenticated client IP packets successfully written to the
	// borrowed tunnel; TX counts server tunnel IP packets successfully written
	// to the client transport. Bytes are plaintext inner IP packet lengths.
	// Keepalive packets and unsuccessful writes are excluded.
	RXPackets uint64
	RXBytes   uint64
	TXPackets uint64
	TXBytes   uint64
	// Rekeys counts successful data-key promotions on this session, excluding
	// initial key installation, failed exchanges and reconnects.
	Rekeys uint64

	// Drop counters are cumulative fixed-size counters for packet-local data
	// failures, identity/authorization failures and bounded queue or shutdown
	// discard paths. They are mutually exclusive with RX/TX success counters.
	InvalidPayloadDrops  uint64
	SourceOwnershipDrops uint64
	AuthenticationDrops  uint64
	InboundQueueDrops    uint64
	OutboundQueueDrops   uint64
	EarlyRekeyDrops      uint64
	ForwardingWriteDrops uint64
	ShutdownQueueDrops   uint64

	// TerminalReason is a bounded, non-sensitive classification of the
	// terminal cause. It is empty for live or pending sessions.
	TerminalReason string
}

// ServerStats reports bounded server-level accounting that is not attributable
// to one authenticated user.
type ServerStats struct {
	// InvalidTunnelInputDrops counts malformed or oversized packets read from
	// the caller-owned tunnel before destination routing.
	InvalidTunnelInputDrops uint64
	// RouteMissDrops counts valid local tunnel packets with no usable current
	// destination owner: either no registered owner, or a route lookup that
	// selected an owner which was already closed before enqueue. Unknown
	// destinations are never broadcast and stale decisions are never redirected
	// to a newly allocated owner of the same address.
	RouteMissDrops uint64
	// SessionCallbackFailures counts recovered panics from OnSessionClosed.
	SessionCallbackFailures uint64
	// UDPQueueFullDrops counts raw datagrams rejected by a full per-endpoint
	// receive queue before the mux. These may be control or data packets for
	// pending or established peers, so they are never charged to a session.
	UDPQueueFullDrops uint64
	// UDPQueueShutdownDrops counts raw datagrams drained from those queues at
	// shutdown or rejected while a stopped peer still owns its endpoint.
	UDPQueueShutdownDrops uint64
	// UDPFloatChecks counts actual migration-specific AEAD openings attempted
	// on queued UDP Float candidates that passed cheap endpoint, session,
	// collision and current-generation freshness filters.
	UDPFloatChecks uint64
	// UDPFloatMigrations counts successful atomic UDP endpoint ownership
	// changes authorized by an authenticated fresh current-generation packet.
	UDPFloatMigrations uint64
	// UDPFloatDrops counts rejected UDP Float candidates once per candidate,
	// including transport/slot/budget admission rejections, expired candidates,
	// ineligible or canceled sessions, freshness/collision failures, failed
	// authentication, malformed or source-spoofed plaintext, and shutdown
	// discard. It excludes packets rejected by normal transport length limits
	// and normal endpoint data processing.
	UDPFloatDrops uint64
}

// Sessions returns detached snapshots of current pending, active and closing
// lifecycle records in stable session ID order. Completed records are removed
// after final accounting delivery and reservation release.
func (s *Server) Sessions() []SessionSnapshot {
	s.sessionsMu.RLock()
	out := make([]SessionSnapshot, 0, len(s.sessions))
	for _, session := range s.sessions {
		out = append(out, sessionSnapshotLocked(session))
	}
	s.sessionsMu.RUnlock()
	slices.SortFunc(out, func(a, b SessionSnapshot) int {
		switch {
		case a.ID < b.ID:
			return -1
		case a.ID > b.ID:
			return 1
		default:
			return 0
		}
	})
	return out
}

// DisconnectSession requests termination of only the identified live or
// authorized pending session. It returns true only when this call accepted a
// new disconnect request. It does not wait for worker cleanup; the final
// OnSessionClosed notification (or Sessions removal) is the completion
// boundary.
func (s *Server) DisconnectSession(sessionID uint64) bool {
	s.sessionsMu.Lock()
	session := s.sessions[sessionID]
	if session == nil || session.state == sessionClosing || session.cancel == nil ||
		session.ctx != nil && session.ctx.Err() != nil {
		s.sessionsMu.Unlock()
		return false
	}
	session.state = sessionClosing
	cancel := session.cancel
	s.sessionsMu.Unlock()
	cancel(ErrSessionDisconnected)
	return true
}

// DisconnectUser requests termination of every existing session whose stable
// authenticated user identity matches userID, including authorized pending
// sessions. It returns the number of newly accepted requests. The scan is
// bounded by the existing session reservation limit.
func (s *Server) DisconnectUser(userID string) int {
	if userID == "" {
		return 0
	}
	s.sessionsMu.Lock()
	var cancels []context.CancelCauseFunc
	for _, session := range s.sessions {
		if session.identity.UserID != userID || session.state == sessionClosing || session.cancel == nil ||
			session.ctx != nil && session.ctx.Err() != nil {
			continue
		}
		session.state = sessionClosing
		cancels = append(cancels, session.cancel)
	}
	s.sessionsMu.Unlock()
	for _, cancel := range cancels {
		cancel(ErrSessionDisconnected)
	}
	return len(cancels)
}

// Stats returns a snapshot of bounded server-level drop and callback-failure
// counters that are not attributable to one authenticated session.
func (s *Server) Stats() ServerStats {
	return ServerStats{
		InvalidTunnelInputDrops: s.invalidTunnelInputDrops.Load(),
		RouteMissDrops:          s.routeMissDrops.Load(),
		SessionCallbackFailures: s.sessionCallbackFailures.Load(),
		UDPQueueFullDrops:       s.udpQueueDrops.full.Load(),
		UDPQueueShutdownDrops:   s.udpQueueDrops.shutdown.Load(),
		UDPFloatChecks:          s.udpFloatChecks.Load(),
		UDPFloatMigrations:      s.udpFloatMigrations.Load(),
		UDPFloatDrops:           s.udpFloatDrops.Load(),
	}
}

func sessionSnapshotLocked(session *serverSession) SessionSnapshot {
	var ipv4, ipv6 netip.Addr
	if session.lease.IPv4.IsValid() {
		ipv4 = session.lease.IPv4.Addr()
	}
	if session.lease.IPv6.IsValid() {
		ipv6 = session.lease.IPv6.Addr()
	}
	var inboundQueueDrops uint64
	if session.mux != nil {
		inboundQueueDrops = session.mux.DataQueueStats().Dropped
	}
	return SessionSnapshot{
		ID:                   session.id,
		UserID:               session.identity.UserID,
		PeerID:               session.peerID,
		IPv4:                 ipv4,
		IPv6:                 ipv6,
		Network:              session.network,
		Online:               session.state == sessionActive,
		ConnectedAt:          session.connectedAt,
		EndedAt:              session.endedAt,
		RXPackets:            session.rxPackets.Load(),
		RXBytes:              session.rxBytes.Load(),
		TXPackets:            session.txPackets.Load(),
		TXBytes:              session.txBytes.Load(),
		Rekeys:               session.rekeys.Load(),
		InvalidPayloadDrops:  session.invalidPayloadDrops.Load(),
		SourceOwnershipDrops: session.sourceOwnershipDrops.Load(),
		AuthenticationDrops:  session.authenticationDrops.Load(),
		InboundQueueDrops:    inboundQueueDrops,
		OutboundQueueDrops:   session.outboundQueueDrops.Load(),
		EarlyRekeyDrops:      session.earlyRekeyDrops.Load(),
		ForwardingWriteDrops: session.forwardingWriteDrops.Load(),
		ShutdownQueueDrops:   session.shutdownQueueDrops.Load(),
		TerminalReason:       session.terminalReason,
	}
}

func sessionTerminalReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrSessionDisconnected):
		return "disconnected"
	case errors.Is(err, tlscontrol.ErrAuth), errors.Is(err, tlscontrol.ErrCertificate):
		return "authentication_failed"
	case errors.Is(err, tlscontrol.ErrNegotiation):
		return "negotiation_failed"
	case errors.Is(err, ErrPeerTimeout):
		return "peer_timeout"
	case errors.Is(err, data.ErrKeyLimit):
		return "key_limit"
	case errors.Is(err, ErrClosed):
		return "server_closed"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, control.ErrTransport), errors.Is(err, control.ErrReliable):
		return "transport_error"
	default:
		return "error"
	}
}

func (s *Server) deliverSessionClosed(snapshot SessionSnapshot) {
	callback := s.onSessionClosed
	if callback == nil {
		return
	}
	defer func() {
		if recover() != nil {
			s.sessionCallbackFailures.Add(1)
		}
	}()
	callback(snapshot)
}

// contextCancellationCause returns the preserved cancellation cause when ctx is
// already observable as canceled or expired.
func contextCancellationCause(ctx context.Context) error {
	if ctx == nil || ctx.Err() == nil {
		return nil
	}
	if cause := context.Cause(ctx); cause != nil {
		return cause
	}
	return ctx.Err()
}

func callSessionPolicy(ctx context.Context, policy SessionPolicy, userID string) (err error) {
	if cause := contextCancellationCause(ctx); cause != nil {
		return cause
	}
	if policy == nil {
		return nil
	}
	func() {
		defer func() {
			if recover() != nil {
				err = errServerSessionPolicy
			}
		}()
		err = policy(ctx, userID)
	}()
	if cause := contextCancellationCause(ctx); cause != nil {
		return cause
	}
	if err != nil {
		return tlscontrol.ErrAuth
	}
	return nil
}

func (s *Server) checkSessionPolicy(ctx context.Context, userID string) error {
	return callSessionPolicy(ctx, s.sessionPolicy, userID)
}
