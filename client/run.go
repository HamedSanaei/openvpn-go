package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/hamedsanaei/openvpn-go/internal/cleanup"
	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/observability"
	"github.com/hamedsanaei/openvpn-go/internal/session"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// Run forwards complete IP packets between the authenticated session and
// device. It borrows device, which remains open on return. Run reconnects
// after transport loss under the configured retry policy and resumes
// forwarding on the same device. Cancel the context or call Close to stop.
func (c *Client) Run(ctx context.Context, device tunnel.PacketConn) error {
	return c.RunConfigured(ctx, device, nil)
}

// TunnelReason identifies the source of a tunnel configuration.
type TunnelReason uint8

const (
	TunnelInitial TunnelReason = iota
	TunnelReconnect
	TunnelPushUpdate
)

// TunnelGeneration identifies one adapter configuration. Number advances on
// live updates and reconnects. Connection matches the connection reports and
// advances only on reconnect. A soft rekey changes neither identifier.
type TunnelGeneration struct {
	Number     uint64
	Connection uint64
	Reason     TunnelReason
	Endpoint   Endpoint
	// RemoteAddr is the exact remote IP address of this connection's active
	// transport socket when reported by a trustworthy source (built-in direct
	// UDP/TCP sockets or custom dialers whose PacketConn implements PeerIP).
	// It is invalid for opaque custom dialers that do not expose PeerIP, even
	// when Endpoint.Host is a literal IP address.
	RemoteAddr netip.Addr
	Control    ControlInfo
}

// TunnelConfigurer prepares caller-owned tunnel state for one generation.
// Returning nil error acknowledges the configuration and permits forwarding.
// A returned rollback is called exactly once after forwarding stops or if
// the setup fails. It must restore any changes made even on partial failure.
// The context ends on live replacement, disconnect or stop. Both callbacks
// must return promptly and must not call Client.Close synchronously.
// A setup error can report uncertain teardown independently of its cause by
// implementing TunnelCleanupFailed() bool. The client reports that state as
// ErrTunnelCleanup and blocks reuse of the client. Reconcile the host
// resources before opening a new client.
type TunnelConfigurer func(context.Context, TunnelGeneration) (rollback func(), err error)

// ErrTunnelCleanup indicates that the tunnel configurator could not release
// all resources after setup. Run reports it alongside the primary outcome.
var ErrTunnelCleanup = errors.New("tunnel configuration cleanup failed")

// RunConfigured calls configure before any forwarding on each authenticated
// connection and each live update. With PushUpdate enabled, a non-nil
// configure is required. A rejection stops Run. The packet device is borrowed.
// If a session ended after Connect and before forwarding started, recovery
// uses that session's recorded failure and the configured retry policy.
func (c *Client) RunConfigured(ctx context.Context, device tunnel.PacketConn, configure TunnelConfigurer) error {
	if device == nil {
		return configError("tunnel")
	}
	if c.config.PushUpdate && configure == nil {
		return configError("tunnel configurator")
	}
	c.mu.Lock()
	active := c.liveConnection()
	if err := c.operationError(ctx, "run"); err != nil {
		c.mu.Unlock()
		return err
	}
	if c.run != nil || c.attempt != nil {
		c.mu.Unlock()
		return &Error{Op: "run", Code: CodeBusy}
	}
	handoff := c.beforeRun
	if active == nil && handoff == nil {
		c.mu.Unlock()
		return &Error{Op: "run", Code: CodeNotConnected}
	}

	runCtx, cancel := context.WithCancel(ctx)
	run := &operation{cancel: cancel, done: make(chan struct{})}
	c.run = run
	c.beforeRun = nil
	c.mu.Unlock()
	defer c.finish(run, &c.run)

	if active == nil {
		var err error
		active, err = c.recoverSession(runCtx, handoff.position, handoff.candidate, handoff.result)
		if err != nil {
			return err
		}
	}
	inbound := make([]byte, c.config.MaxPacketSize)
	outbound := make([]byte, c.config.MaxPacketSize)
	for {
		result := c.forwardGeneration(runCtx, device, active, configure, inbound, outbound)
		result, stopped := c.endSession(runCtx, active, result)
		if result.tunnelCleanupFailed {
			if stopped == nil {
				stopped = result.err
			}
			return errors.Join(stopped, ErrTunnelCleanup)
		}
		if stopped != nil {
			return stopped
		}
		var err error
		active, err = c.recoverSession(runCtx, active.position, active.candidate, result)
		if err != nil {
			return err
		}
	}
}

type runHandoff struct {
	candidate candidateCursor
	position  int
	result    forwardingError
}

func (c *Client) recoverSession(ctx context.Context, position int, candidate candidateCursor, result forwardingError) (*connection, error) {
	if !result.fromSession || c.config.Retry.DisableReconnect {
		return nil, result.err
	}
	if result.err.Code == CodeAuthentication {
		failure := result.authFailure
		if failure == nil || c.config.Retry.AuthRetry == AuthRetryNone {
			return nil, result.err
		}
		return c.establish(ctx, position, true, CodeAuthentication, failure, candidate)
	}
	if !canRecover(result.err.Code) {
		return nil, result.err
	}
	next := (position + 1) % len(c.order)
	if result.sameEndpoint || result.err.Code == CodeCapacity {
		next = position
	}
	return c.establish(ctx, next, true, result.err.Code, nil, candidateCursor{})
}

func (c *Client) forwardGeneration(ctx context.Context, device tunnel.PacketConn, active *connection, configure TunnelConfigurer, inbound, outbound []byte) forwardingError {
	if configure == nil {
		return c.forwardSession(ctx, device, active, inbound, outbound)
	}
	if c.config.PushUpdate {
		if source, ok := active.link.(interface {
			TunnelUpdates() <-chan tunnel.Configuration
		}); ok {
			active.updates = source.TunnelUpdates()
		}
		if active.updates == nil {
			return forwardingError{err: &Error{Op: "configure tunnel", Code: CodeProtocol}}
		}
	}
	var update *tunnel.Configuration
	for {
		result := c.forwardConfigured(ctx, device, active, configure, inbound, outbound, update)
		if result.update == nil {
			return result
		}
		// Both packet workers and the old rollback have completed.
		update = result.update
	}
}

func (c *Client) forwardConfigured(ctx context.Context, device tunnel.PacketConn, active *connection, configure TunnelConfigurer, inbound, outbound []byte, update *tunnel.Configuration) (result forwardingError) {
	// A previously staged update can outlive the session during rollback.
	if update != nil {
		c.mu.Lock()
		live := c.liveConnection() == active
		c.mu.Unlock()
		if !live || ctx.Err() != nil {
			return forwardingError{err: &Error{Op: "configure tunnel", Code: CodeNetwork}, fromSession: true}
		}
	}
	info, ok := controlInfo(active)
	if !ok {
		return forwardingError{err: &Error{Op: "configure tunnel", Code: CodeTunnel}}
	}
	generationCtx, cancel := context.WithCancel(ctx)
	var watcher sync.WaitGroup
	if status, ok := active.link.(sessionStatus); ok {
		watcher.Go(func() {
			select {
			case <-status.Done():
				cancel()
			case <-generationCtx.Done():
			}
		})
	}
	var rollback func()
	defer func() {
		// A caller can request a restart while rollback is still running.
		// Remember whether the generation already had an independent outcome.
		result.beforeStop = result.beforeStop || ctx.Err() == nil
		cancel()
		watcher.Wait()
		if rollback != nil {
			rollback()
		}
	}()
	reason := TunnelInitial
	if update != nil {
		c.tunnelUpdates++
		reason = TunnelPushUpdate
		info.Tunnel = *update
	} else if active.generation > 1 {
		reason = TunnelReconnect
	}
	var remoteAddr netip.Addr
	if active.candidate.socketPeer.IsValid() {
		remoteAddr = active.candidate.socketPeer.Unmap()
	}
	generation := TunnelGeneration{
		Number: active.generation + c.tunnelUpdates, Connection: active.generation, Reason: reason,
		Endpoint: c.config.Endpoints[active.index], RemoteAddr: remoteAddr, Control: info,
	}
	var err error
	if generationCtx.Err() == nil {
		rollback, err = configure(generationCtx, generation)
	}
	outcome, ok := errors.AsType[interface {
		error
		TunnelCleanupFailed() bool
	}](err)
	cleanupFailed := ok && outcome.TunnelCleanupFailed()
	if cleanupFailed || err != nil && !errors.Is(err, generationCtx.Err()) {
		return forwardingError{err: &Error{Op: "configure tunnel", Code: CodeTunnel},
			tunnelRejected: true, tunnelCleanupFailed: cleanupFailed}
	}
	if generationCtx.Err() != nil {
		return forwardingError{err: &Error{Op: "configure tunnel", Code: CodeNetwork}, fromSession: true}
	}
	if update != nil {
		c.mu.Lock()
		if c.liveConnection() != active || generationCtx.Err() != nil {
			c.mu.Unlock()
			return forwardingError{err: &Error{Op: "configure tunnel", Code: CodeNetwork}, fromSession: true}
		}
		active.acknowledged = update
		c.mu.Unlock()
	}
	// Loss cancels the configurator and its DNS sockets immediately.
	// Packet forwarding observes the session's own error so a canceled
	// device read cannot hide a reconnectable transport loss.
	return c.forwardSession(ctx, device, active, inbound, outbound)
}

func (c *Client) endSession(ctx context.Context, active *connection, result forwardingError) (forwardingError, error) {
	beforeStop := result.beforeStop || ctx.Err() == nil
	c.mu.Lock()
	ownsSession := c.active == active
	if ownsSession {
		c.active, c.closing = nil, active
	}
	c.mu.Unlock()

	var cleanupFailed bool
	if ownsSession {
		cleanupFailed = failedCleanup(active.link.Close())
		// A session can cancel I/O to release a blocked writer before the
		// writer sees the typed shutdown cause. Close joins session cleanup.
		// A peer decision during rollback must never restart a rejected setup.
		if link, ok := active.link.(sessionStatus); ok {
			if cause := link.Err(); cause != nil {
				code := packetErrorCode(cause, CodeNetwork)
				peer := forwardError("session", cause, true)
				if (!result.tunnelRejected || code == CodeSessionExpired) && code != CodeCanceled && (result.fromSession && forwardPriority(peer) >= forwardPriority(result) ||
					peerTerminal(code)) {
					peer.tunnelCleanupFailed = result.tunnelCleanupFailed
					result = peer
				}
			}
		}
		if cleanupFailed && result.err != nil && canRecover(result.err.Code) {
			result.err = &Error{Op: "close session", Code: CodeCleanup}
		}
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	stopped := c.operationError(ctx, "run")
	// A late cancellation must not turn a terminal rejection into a
	// retryable stop. Preserve Close and errors caused by cancellation.
	terminal := (beforeStop || peerTerminal(result.err.Code)) && stopped != nil && errorCode(stopped) != CodeClosed &&
		!canRecover(result.err.Code) && result.err.Code != CodeCanceled && result.err.Code != CodeCleanup
	if terminal {
		// Return directly, without entering a fresh retry sequence on a
		// canceled context that would mask this error again.
		stopped = result.err
	}
	if result.tunnelCleanupFailed {
		active.cleanupFailed, c.cleanupFailed = true, true
	}
	if ownsSession {
		active.cleanupFailed = active.cleanupFailed || cleanupFailed
		c.cleanupFailed = c.cleanupFailed || cleanupFailed
		var code ErrorCode
		if stopped == nil || terminal {
			c.state = StateIdle
			code = result.err.Code
		}
		c.disconnected(active, code)
	}
	return result, stopped
}

type forwardingError struct {
	update              *tunnel.Configuration
	err                 *Error
	beforeStop          bool
	authFailure         *tlscontrol.AuthFailure
	fromSession         bool
	sameEndpoint        bool
	tunnelRejected      bool
	tunnelCleanupFailed bool
}

func (c *Client) forwardSession(ctx context.Context, device tunnel.PacketConn, active *connection, inbound, outbound []byte) forwardingError {
	// A server may have sent updates while setup or rollback was pending.
	// Do not start forwarding on a superseded configuration.
	select {
	case next := <-active.updates:
		return forwardingError{update: &next}
	default:
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Stop packet intake and device I/O on a live update. A session write
	// already in progress must finish its TCP frame under the session's
	// write deadline. Parent cancellation still interrupts the whole run.
	readCtx, stopReads := ctx, cancel
	if active.updates != nil {
		readCtx, stopReads = context.WithCancel(ctx)
		defer stopReads()
	}
	status, _ := active.link.(sessionStatus)
	var done <-chan struct{}
	deviceWriteCtx := readCtx
	var stopDeviceWrites context.CancelFunc
	if status != nil {
		done = status.Done()
		deviceWriteCtx, stopDeviceWrites = context.WithCancel(readCtx)
		defer stopDeviceWrites()
	}
	results := make(chan forwardingError, 2)
	var workers sync.WaitGroup
	workers.Go(func() {
		results <- forward(readCtx, deviceWriteCtx, device, active.link, inbound, true, &c.recv, &active.recv, &c.packetDrops)
	})
	workers.Go(func() {
		results <- forward(readCtx, ctx, active.link, device, outbound, false, &c.sent, &active.sent, &c.packetDrops)
	})
	var result forwardingError
	var update *tunnel.Configuration
	select {
	case result = <-results:
	case <-done:
		cause := status.Err()
		code := packetErrorCode(cause, CodeNetwork)
		if peerTerminal(code) || code == CodeProtocol {
			cancel()
		} else {
			// A session read can still report a more specific transport
			// failure. If it already finished, unblock the device write
			// so neither worker needs new device traffic to make progress.
			stopDeviceWrites()
		}
		result = <-results
		if cause != nil && result.err.Code == CodeCanceled {
			result = forwardError("session", cause, true)
		}
	case next := <-active.updates:
		update = &next
		stopReads()
		result = <-results
	}
	result.beforeStop = ctx.Err() == nil
	if update == nil || result.err.Code != CodeCanceled {
		cancel()
	}
	workers.Wait()
	other := <-results
	if forwardPriority(other) > forwardPriority(result) {
		other.beforeStop = result.beforeStop
		return other
	}
	if update != nil && result.err.Code == CodeCanceled && ctx.Err() == nil {
		return forwardingError{update: update}
	}
	return result
}

func peerTerminal(code ErrorCode) bool {
	return code == CodeAuthentication || code == CodePeerStopped || code == CodeSessionExpired
}

func forwardPriority(failure forwardingError) int {
	switch {
	case failure.err.Code == CodeCanceled:
		return 0
	case failure.fromSession && peerTerminal(failure.err.Code):
		return 4
	case !failure.fromSession:
		return 3
	case !canRecover(failure.err.Code):
		return 2
	default:
		return 1
	}
}

func forward(ctx, writeCtx context.Context, dst, src tunnel.PacketConn, packet []byte, readsSession bool, total, generation *observability.Traffic, localDrops *atomic.Uint64) forwardingError {
	defer clear(packet)
	incoming, _ := src.(*session.Session)
	for ctx.Err() == nil {
		n, err := src.ReadPacket(ctx, packet)
		if err != nil {
			if !readsSession && errors.Is(err, io.ErrShortBuffer) {
				localDrops.Add(1)
				continue
			}
			return forwardIOError(ctx, "read packet", err, readsSession)
		}
		if n <= 0 || n > len(packet) {
			return forwardError("read packet", data.ErrPacket, readsSession)
		}
		if err := ctx.Err(); err != nil {
			return forwardError("forward", err, readsSession)
		}
		if err := dst.WritePacket(writeCtx, packet[:n]); err != nil {
			if tunnel.IsMTUExceeded(err) || !readsSession && errors.Is(err, tunnel.ErrInvalidPacket) {
				localDrops.Add(1)
				continue
			}
			return forwardIOError(writeCtx, "write packet", err, !readsSession)
		}
		if readsSession && incoming != nil {
			incoming.RecordDelivery(n)
		}
		total.Add(n)
		generation.Add(n)
	}
	return forwardError("forward", ctx.Err(), readsSession)
}

func forwardIOError(ctx context.Context, op string, err error, fromSession bool) forwardingError {
	if !fromSession && ctx.Err() != nil &&
		(errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, io.EOF) ||
			contextCode(err, CodeTunnel) != CodeTunnel) {
		err = ctx.Err()
	}
	return forwardError(op, err, fromSession)
}

func failedCleanup(err error) bool {
	return cleanup.Failed(err)
}

func forwardError(op string, err error, fromSession bool) forwardingError {
	code := contextCode(err, CodeTunnel)
	if fromSession {
		code = packetErrorCode(err, CodeNetwork)
	}
	authFailure, _ := errors.AsType[*tlscontrol.AuthFailure](err)
	return forwardingError{
		err: &Error{Op: op, Code: code}, authFailure: authFailure, fromSession: fromSession,
		sameEndpoint: fromSession && errors.Is(err, tlscontrol.ErrPeerRestartSame),
	}
}

func packetErrorCode(err error, fallback ErrorCode) ErrorCode {
	if failure, ok := errors.AsType[*Error](err); ok && failure.Code == CodeCapacity {
		return CodeCapacity
	}
	switch {
	case errors.Is(err, tlscontrol.ErrAuth):
		return CodeAuthentication
	case errors.Is(err, tlscontrol.ErrCertificate):
		return CodeCertificate
	case errors.Is(err, tlscontrol.ErrPeerRestart), errors.Is(err, tlscontrol.ErrPeerRestartSame):
		return CodePeerRestart
	case errors.Is(err, session.ErrSessionExpired):
		return CodeSessionExpired
	case errors.Is(err, tlscontrol.ErrPeerStopped):
		return CodePeerStopped
	case errors.Is(err, control.ErrProtection):
		return CodeConfig
	case errors.Is(err, data.ErrKeyLimit):
		return CodeKeyExhausted
	case errors.Is(err, data.ErrPacket), errors.Is(err, crypt.ErrDataKeys),
		errors.Is(err, tlscontrol.ErrNegotiation):
		return CodeProtocol
	}
	if code := contextCode(err, ""); code != "" {
		return code
	}
	switch {
	case errors.Is(err, control.ErrTransport), errors.Is(err, control.ErrRetransmit),
		errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.ErrClosedPipe),
		errors.Is(err, net.ErrClosed):
		return CodeNetwork
	case errors.Is(err, session.ErrRekey), errors.Is(err, control.ErrReliable),
		errors.Is(err, transport.ErrPacketTooLarge), errors.Is(err, transport.ErrEmptyPacket), errors.Is(err, io.ErrShortBuffer):
		return CodeProtocol
	default:
		return fallback
	}
}
