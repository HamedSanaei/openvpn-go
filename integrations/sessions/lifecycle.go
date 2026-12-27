package sessions

import (
	"context"

	"github.com/hamedsanaei/openvpn-go/client"
)

// WaitReady waits for an authenticated generation whose tunnel configuration
// has succeeded. During reconnect it waits for the next generation. Canceling
// ctx affects only this wait. If the lease ends, the error carries its final
// client code. Use Wait for the full result, including cleanup status.
func (l *Lease) WaitReady(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		// The session can finish before its watcher cancels the generation.
		if l.ready != nil && l.ready.Err() == nil && l.client.State() == client.StateConnected {
			l.mu.Unlock()
			return nil
		}
		if l.nextReady == nil {
			l.nextReady = make(chan struct{})
		}
		next := l.nextReady
		l.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-l.done:
			code := l.result
			if code == "" {
				code = client.CodeNotConnected
			}
			return &client.Error{Op: "wait ready", Code: code}
		case <-next:
			// Recheck in case this generation already disconnected.
		}
	}
}

func (l *Lease) observeReady(configure client.TunnelConfigurer) client.TunnelConfigurer {
	return func(ctx context.Context, gen client.TunnelGeneration) (rollback func(), err error) {
		if configure != nil {
			rollback, err = configure(ctx, gen)
		}
		if err == nil && ctx.Err() == nil {
			l.mu.Lock()
			l.ready = ctx
			if l.nextReady != nil {
				close(l.nextReady)
				l.nextReady = nil
			}
			l.mu.Unlock()
		}
		return rollback, err
	}
}

// CanReadmit reports whether a completed lease ended with clean teardown
// and a cancellation or recoverable transport outcome.
func (s Status) CanReadmit() bool {
	if !s.Done || s.Cleanup.DeviceFailed || s.Cleanup.ClientFailed {
		return false
	}
	switch s.Code {
	case client.CodeCanceled, client.CodeNetwork, client.CodeTimeout, client.CodePeerRestart:
		return true
	default:
		return false
	}
}

// Restart stops the current lease, waits for cleanup, then requests fresh
// admission with the same ID and adapter reservation. As in Start, ctx owns
// the new lease. An accepted stop is permanent even if ctx expires or admission
// fails. A stopped, stale or concurrently restarting lease returns ErrInactive.
func (m *Manager) Restart(ctx context.Context, old *Lease, config client.Config, open DeviceFactory) (*Lease, error) {
	if old == nil || open == nil {
		return nil, ErrConfig
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	if m.leases[old.id] != old || old.restarting {
		m.mu.Unlock()
		return nil, ErrInactive
	}
	// Claim this exact lease under the admission lock. Cancel and wait
	// outside the lock so cleanup can release the reservation.
	select {
	case <-old.stopping:
		m.mu.Unlock()
		return nil, ErrInactive
	default:
		old.restarting = true
	}
	m.mu.Unlock()

	old.Stop()
	status, err := old.Wait(ctx)
	if err != nil {
		return nil, err
	}
	if !status.CanReadmit() {
		if status.Cleanup.DeviceFailed || status.Cleanup.ClientFailed {
			return nil, &client.Error{Op: "restart", Code: client.CodeCleanup}
		}
		return nil, &client.Error{Op: "restart", Code: status.Code}
	}
	return m.StartWithResources(ctx, old.id, config, old.adapter, open)
}
