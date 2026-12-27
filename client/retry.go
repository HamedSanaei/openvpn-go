package client

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/failover"
	"github.com/hamedsanaei/openvpn-go/internal/observability"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
)

// AuthRetryMode controls retries after authenticated peer authentication
// failures. The zero value preserves terminal authentication failure.
type AuthRetryMode uint8

const (
	AuthRetryNone AuthRetryMode = iota
	AuthRetryInteract
	AuthRetryNoInteract
)

// RetryPolicy controls each Connect or recovery sequence. A successful
// handshake starts a fresh budget for the next loss of connectivity.
type RetryPolicy struct {
	// MaxAttempts is the total attempt count per sequence. Zero tries each
	// endpoint once. UnlimitedAttempts keeps trying until canceled.
	// During automatic recovery, a full shared handshake queue consumes
	// one attempt and backs off without changing the selected endpoint.
	MaxAttempts int
	// InitialBackoff and MaxBackoff set the delay ceilings. Zero selects
	// 250 milliseconds and 10 seconds, respectively. Jitter samples between
	// half the ceiling and the ceiling. The maximum is at least the initial
	// ceiling when only InitialBackoff is set.
	InitialBackoff, MaxBackoff time.Duration
	// AuthRetry controls bounded retries after authenticated AUTH_FAILED or
	// challenge responses. AuthRetryNone is terminal. AuthRetryInteract may
	// request fresh credentials or interactive authentication; AuthRetryNoInteract
	// reuses credentials already acquired for this authentication sequence.
	AuthRetry AuthRetryMode
	// DisableReconnect returns from Run after a lost session.
	DisableReconnect bool
}

// UnlimitedAttempts opts in to a cancellable retry sequence without an
// attempt-count limit.
const UnlimitedAttempts = -1

const maxAuthRetries = 4

type rejectedEndpointError struct{ failure *Error }

func (e rejectedEndpointError) Error() string { return e.failure.Error() }
func (e rejectedEndpointError) Unwrap() error { return e.failure }

func (p *RetryPolicy) normalize(endpoints int) bool {
	if p.MaxAttempts == 0 {
		p.MaxAttempts = endpoints
	}
	if p.InitialBackoff == 0 {
		p.InitialBackoff = 250 * time.Millisecond
	}
	if p.MaxBackoff == 0 {
		p.MaxBackoff = max(10*time.Second, p.InitialBackoff)
	}
	return p.MaxAttempts >= UnlimitedAttempts && p.MaxAttempts <= 1024 &&
		p.InitialBackoff >= time.Millisecond && p.MaxBackoff >= p.InitialBackoff && p.MaxBackoff <= 5*time.Minute &&
		p.AuthRetry <= AuthRetryNoInteract
}

// establish is called exclusively by the owner of Connect or Run. It starts
// at a position in the fixed order and wraps around within the attempt budget.
func (c *Client) establish(ctx context.Context, start int, recovery bool, lost ErrorCode, initialAuth *tlscontrol.AuthFailure, previous candidateCursor) (*connection, error) {
	policy := c.config.Retry
	backoff := failover.NewBackoff(policy.InitialBackoff, policy.MaxBackoff)
	position := start
	remaining := policy.MaxAttempts
	var rejected [MaxEndpoints]bool
	var cursors [MaxEndpoints]candidateCursor
	var authState *tlscontrol.AuthRetryState
	if policy.AuthRetry != AuthRetryNone || c.config.Authentication.Interactive() {
		authState = tlscontrol.NewAuthRetryState(policy.AuthRetry == AuthRetryNoInteract)
		defer authState.Clear()
	}
	authRetries := 0
	var pendingBackoff time.Duration
	if initialAuth != nil {
		cursors[c.order[start]] = previous
		if policy.AuthRetry == AuthRetryNone {
			return nil, &Error{Op: "connect", Code: CodeAuthentication}
		}
		if policy.AuthRetry == AuthRetryNoInteract {
			authState.SuppressInitialPrompts()
		}
		plan, ok := c.planAuthRetry(initialAuth, policy, authState, position)
		if !ok || plan.pin && !previous.peer.IsValid() {
			return nil, &Error{Op: "connect", Code: CodeAuthentication}
		}
		position, pendingBackoff = plan.position, plan.backoff
		if plan.pin {
			cursors[c.order[position]].repeatNext()
		}
		authRetries = 1
	}
	for {
		index := c.order[position]
		var delay time.Duration
		if (recovery || lost != "") && lost != CodeConfig {
			delay = backoff.Next(rand.N[time.Duration])
			if pendingBackoff > delay {
				delay = pendingBackoff
			}
			c.mu.Lock()
			if err := c.operationError(ctx, "connect"); err != nil {
				c.mu.Unlock()
				return nil, err
			}
			c.state = StateBackoff
			c.record(EventRetryScheduled, index, lost, delay)
			c.mu.Unlock()
			failover.Wait(ctx, delay)
		}
		pendingBackoff = 0

		c.mu.Lock()
		if err := c.operationError(ctx, "connect"); err != nil {
			c.mu.Unlock()
			return nil, err
		}
		c.state = StateDialing
		c.stats.Attempts++
		started := time.Now()
		c.record(EventDialing, index, "", 0)
		c.mu.Unlock()

		progress := observability.Progress{Phase: observability.PhaseTransport, Started: started}
		attemptCtx := ctx
		if authState != nil {
			attemptCtx = context.WithValue(ctx, authRetryContextKey{}, authState)
		}
		link, stage, err, cleanupFailed, authFailure := c.dial(observability.WithProgress(attemptCtx, &progress), index, &cursors[index])
		c.mu.Lock()
		stopped := c.operationError(ctx, "connect")
		report := AttemptReport{Sequence: c.stats.Attempts, EndpointIndex: index, Stage: stage,
			Started: started, Duration: time.Since(started), RetryReason: lost, RetryAfter: delay}
		report.Phase, report.PhaseDuration = progress.Phase, time.Since(progress.Started)
		report.PhaseSteps = progress.Steps
		if err == nil && stopped == nil {
			c.stats.Connections++
			active := &connection{candidate: cursors[index], link: link, index: index, position: position, generation: c.stats.Connections, started: time.Now()}
			report.Stage, report.Generation = StageConnected, active.generation
			c.recordAttempt(report)
			c.active = active
			c.state = StateConnected
			if recovery {
				c.stats.Reconnects++
			}
			c.stats.ConnectedSince = active.started
			c.record(EventConnected, index, "", 0)
			c.mu.Unlock()
			return active, nil
		}
		if link != nil {
			c.mu.Unlock()
			cleanupFailed = failedCleanup(link.Close()) || cleanupFailed
			c.mu.Lock()
			stopped = c.operationError(ctx, "connect")
		}
		if cleanupFailed {
			c.cleanupFailed, report.CleanupFailed = true, true
		}
		if stopped == nil {
			lost = errorCode(err)
			report.Code = lost
			c.stats.AttemptFailures++
			c.stats.LastError = lost
			c.record(EventAttemptFailed, index, lost, 0)
		} else {
			report.Code = errorCode(stopped)
		}
		c.recordAttempt(report)
		c.mu.Unlock()
		if stopped != nil {
			err = stopped
		}
		if cleanupFailed {
			return nil, errors.Join(err, &Error{Op: "close unpublished attempt", Code: CodeCleanup})
		}
		if stopped != nil {
			return nil, err
		}
		if remaining > 0 {
			remaining--
		}
		capacity := recovery && lost == CodeCapacity && report.Phase == PhaseAdmission
		_, rejectedTarget := errors.AsType[rejectedEndpointError](err)
		authRetry := false
		var plan authRetryPlan
		if authFailure != nil && policy.AuthRetry != AuthRetryNone {
			if candidate, ok := c.planAuthRetry(authFailure, policy, authState, position); ok && (!candidate.pin || cursors[index].peer.IsValid()) {
				authRetries++
				if authRetries <= maxAuthRetries {
					plan, authRetry = candidate, true
				} else {
					authState.ClearChallenge()
				}
			}
		}
		if remaining == 0 || !rejectedTarget && !capacity && !canRetry(lost) && !authRetry {
			return nil, err
		}
		if authRetry {
			if plan.position != position {
				authState.ClearCredentials()
			}
			position = plan.position
			pendingBackoff = plan.backoff
			if plan.pin {
				cursors[c.order[position]].repeatNext()
			}
			continue
		}
		authState.ClearChallenge()
		if rejectedTarget {
			rejected[position] = true
		}
		next := position
		if _, same := errors.AsType[restartSameError](err); !same && !capacity {
			found := false
			for step := 1; step <= len(c.order); step++ {
				candidate := (position + step) % len(c.order)
				if !rejected[candidate] {
					next, found = candidate, true
					break
				}
			}
			if !found {
				return nil, err
			}
		}
		if next != position {
			authState.ClearCredentials()
		}
		position = next
	}
}

type authRetryPlan struct {
	position int
	backoff  time.Duration
	pin      bool
}

func (c *Client) planAuthRetry(failure *tlscontrol.AuthFailure, policy RetryPolicy,
	state *tlscontrol.AuthRetryState, position int) (authRetryPlan, bool) {
	if failure == nil || policy.AuthRetry == AuthRetryNone {
		return authRetryPlan{}, false
	}
	if failure.TokenExpired {
		state.ClearCredentials()
		if policy.AuthRetry == AuthRetryNoInteract && (c.config.Authentication.Credentials != nil || c.config.Authentication.StaticChallenge != nil) {
			return authRetryPlan{}, false
		}
	}
	if failure.Temp != nil {
		if failure.Temp.Backoff > policy.MaxBackoff {
			state.ClearChallenge()
			return authRetryPlan{}, false
		}
		plan := authRetryPlan{position: position, backoff: failure.Temp.Backoff}
		switch failure.Temp.Advance {
		case tlscontrol.AuthAdvanceSame:
			plan.pin = true
		case tlscontrol.AuthAdvanceAddress:
		case tlscontrol.AuthAdvanceRemote:
			plan.position = (position + 1) % len(c.order)
		default:
			state.ClearChallenge()
			return authRetryPlan{}, false
		}
		state.ClearChallenge()
		if plan.position != position {
			state.ClearCredentials()
		}
		return plan, true
	}
	if failure.Challenge != nil {
		if c.config.Authentication.Challenge == nil ||
			policy.AuthRetry == AuthRetryNoInteract && failure.Challenge.Required ||
			!state.SetChallenge(failure.Challenge) {
			state.ClearChallenge()
			return authRetryPlan{}, false
		}
		return authRetryPlan{position: position, pin: true}, true
	}
	state.ClearChallenge()
	return authRetryPlan{position: position}, true
}

func canRetry(code ErrorCode) bool {
	return code == CodeNetwork || code == CodeTimeout || code == CodePeerRestart
}

func canRecover(code ErrorCode) bool {
	return code == CodeCapacity || canRetry(code)
}
