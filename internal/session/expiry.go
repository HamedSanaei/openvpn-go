package session

import (
	"errors"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
)

// ErrSessionExpired is an intentional exit, never a network timeout.
var ErrSessionExpired = errors.New("session policy expired")

// Local and authenticated peer inactivity windows can have different byte
// thresholds and periods. Either may end the session. Soft resets retain both.
// Access is serialized by the existing session lock and maintenance tick.
type sessionExpiry struct {
	deadline time.Time
	idle     [2]idleWindow
}

type idleWindow struct {
	deadline           time.Time
	period             time.Duration
	minimum, remaining uint64
}

func newSessionExpiry(start time.Time, opts *Options, info *tlscontrol.Negotiation) *sessionExpiry {
	limit := opts.SessionTimeout
	if peer := info.SessionTimeout; peer > 0 && (limit == 0 || peer < limit) {
		limit = peer
	}
	if limit == 0 && opts.InactiveTimeout == 0 && info.InactiveTimeout == 0 {
		return nil
	}
	e := new(sessionExpiry)
	if limit != 0 {
		e.deadline = start.Add(limit)
	}
	for i, period := range []time.Duration{opts.InactiveTimeout, info.InactiveTimeout} {
		if period == 0 {
			continue
		}
		minimum := max(1, [2]uint64{opts.InactiveBytes, info.InactiveBytes}[i])
		e.idle[i] = idleWindow{start.Add(period), period, minimum, minimum}
	}
	return e
}

func (e *sessionExpiry) expired(now time.Time) bool {
	return !e.deadline.IsZero() && !now.Before(e.deadline) ||
		e.idle[0].period != 0 && !now.Before(e.idle[0].deadline) ||
		e.idle[1].period != 0 && !now.Before(e.idle[1].deadline)
}

func (e *sessionExpiry) activity(now time.Time, n int) {
	for i := range e.idle {
		w := &e.idle[i]
		// A late packet cannot revive an interval before the next tick.
		if w.period == 0 || !now.Before(w.deadline) {
			continue
		}
		if uint64(n) < w.remaining {
			w.remaining -= uint64(n)
			continue
		}
		w.remaining = w.minimum
		w.deadline = now.Add(w.period)
	}
}

// RecordDelivery counts inbound activity only after the tunnel adapter accepts
// the packet. Reading from the session queue does not imply successful delivery.
func (s *Session) RecordDelivery(n int) {
	if s.expiry != nil {
		s.mu.Lock()
		s.expiry.activity(time.Now(), n)
		s.mu.Unlock()
	}
}
