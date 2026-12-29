package control

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// WriteDeadline reuses one bounded timeout context across serialized writes
// that share the same parent cancellation channels and do not depend on
// per-write context values. If a write times out or a parent cancels, the
// closed context is retired and never reused. Callers must serialize Arm,
// Disarm and Close.
type WriteDeadline struct {
	active *deadlineCtx
}

type deadlineCtx struct {
	context.Context
	baseCancel   context.CancelCauseFunc
	parent1Done  <-chan struct{}
	parent2Done  <-chan struct{}
	deadlineNano atomic.Int64
	err          atomic.Pointer[error]
	once         sync.Once
	timer        *time.Timer

	mu      sync.Mutex
	stop1   func() bool
	stop2   func() bool
	stopped bool
}

func (c *deadlineCtx) Deadline() (time.Time, bool) {
	return time.Unix(0, c.deadlineNano.Load()), true
}

func (c *deadlineCtx) Err() error {
	if p := c.err.Load(); p != nil {
		return *p
	}
	return c.Context.Err()
}

func (c *deadlineCtx) cancel(err error) {
	c.once.Do(func() {
		if err == nil {
			err = context.Canceled
		}
		c.err.Store(&err)
		c.baseCancel(err)
		c.stopWatchers()
	})
}

func (c *deadlineCtx) stopWatchers() {
	c.mu.Lock()
	stop1, stop2 := c.stop1, c.stop2
	c.stop1, c.stop2 = nil, nil
	c.stopped = true
	c.mu.Unlock()
	if stop1 != nil {
		stop1()
	}
	if stop2 != nil {
		stop2()
	}
}

// Arm returns a context bounded by timeout and canceled when parent1 or
// optional parent2 cancels. Every successful Arm must be paired with Disarm.
func (w *WriteDeadline) Arm(parent1, parent2 context.Context, timeout time.Duration) (context.Context, error) {
	if err := parent1.Err(); err != nil {
		w.Close()
		return nil, err
	}
	if parent2 != nil {
		if err := parent2.Err(); err != nil {
			w.Close()
			return nil, err
		}
	}
	now := time.Now()
	dl := now.Add(timeout)
	d := timeout
	if pd, ok := parent1.Deadline(); ok && pd.Before(dl) {
		dl = pd
		d = pd.Sub(now)
	}
	if parent2 != nil {
		if pd, ok := parent2.Deadline(); ok && pd.Before(dl) {
			dl = pd
			d = pd.Sub(now)
		}
	}
	if d <= 0 {
		return nil, context.DeadlineExceeded
	}
	p1Done := parent1.Done()
	var p2Done <-chan struct{}
	if parent2 != nil {
		p2Done = parent2.Done()
		if p2Done == p1Done {
			parent2 = nil
			p2Done = nil
		}
	}
	if c := w.active; c != nil && c.parent1Done == p1Done && c.parent2Done == p2Done && c.err.Load() == nil {
		c.deadlineNano.Store(dl.UnixNano())
		c.timer.Reset(d)
		return c, nil
	}
	w.Close()
	base, baseCancel := context.WithCancelCause(context.WithoutCancel(parent1))
	_ = base.Done() // Materialize cancelCtx.done so context.AfterFunc attaches without spawning a goroutine.
	c := &deadlineCtx{
		Context:     base,
		baseCancel:  baseCancel,
		parent1Done: p1Done,
		parent2Done: p2Done,
	}
	c.deadlineNano.Store(dl.UnixNano())
	c.timer = time.AfterFunc(d, func() {
		c.cancel(context.DeadlineExceeded)
	})
	if p1Done != nil {
		stop := context.AfterFunc(parent1, func() {
			c.cancel(parent1.Err())
		})
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			stop()
		} else {
			c.stop1 = stop
			c.mu.Unlock()
		}
	}
	if parent2 != nil && p2Done != nil {
		stop := context.AfterFunc(parent2, func() {
			c.cancel(parent2.Err())
		})
		c.mu.Lock()
		if c.stopped {
			c.mu.Unlock()
			stop()
		} else {
			c.stop2 = stop
			c.mu.Unlock()
		}
	}
	w.active = c
	return c, nil
}

// Disarm stops the write timeout for the completed operation and retires the
// context if the timeout fired or a parent canceled.
func (w *WriteDeadline) Disarm() {
	c := w.active
	if c == nil {
		return
	}
	if !c.timer.Stop() {
		// The timer already fired; wait for its callback to publish Err and
		// close done before retiring so no goroutine outlives Disarm.
		<-c.Done()
		w.Close()
		return
	}
	if c.err.Load() != nil {
		w.Close()
	}
}

// Close stops any active timer, unregisters parent cancellation watchers and
// releases the retired context.
func (w *WriteDeadline) Close() {
	c := w.active
	if c == nil {
		return
	}
	w.active = nil
	if c.timer != nil {
		c.timer.Stop()
	}
	c.stopWatchers()
	c.baseCancel(context.Canceled)
}
