package control

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestWriteDeadlineReuseAndZeroAllocs(t *testing.T) {
	type ctxKey struct{}
	parent1, cancel1 := context.WithCancel(context.WithValue(t.Context(), ctxKey{}, "v1"))
	defer cancel1()
	parent2, cancel2 := context.WithCancel(t.Context())
	defer cancel2()

	var wd WriteDeadline
	defer wd.Close()

	first, err := wd.Arm(parent1, parent2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	doneCh := first.Done()
	if got := first.Value(ctxKey{}); got != "v1" {
		t.Fatalf("context value = %v, want v1", got)
	}
	if dl, ok := first.Deadline(); !ok || time.Until(dl) <= 0 {
		t.Fatalf("unexpected deadline: (%v, %t)", dl, ok)
	}
	wd.Disarm()

	second, err := wd.Arm(parent1, parent2, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if second.Done() != doneCh {
		t.Fatal("reused WriteDeadline allocated a new Done channel")
	}
	wd.Disarm()

	allocs := testing.AllocsPerRun(100, func() {
		ctx, err := wd.Arm(parent1, parent2, 5*time.Second)
		if err != nil || ctx.Done() != doneCh {
			t.Fatalf("unexpected steady-state Arm result: %v", err)
		}
		wd.Disarm()
	})
	if allocs != 0 {
		t.Fatalf("steady-state Arm/Disarm allocated %.2f times/op, want 0", allocs)
	}
}

func TestWriteDeadlineTimeoutRetiresContext(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		parent, cancel := context.WithCancel(t.Context())
		defer cancel()

		var wd WriteDeadline
		defer wd.Close()

		ctx, err := wd.Arm(parent, nil, 200*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		firstDone := ctx.Done()

		time.Sleep(200 * time.Millisecond)
		synctest.Wait()

		select {
		case <-firstDone:
		default:
			t.Fatal("WriteDeadline did not expire after timeout")
		}
		if !errors.Is(ctx.Err(), context.DeadlineExceeded) || !errors.Is(context.Cause(ctx), context.DeadlineExceeded) {
			t.Fatalf("expired error/cause = (%v, %v), want DeadlineExceeded", ctx.Err(), context.Cause(ctx))
		}
		wd.Disarm()

		next, err := wd.Arm(parent, nil, 200*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		if next.Done() == firstDone || next.Err() != nil {
			t.Fatal("expired WriteDeadline context was reused")
		}
		wd.Disarm()
	})
}

func TestWriteDeadlineParentCancellationAndEarlierDeadline(t *testing.T) {
	t.Run("parent1_cancel", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			parent1, cancel1 := context.WithCancel(t.Context())
			parent2, cancel2 := context.WithCancel(t.Context())
			defer cancel2()
			var wd WriteDeadline
			defer wd.Close()

			ctx, err := wd.Arm(parent1, parent2, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			cancel1()
			synctest.Wait()
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatalf("parent1 cancel err = %v, want Canceled", ctx.Err())
			}
			wd.Disarm()
		})
	})

	t.Run("parent2_cancel_while_idle_detaches", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			parent1, cancel1 := context.WithCancel(t.Context())
			defer cancel1()
			parent2, cancel2 := context.WithCancel(t.Context())
			var wd WriteDeadline

			ctx, err := wd.Arm(parent1, parent2, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			wd.Disarm()
			cancel2()
			synctest.Wait()
			if !errors.Is(ctx.Err(), context.Canceled) {
				t.Fatalf("idle parent2 cancel err = %v, want Canceled", ctx.Err())
			}
			if _, err := wd.Arm(parent1, parent2, time.Second); !errors.Is(err, context.Canceled) {
				t.Fatalf("Arm with canceled parent2 = %v, want Canceled", err)
			}
			wd.Close()
		})
	})

	t.Run("earlier_parent_deadline_honored", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			parent, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			defer cancel()
			var wd WriteDeadline
			defer wd.Close()

			ctx, err := wd.Arm(parent, parent, 5*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			dl, ok := ctx.Deadline()
			if !ok || time.Until(dl) > 50*time.Millisecond {
				t.Fatalf("deadline did not honor earlier parent: %v", time.Until(dl))
			}
			time.Sleep(50 * time.Millisecond)
			synctest.Wait()
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("earlier parent deadline err = %v", ctx.Err())
			}
			wd.Disarm()
		})
	})
}

func TestWriteDeadlineConcurrentCancelAndDisarm(t *testing.T) {
	for range 64 {
		parent1, cancel1 := context.WithCancel(t.Context())
		parent2, cancel2 := context.WithCancel(t.Context())
		var wd WriteDeadline
		ctx, err := wd.Arm(parent1, parent2, time.Millisecond)
		if err != nil {
			cancel1()
			cancel2()
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Go(cancel1)
		wg.Go(cancel2)
		wg.Go(func() {
			_ = ctx.Err()
			_, _ = ctx.Deadline()
		})
		wd.Disarm()
		wg.Wait()
		wd.Close()
	}
}
