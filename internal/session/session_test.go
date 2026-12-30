package session

import (
	"context"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestAuthenticatedKeepaliveAndInvalidData(t *testing.T) {
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		raw := make([]byte, size)
		for i := range raw {
			raw[i] = byte(i)
		}
		return raw, nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	keys.Send, keys.Receive = keys.Receive, keys.Send
	peer, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{
		channel: channel, inbound: make(chan []byte, 1), rotate: make(chan struct{}, 1),
		info:      tlscontrol.Negotiation{PingTimeout: time.Second},
		packetMTU: 1280, opts: Options{MaxPacketSize: 1400, TunnelMTU: 1280},
	}
	packet, err := peer.Seal([]byte(data.Keepalive))
	if err != nil {
		t.Fatal(err)
	}
	s.receive(packet)
	authenticated := s.lastRecv
	if authenticated.IsZero() || len(s.inbound) != 0 {
		t.Fatal("keepalive was forwarded or did not update authenticated liveness")
	}
	if drops := s.DropStats(); drops != (DropStats{}) {
		t.Fatalf("keepalive was counted as a drop: %+v", drops)
	}
	s.receive(packet)
	if !authenticated.Equal(s.lastRecv) {
		t.Fatal("a replay extended liveness")
	}

	packet, err = peer.Seal([]byte{42})
	if err != nil {
		t.Fatal(err)
	}
	s.receive(packet)
	if !authenticated.Equal(s.lastRecv) || len(s.inbound) != 0 {
		t.Fatal("non-IP data extended liveness or was forwarded")
	}
	if _, err := s.maintain(authenticated.Add(time.Second)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("liveness timeout = %v", err)
	}
	s.info.PingExit = true
	if _, err := s.maintain(authenticated.Add(time.Second)); !errors.Is(err, tlscontrol.ErrPeerStopped) {
		t.Fatalf("peer-requested exit = %v", err)
	}
	for _, size := range []int{1281, 1280} {
		cleartext := make([]byte, size)
		cleartext[0] = 0x60
		binary.BigEndian.PutUint16(cleartext[4:], uint16(size-40))
		if size > s.packetMTU && !errors.Is(s.WritePacket(t.Context(), cleartext), tunnel.ErrMTUExceeded) {
			t.Fatal("outbound packet above the inner MTU was accepted")
		}
		packet, err = peer.Seal(cleartext)
		if err != nil {
			t.Fatal(err)
		}
		s.receive(packet)
		if size > s.packetMTU {
			if len(s.inbound) != 0 || !s.lastRecv.Equal(authenticated) {
				t.Fatal("oversized authenticated packet was forwarded or refreshed liveness")
			}
		} else if len(s.inbound) != 1 || len(<-s.inbound) != size {
			t.Fatal("packet at the MTU was dropped")
		}
	}
	if err := s.WritePacket(t.Context(), make([]byte, 1400)); !errors.Is(err, tunnel.ErrMTUExceeded) {
		t.Fatalf("configured tunnel limit overrides outbound hard frame error: %v", err)
	}
	s.opts.TunnelMTU, s.packetMTU = 0, 1400-data.Overhead
	if err := s.WritePacket(t.Context(), make([]byte, 1400)); !errors.Is(err, tunnel.ErrMTUExceeded) {
		t.Fatalf("hard frame limit = %v", err)
	}

	ip := make([]byte, 40)
	ip[0] = 0x60
	for range 3 {
		frame, err := peer.Seal(ip)
		if err != nil {
			t.Fatal(err)
		}
		s.receive(frame)
	}
	if stats := s.inboundQueue.Stats(); stats.Dropped != 2 || stats.HighWater != 1 {
		t.Fatalf("authenticated inbound drops = %+v", stats)
	}
	drops := s.DropStats()
	if drops.InvalidPayloadDrops != 1 || drops.OversizedPayloadDrops != 1 ||
		drops.IPv6PolicyDrops != 0 || drops.FragmentRejectedDrops != 0 ||
		drops.FragmentExpiredDrops != 0 || drops.FragmentOverflowDrops != 0 {
		t.Fatalf("authenticated payload drop accounting = %+v", drops)
	}
}

func TestIPv6PolicyDropAccounting(t *testing.T) {
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		return make([]byte, size), nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	keys.Send, keys.Receive = keys.Receive, keys.Send
	peer, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{
		channel: channel, inbound: make(chan []byte, 1), rotate: make(chan struct{}, 1),
		info:      tlscontrol.Negotiation{Tunnel: tunnel.Configuration{BlockIPv6: true}},
		packetMTU: 1280, opts: Options{MaxPacketSize: 1400, TunnelMTU: 1280},
	}
	ipv6 := make([]byte, 40)
	ipv6[0] = 0x60
	binary.BigEndian.PutUint16(ipv6[4:6], 0)
	frame, err := peer.Seal(ipv6)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.receive(frame); err != nil {
		t.Fatal(err)
	}
	if drops := s.DropStats(); drops.IPv6PolicyDrops != 1 {
		t.Fatalf("IPv6 policy drops = %+v", drops)
	}
	if !s.lastRecv.IsZero() || len(s.inbound) != 0 {
		t.Fatal("blocked IPv6 payload refreshed liveness or was delivered")
	}
}

type writeContextRecordConn struct {
	mu      sync.Mutex
	ctxs    []context.Context
	writes  atomic.Int32
	blockCh chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newWriteContextRecordConn() *writeContextRecordConn {
	return &writeContextRecordConn{closed: make(chan struct{})}
}

func (c *writeContextRecordConn) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	select {
	case <-c.closed:
		return 0, context.Canceled
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (c *writeContextRecordConn) WritePacket(ctx context.Context, _ []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	c.writes.Add(1)
	c.mu.Lock()
	c.ctxs = append(c.ctxs, ctx)
	block := c.blockCh
	c.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (c *writeContextRecordConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func newWriteTestSession(t *testing.T, raw *writeContextRecordConn) (*Session, context.CancelFunc) {
	t.Helper()
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		return make([]byte, size), nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	mux, err := control.NewMux(raw, control.Protection{}, 1500, true, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		mux.Close()
		raw.Close()
	})
	sCtx, sCancel := context.WithCancel(context.Background())
	t.Cleanup(sCancel)
	return &Session{
		raw:       raw,
		mux:       mux,
		ctx:       sCtx,
		cancel:    sCancel,
		done:      make(chan struct{}),
		writeGate: make(chan struct{}, 1),
		rotate:    make(chan struct{}, 1),
		channel:   ch,
		packetMTU: 1400,
	}, sCancel
}

func TestSessionWriteContextSemanticsAndEndToEndDeadline(t *testing.T) {
	type ctxKey struct{}
	pkt := make([]byte, 40)
	pkt[0] = 0x60 // valid IPv6 40-byte packet

	t.Run("distinct_values_cause_completion_cancel_and_derived_deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw := newWriteContextRecordConn()
			s, _ := newWriteTestSession(t, raw)

			parent, cancelParent := context.WithCancelCause(t.Context())
			defer cancelParent(nil)

			// Two caller contexts sharing the same Done channel carry distinct values.
			ctxA := context.WithValue(parent, ctxKey{}, "alpha")
			ctxB := context.WithValue(parent, ctxKey{}, "beta")
			if err := s.WritePacket(ctxA, pkt); err != nil {
				t.Fatalf("write A: %v", err)
			}
			if err := s.WritePacket(ctxB, pkt); err != nil {
				t.Fatalf("write B: %v", err)
			}
			raw.mu.Lock()
			captured := append([]context.Context(nil), raw.ctxs...)
			raw.mu.Unlock()
			if len(captured) != 2 {
				t.Fatalf("captured writes = %d, want 2", len(captured))
			}
			if captured[0].Value(ctxKey{}) != "alpha" || captured[1].Value(ctxKey{}) != "beta" {
				t.Fatalf("context values = (%v, %v), want (alpha, beta)",
					captured[0].Value(ctxKey{}), captured[1].Value(ctxKey{}))
			}
			// Operation-scoped contexts must be canceled once WritePacket returns.
			for i, got := range captured {
				if !errors.Is(got.Err(), context.Canceled) {
					t.Fatalf("captured[%d] was not canceled on completion: %v", i, got.Err())
				}
			}

			// Blocking write checks derived-context standard DeadlineExceeded on timeout.
			raw.mu.Lock()
			raw.blockCh = make(chan struct{})
			raw.mu.Unlock()
			errCh := make(chan error, 1)
			go func() { errCh <- s.WritePacket(parent, pkt) }()
			synctest.Wait()
			raw.mu.Lock()
			timedCtx := raw.ctxs[2]
			raw.mu.Unlock()
			derived, stopDerived := context.WithCancel(timedCtx)
			defer stopDerived()

			time.Sleep(writeDeadline)
			synctest.Wait()
			if err := <-errCh; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("blocked write timeout = %v, want DeadlineExceeded", err)
			}
			if !errors.Is(derived.Err(), context.DeadlineExceeded) {
				t.Fatalf("derived context err = %v, want DeadlineExceeded", derived.Err())
			}

			// Parent cancellation cause propagates cleanly to blocked write context.
			wantCause := errors.New("caller-abort-cause")
			causeParent, cancelCause := context.WithCancelCause(t.Context())
			go func() { errCh <- s.WritePacket(causeParent, pkt) }()
			synctest.Wait()
			raw.mu.Lock()
			canceledCtx := raw.ctxs[3]
			raw.mu.Unlock()
			cancelCause(wantCause)
			synctest.Wait()
			if err := <-errCh; !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled write err = %v, want Canceled", err)
			}
			if !errors.Is(context.Cause(canceledCtx), wantCause) {
				t.Fatalf("propagated cause = %v, want %v", context.Cause(canceledCtx), wantCause)
			}
		})
	})

	t.Run("lock_and_gate_contention_consume_same_deadline_without_late_send", func(t *testing.T) {
		// 1. Gate contention under synctest: hold writeGate for the full
		// 5-second writeDeadline; the queued write must expire before acquiring
		// the gate and issue zero late transport writes.
		synctest.Test(t, func(t *testing.T) {
			raw := newWriteContextRecordConn()
			s, _ := newWriteTestSession(t, raw)

			s.writeGate <- struct{}{}
			errCh := make(chan error, 1)
			go func() { errCh <- s.WritePacket(t.Context(), pkt) }()
			synctest.Wait()
			time.Sleep(writeDeadline)
			synctest.Wait()
			if err := <-errCh; !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("gate-delayed write = %v, want DeadlineExceeded", err)
			}
			<-s.writeGate
			if raw.writes.Load() != 0 {
				t.Fatalf("expired gate-delayed write sent %d packet(s), want 0", raw.writes.Load())
			}

			// Gate held for part of writeDeadline, then blocked in transport:
			// the remaining budget must NOT reset to a fresh full writeDeadline.
			raw.mu.Lock()
			raw.blockCh = make(chan struct{})
			raw.mu.Unlock()
			s.writeGate <- struct{}{}
			go func() { errCh <- s.WritePacket(t.Context(), pkt) }()
			synctest.Wait()
			time.Sleep(3 * time.Second)
			synctest.Wait()
			<-s.writeGate
			synctest.Wait()
			if raw.writes.Load() != 1 {
				t.Fatalf("partial-gate write did not reach transport: writes=%d", raw.writes.Load())
			}
			time.Sleep(writeDeadline - 3*time.Second)
			synctest.Wait()
			select {
			case err := <-errCh:
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("partial-gate write err = %v, want DeadlineExceeded", err)
				}
			default:
				t.Fatal("write granted a fresh full deadline after gate release")
			}

			// Subsequent independent write succeeds cleanly.
			raw.mu.Lock()
			raw.blockCh = nil
			raw.mu.Unlock()
			if err := s.WritePacket(t.Context(), pkt); err != nil {
				t.Fatalf("subsequent independent write failed: %v", err)
			}
		})

		// 2. Lock contention (s.mu held across deadline outside synctest, since
		// sync.Mutex is not durably blocking): must expire with zero late sends.
		raw := newWriteContextRecordConn()
		s, _ := newWriteTestSession(t, raw)
		s.mu.Lock()
		callerCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		errCh := make(chan error, 1)
		go func() { errCh <- s.WritePacket(callerCtx, pkt) }()
		time.Sleep(60 * time.Millisecond)
		s.mu.Unlock()
		if err := <-errCh; !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("lock-delayed write = %v, want DeadlineExceeded", err)
		}
		if raw.writes.Load() != 0 {
			t.Fatalf("expired lock-delayed write sent %d packet(s), want 0", raw.writes.Load())
		}
		if err := s.WritePacket(t.Context(), pkt); err != nil {
			t.Fatalf("independent write after lock contention failed: %v", err)
		}
		if raw.writes.Load() != 1 {
			t.Fatalf("writes after lock recovery = %d, want 1", raw.writes.Load())
		}
	})
}
