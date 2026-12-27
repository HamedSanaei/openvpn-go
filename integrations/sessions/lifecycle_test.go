package sessions

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/server"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func lifecycleManager(t *testing.T) *Manager {
	t.Helper()
	m, err := New(Limits{Sessions: 1, PacketBytes: transport.DefaultPacketSize})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func lifecyclePeer(t *testing.T, ctx context.Context) (*server.Server, client.Config) {
	t.Helper()
	pki := testkit.NewPKI(t)
	cert, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pki.CA)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer, err := server.NewTCP(server.Config{
		Certificate: cert, ClientCAs: roots,
		Gateway: netip.MustParsePrefix("10.49.0.1/24"), ClientIP: netip.MustParseAddr("10.49.0.2"),
	}, listener)
	if err != nil {
		listener.Close()
		t.Fatal(err)
	}
	wire, _ := testkit.PacketPipe(1, transport.DefaultPacketSize)
	t.Cleanup(func() { wire.Close() })
	t.Cleanup(func() { peer.Close() })
	go peer.Start(ctx, wire)
	cfg := client.Config{
		Endpoints: []client.Endpoint{{Network: "tcp4", Host: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port)}},
		TLS:       &client.TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey},
	}
	return peer, cfg
}

func TestPushUpdateLeaseRequiresConfigurerBeforeDial(t *testing.T) {
	m := lifecycleManager(t)
	cfg := managerTestConfig(t)
	cfg.PushUpdate = true
	cfg.Retry.MaxAttempts = 1
	var dials, closes atomic.Int32
	cfg.Dialer = testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
		dials.Add(1)
		return nil, net.ErrClosed
	})
	lease, err := m.Start(t.Context(), "missing-configurer", cfg, func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		raw, _ := testkit.PacketPipe(1, 64)
		return trackedDevice{raw, &closes}, nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if failure, ok := errors.AsType[*client.Error](lease.WaitReady(t.Context())); !ok || failure.Code != client.CodeConfig ||
		dials.Load() != 0 || closes.Load() != 1 || m.Usage() != (Usage{}) {
		t.Fatalf("missing configurator: %+v, dials=%d, closes=%d", lease.Status(), dials.Load(), closes.Load())
	}
}

func TestRestartRejectsTerminalGenerationDuringRollback(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	_, cfg := lifecyclePeer(t, ctx)
	m := lifecycleManager(t)
	rollingBack, release := make(chan struct{}), make(chan struct{})
	var opens atomic.Int32
	open := func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		if opens.Add(1) != 1 {
			return nil, nil, errManagerTestStop
		}
		device, _ := testkit.PacketPipe(1, transport.DefaultPacketSize)
		return device, func(context.Context, client.TunnelGeneration) (func(), error) {
			return func() {
				close(rollingBack)
				select {
				case <-release:
				case <-ctx.Done():
				}
			}, errManagerTestStop
		}, nil
	}
	old, err := m.Start(ctx, "rejected", cfg, open)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-rollingBack:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	restarted := make(chan error, 1)
	go func() {
		_, err := m.Restart(ctx, old, cfg, open)
		restarted <- err
	}()
	<-old.stopping
	close(release)
	err = <-restarted
	status := old.Status()
	if failure, ok := errors.AsType[*client.Error](err); !ok || failure.Code != client.CodeTunnel ||
		status.Code != client.CodeTunnel || status.CanReadmit() || opens.Load() != 1 || m.Usage() != (Usage{}) {
		t.Fatalf("restart after rejected generation: err=%v, status=%+v, opens=%d", err, status, opens.Load())
	}
}

func TestWaitReadyRechecksClientBeforeWatcherCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := client.New(managerTestConfig(t))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		// The link is already idle, but its asynchronous generation watcher
		// has not canceled the last acknowledged configuration yet.
		lease := &Lease{client: c, ready: t.Context(), done: make(chan struct{})}
		wait, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := lease.WaitReady(wait); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stale readiness on idle client: %v", err)
		}
	})
}

func TestWaitReadyTracksConfiguredGeneration(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	peer, cfg := lifecyclePeer(t, ctx)
	m := lifecycleManager(t)
	entered, allow := make(chan uint64, 1), make(chan struct{})
	var rollbacks atomic.Int32
	lease, err := m.Start(ctx, "loopback", cfg, func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
		device, _ := testkit.PacketPipe(1, transport.DefaultPacketSize)
		return device, func(ctx context.Context, g client.TunnelGeneration) (func(), error) {
			entered <- g.Number
			select {
			case <-allow:
				return func() { rollbacks.Add(1) }, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for want := uint64(1); want <= 2; want++ {
		select {
		case got := <-entered:
			if got != want || rollbacks.Load() != int32(want-1) {
				t.Fatalf("generation %d, rollbacks %d", got, rollbacks.Load())
			}
		case <-lease.Done():
			t.Fatalf("early exit: %+v", lease.Status())
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		wait, stop := context.WithTimeout(ctx, 10*time.Millisecond)
		err := lease.WaitReady(wait)
		stop()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("premature readiness: %v", err)
		}
		replies := make(chan error, 4)
		for range cap(replies) {
			go func() { replies <- lease.WaitReady(ctx) }()
		}
		select {
		case allow <- struct{}{}:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		for range cap(replies) {
			if err := <-replies; err != nil {
				t.Fatal(err)
			}
		}
		if want == 1 {
			sessions := peer.Sessions()
			if len(sessions) != 1 || !peer.DisconnectSession(sessions[0].ID) {
				t.Fatal("could not trigger reconnect")
			}
		}
	}
	m.Close()
	if err := lease.WaitReady(ctx); !errors.Is(err, context.Canceled) || rollbacks.Load() != 2 {
		t.Fatalf("wait after teardown: %v, rollbacks %d", err, rollbacks.Load())
	}
}

func TestRestartJoinsRetryAndRejectsStaleLease(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := lifecycleManager(t)
		cfg := managerTestConfig(t)
		cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, InitialBackoff: time.Minute}
		dials, opens := 0, 0
		var closes atomic.Int32
		cfg.Dialer = testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
			dials++
			return nil, errManagerTestStop
		})
		open := func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
			if opens != int(closes.Load()) {
				t.Error("overlapping devices")
			}
			opens++
			device, _ := testkit.PacketPipe(1, 64)
			return trackedDevice{device, &closes}, nil, nil
		}
		old, err := m.StartWithResources(t.Context(), "retry", cfg, AdapterReservation{FileDescriptors: 1}, open)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if old.Status().Stats.State != client.StateBackoff {
			t.Fatal("expected initial backoff")
		}
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := m.Restart(canceled, old, cfg, open); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		waiting := make(chan error, 1)
		go func() { waiting <- old.WaitReady(t.Context()) }()
		start := time.Now()
		next, err := m.Restart(t.Context(), old, cfg, open)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !errors.Is(<-waiting, context.Canceled) || !old.Status().CanReadmit() || next == old ||
			m.Usage().FileDescriptors != 2 || opens != 2 || closes.Load() != 1 || time.Since(start) != 0 {
			t.Fatalf("replacement did not join old lease or preserve budget: %+v", m.Usage())
		}
		old.Stop()
		if _, err := m.Restart(t.Context(), old, cfg, open); !errors.Is(err, ErrInactive) || next.Status().Done {
			t.Fatalf("stale restart affected replacement: %v", err)
		}
		m.Close()
		time.Sleep(2 * time.Minute)
		if dials != 2 || closes.Load() != 2 || m.Usage() != (Usage{}) {
			t.Fatalf("cleanup: dials=%d, closes=%d, usage=%+v", dials, closes.Load(), m.Usage())
		}
	})
}

type delayedClose struct {
	tunnel.PacketConn
	release <-chan struct{}
	err     error
}

func (d delayedClose) Close() error {
	<-d.release
	d.PacketConn.Close()
	return d.err
}

func TestRestartDuringTeardown(t *testing.T) {
	for _, scenario := range []string{"close", "cancel", "cleanup", "startup", "failed_admission"} {
		t.Run(scenario, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				m := lifecycleManager(t)
				cfg := managerTestConfig(t)
				cfg.Dialer = testkit.DialerFunc(func(ctx context.Context, _, _ string) (transport.PacketConn, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				})
				release := make(chan struct{})
				opens := 0
				open := func(ctx context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
					opens++
					device, _ := testkit.PacketPipe(1, 64)
					d := delayedClose{PacketConn: device, release: release}
					if scenario == "cleanup" {
						d.err = errManagerTestStop
					}
					if scenario == "startup" {
						return d, nil, errManagerTestStop
					}
					return d, nil, nil
				}
				old, err := m.Start(t.Context(), "owned", cfg, open)
				if err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				waiting, restarted := make(chan error, 1), make(chan error, 1)
				go func() { waiting <- old.WaitReady(t.Context()) }()
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if scenario == "failed_admission" {
					cfg.Endpoints = nil
				}
				go func() {
					_, err := m.Restart(ctx, old, cfg, open)
					restarted <- err
				}()
				synctest.Wait()
				if _, err := m.Restart(t.Context(), old, cfg, open); !errors.Is(err, ErrInactive) {
					t.Fatalf("overlapping restart: %v", err)
				}
				old.Stop()
				if len(waiting) != 0 || len(restarted) != 0 || m.Usage().Sessions != 1 {
					t.Fatal("lease released before cleanup")
				}
				if scenario == "close" {
					go m.Close()
					synctest.Wait()
				}
				if scenario == "cancel" {
					cancel()
					synctest.Wait()
					if len(restarted) != 1 || m.Usage().Sessions != 1 {
						t.Fatal("restart cancellation did not leave cleanup with the manager")
					}
				}
				close(release)
				err = <-restarted
				want := client.CodeCanceled
				switch scenario {
				case "close":
					if !errors.Is(err, ErrClosed) {
						t.Fatalf("restart after close: %v", err)
					}
				case "cancel":
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("restart after cancellation: %v", err)
					}
				case "cleanup":
					if code(err) != client.CodeCleanup {
						t.Fatalf("restart after cleanup failure: %v", err)
					}
				case "startup":
					want = client.CodeTunnel
					if failure, ok := errors.AsType[*client.Error](err); !ok || failure.Code != want {
						t.Fatalf("restart after terminal startup failure: %v", err)
					}
				case "failed_admission":
					if code(err) != client.CodeConfig {
						t.Fatalf("invalid replacement: %v", err)
					}
				}
				if err := <-waiting; code(err) != want || errors.Is(err, errManagerTestStop) {
					t.Fatalf("readiness outcome: %v", err)
				}
				m.Close()
				if opens != 1 || !old.Status().Done || m.Usage() != (Usage{}) {
					t.Fatalf("unexpected readmission or leaked quota: %d, %+v", opens, m.Usage())
				}
			})
		})
	}
}
