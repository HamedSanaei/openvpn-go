package server

import (
	"context"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func TestServerRekeyUsageRollover(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.RekeyInterval = -1
			if network == "tcp" {
				cfg.RekeyPackets = 4
			} else {
				cfg.RekeyBytes = 100
			}
			srv, port, device, app := startTestServer(t, network, cfg)
			go srv.Start(t.Context(), device)
			rc := startRunningClient(t, testClientConfig(pki, network, port))
			for i, id := range []uint8{1, 2, 3, 4, 5, 6, 7, 1} {
				checkBidirectional(t, rc, app, "first")
				checkBidirectional(t, rc, app, "second")
				waitForTestCondition(t, 3*time.Second, "server usage rekey", func() bool {
					return len(rc.client.RekeyReports()) == i+1
				})
				report := rc.client.RekeyReports()[i]
				if report.KeyID != id || report.Code != "" || !report.PeerInitiated {
					t.Fatalf("server usage rekey = %+v", report)
				}
			}
			checkBidirectional(t, rc, app, "after rollover")
		})
	}
}

func TestRekeyUsageAdmissionAndCancellation(t *testing.T) {
	pki := testPKI(t)
	for _, mode := range []string{"timer-overlap", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.RekeyInterval = -1
			srv, port, device, app := startTestServer(t, "tcp", cfg)
			go srv.Start(t.Context(), device)
			limiter, err := client.NewHandshakeLimiter(1, 1)
			if err != nil {
				t.Fatal(err)
			}
			cc := testClientConfig(pki, "tcp", port)
			cc.HandshakeLimiter = limiter
			cc.RekeyPackets = 4
			if mode == "timer-overlap" {
				cc.DisableTimedRekey, cc.RekeyInterval = false, time.Second
			}
			rc := startRunningClient(t, cc)

			// Occupy the only handshake slot without contacting another peer.
			entered := make(chan struct{})
			cc.Dialer = testkit.DialerFunc(func(ctx context.Context, _, _ string) (transport.PacketConn, error) {
				close(entered)
				<-ctx.Done()
				return nil, ctx.Err()
			})
			blocker, err := client.New(cc)
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Close()
			ctx, release := context.WithCancel(t.Context())
			defer release()
			go blocker.Connect(ctx)
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("handshake slot not acquired")
			}
			checkBidirectional(t, rc, app, "below threshold")
			checkBidirectional(t, rc, app, "at threshold")
			waitForTestCondition(t, time.Second, "queued usage trigger", func() bool {
				return limiter.Stats().Waiting == 1
			})
			checkBidirectional(t, rc, app, "still forwarding")
			if mode == "cancel" {
				rc.stop()
				if stats := limiter.Stats(); stats.Waiting != 0 || stats.InFlight != 1 {
					t.Fatalf("canceled rekey leaked admission: %+v", stats)
				}
				return
			}
			// Cross the one-second timer and its next maintenance tick
			// while the usage exchange is already waiting for admission.
			time.Sleep(1300 * time.Millisecond)
			if stats := limiter.Stats(); stats.Rejected != 0 || stats.Waiting != 1 || len(rc.client.RekeyReports()) != 0 {
				t.Fatalf("duplicate rekey while queued: %+v", stats)
			}
			release()
			waitForTestCondition(t, 3*time.Second, "admitted usage rekey", func() bool {
				return len(rc.client.RekeyReports()) == 1 && limiter.Stats().InFlight == 0
			})
			report := rc.client.RekeyReports()[0]
			if report.Code != "" || !report.KeyUsage || report.PeerInitiated || report.AdmissionWait < time.Second {
				t.Fatalf("unexpected admitted rekey: %+v", report)
			}
			checkBidirectional(t, rc, app, "after rekey")
		})
	}
}
