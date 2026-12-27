package client

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type updateTestLink struct {
	metadataLink
	pending chan tunnel.Configuration
}

func (l updateTestLink) TunnelUpdates() <-chan tunnel.Configuration { return l.pending }

func TestPushUpdateSetupAndClose(t *testing.T) {
	for _, mode := range []string{"reject", "failed-cleanup", "close", "disconnect", "accept"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				raw, peer := testkit.PacketPipe(2, 64)
				defer peer.Close()
				initial := tunnel.Configuration{}.WithNetworkOptions(nil, tunnel.DNSConfig{Domain: "initial.test"})
				update := initial.WithNetworkOptions(nil, tunnel.DNSConfig{Domain: "updated.test"})
				link := updateTestLink{
					metadataLink: metadataLink{raw, tlscontrol.Negotiation{Tunnel: initial}, make(chan struct{})},
					pending:      make(chan tunnel.Configuration, 2),
				}
				c := retryClient(t, fallbackEndpoints[:1], RetryPolicy{DisableReconnect: true},
					testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) { return raw, nil }))
				c.config.PushUpdate = true
				c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) { return link, nil }
				if err := c.Connect(ctx); err != nil {
					t.Fatal(err)
				}
				local, app := testkit.PacketPipe(2, 64)
				defer app.Close()
				device := &observedTunnel{PacketConn: local}
				assertCode(t, c.Run(ctx, device), CodeConfig)
				var restored []uint64
				var configured []TunnelGeneration
				proceed := make(chan struct{})
				result := make(chan error, 1)
				// Simulate an authenticated update already queued at Connect.
				link.pending <- update
				go func() {
					result <- c.RunConfigured(ctx, device, func(ctx context.Context, g TunnelGeneration) (func(), error) {
						configured = append(configured, g)
						restore := func() {
							if ctx.Err() == nil {
								t.Error("rollback with active configuration")
							}
							restored = append(restored, g.Number)
							if mode == "disconnect" && g.Number == 1 {
								close(link.done)
							}
						}
						if g.Number == 1 {
							return restore, nil
						}
						select {
						case <-ctx.Done():
							return restore, ctx.Err()
						case <-proceed:
						}
						switch mode {
						case "reject":
							return restore, errors.New("private setup detail")
						case "failed-cleanup":
							return restore, testTunnelCleanupError{errors.New("private cleanup detail")}
						}
						return restore, nil
					})
				}()
				synctest.Wait()
				if device.starts.Load() != 0 || !slices.Equal(restored, []uint64{1}) {
					t.Fatal("forwarded stale configuration or missed rollback")
				}
				if mode == "disconnect" {
					assertCode(t, <-result, CodeNetwork)
					if len(configured) != 1 {
						t.Fatal("applied queued update from a disconnected session")
					}
					return
				}
				if info, ok := c.ControlInfo(); !ok || info.Tunnel != initial || len(configured) != 2 || configured[1].Control.Tunnel != update {
					t.Fatal("pending update published before acceptance")
				}
				want := CodeTunnel
				switch mode {
				case "close":
					closed := make(chan error, 2)
					for range 2 {
						go func() { closed <- c.Close() }()
					}
					for range 2 {
						if err := <-closed; err != nil {
							t.Fatal(err)
						}
					}
					want = CodeClosed
				case "accept":
					close(proceed)
					synctest.Wait()
					if info, ok := c.ControlInfo(); !ok || info.Tunnel != update || configured[0].Control.Tunnel != initial || device.starts.Load() == 0 {
						t.Fatal("acknowledged snapshot unavailable or initial snapshot changed")
					}
					cancel()
					want = CodeCanceled
				default:
					close(proceed)
				}
				err := <-result
				assertCode(t, err, want)
				if !slices.Equal(restored, []uint64{1, 2}) || strings.Contains(err.Error(), "private") || mode != "accept" && device.starts.Load() != 0 {
					t.Fatal("rollback or forwarding boundary failed")
				}
				if mode == "failed-cleanup" {
					if !errors.Is(err, ErrTunnelCleanup) {
						t.Fatal("cleanup outcome lost")
					}
					assertCode(t, c.Connect(ctx), CodeCleanup)
					assertCode(t, c.Close(), CodeCleanup)
				}
			})
		})
	}
}
