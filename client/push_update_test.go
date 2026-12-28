package client

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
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

func TestPushUpdateDrainsPartialTCPFrame(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		local, peer := net.Pipe()
		defer peer.Close()
		link, err := transport.NewStreamPacketConn(local, 64)
		if err != nil {
			t.Fatal(err)
		}
		defer link.Close()
		device, app := testkit.PacketPipe(1, 64)
		defer app.Close()
		pending := make(chan tunnel.Configuration, 1)
		active := &connection{link: link, updates: pending}
		result := make(chan forwardingError, 1)
		var c Client
		go func() {
			result <- c.forwardSession(ctx, device, active, make([]byte, 64), make([]byte, 64))
		}()
		packet := []byte{1, 2, 3, 4}
		if err := app.WritePacket(ctx, packet); err != nil {
			t.Fatal(err)
		}
		// Read just the length. Canceling this write would truncate a TCP
		// frame and force the packet adapter to close the connection.
		var header [2]byte
		if _, err := io.ReadFull(peer, header[:]); err != nil || header != [2]byte{0, 4} {
			t.Fatalf("frame header %v, %v", header, err)
		}
		pending <- tunnel.Configuration{}
		synctest.Wait()
		select {
		case <-result:
			t.Fatal("update retired the generation before its frame drained")
		default:
		}
		body := make([]byte, len(packet))
		if _, err := io.ReadFull(peer, body); err != nil || !bytes.Equal(body, packet) {
			t.Fatalf("frame truncated during live update: %v", err)
		}
		if got := <-result; got.update == nil || got.err != nil {
			t.Fatalf("drain ended the session: %v", got.err)
		}
		go func() { _, _ = peer.Write([]byte{0, 1, 5}) }()
		if n, err := link.ReadPacket(ctx, body); err != nil || n != 1 || body[0] != 5 {
			t.Fatalf("TCP stream unusable after update: %v", err)
		}
	})
}

type updateAuthFailure struct{ updateTestLink }

func (l updateAuthFailure) Err() error {
	select {
	case <-l.done:
		return tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,private reason"))
	default:
		return nil
	}
}

func TestPushUpdateRejectionBeatsAuthRetryDuringRollback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, peer := testkit.PacketPipe(1, 64)
		defer peer.Close()
		device, app := testkit.PacketPipe(1, 64)
		defer app.Close()
		var dials int
		c := retryClient(t, fallbackEndpoints[:1], RetryPolicy{MaxAttempts: 2, AuthRetry: AuthRetryNoInteract},
			testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				dials++
				if dials > 1 {
					return nil, net.ErrClosed
				}
				return raw, nil
			}))
		c.config.PushUpdate = true
		link := updateAuthFailure{updateTestLink{
			metadataLink: metadataLink{PacketConn: raw, done: make(chan struct{})},
			pending:      make(chan tunnel.Configuration, 1),
		}}
		c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) { return link, nil }
		if err := c.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		link.pending <- tunnel.Configuration{}
		err := c.RunConfigured(t.Context(), device, func(_ context.Context, g TunnelGeneration) (func(), error) {
			if g.Reason == TunnelPushUpdate {
				return func() { close(link.done) }, errors.New("private rejection")
			}
			return nil, nil
		})
		if errorCode(err) != CodeTunnel || dials != 1 {
			t.Fatalf("configuration rejection lost: %v, dials=%d", err, dials)
		}
	})
}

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
