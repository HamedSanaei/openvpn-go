package client

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/hamedsanaei/openvpn-go/internal/session"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type expiringLink struct {
	updateTestLink
	cause error
}

func (e expiringLink) Err() error {
	select {
	case <-e.done:
		return e.cause
	default:
		return nil
	}
}

func TestSessionExpiryDuringDeviceIOAndSetup(t *testing.T) {
	for _, tc := range []struct {
		setup bool
		cause error
		want  ErrorCode
	}{{false, session.ErrSessionExpired, CodeSessionExpired}, {true, session.ErrSessionExpired, CodeSessionExpired}, {false, tlscontrol.ErrNegotiation, CodeProtocol}} {
		setup := tc.setup
		synctest.Test(t, func(t *testing.T) {
			local, peer := testkit.PacketPipe(1, 64)
			defer peer.Close()
			done := make(chan struct{})
			c := retryClient(t, fallbackEndpoints[:1], RetryPolicy{MaxAttempts: UnlimitedAttempts},
				testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) { return local, nil }))
			c.config.PushUpdate = tc.want == CodeProtocol
			c.handshakes[0] = func(_ context.Context, _ Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
				return expiringLink{updateTestLink{metadataLink{PacketConn: raw, done: done}, make(chan tunnel.Configuration)}, tc.cause}, nil
			}
			if err := c.Connect(t.Context()); err != nil {
				t.Fatal(err)
			}
			device, app := testkit.PacketPipe(1, 64)
			defer device.Close()
			defer app.Close()
			// Fill the device's outbound queue. Both workers must be cancellable
			// without requiring a caller cancellation or a fresh network packet.
			if err := device.WritePacket(t.Context(), []byte{1}); err != nil {
				t.Fatal(err)
			}
			if err := peer.WritePacket(t.Context(), []byte{2}); err != nil {
				t.Fatal(err)
			}
			observed := &observedTunnel{PacketConn: device}
			stopped := make(chan error, 1)
			rolledBack := false
			go func() {
				stopped <- c.RunConfigured(t.Context(), observed, func(ctx context.Context, _ TunnelGeneration) (func(), error) {
					if setup {
						<-ctx.Done()
						return nil, testTunnelCleanupError{ctx.Err()}
					}
					return func() { rolledBack = true }, nil
				})
			}()
			synctest.Wait()
			if !setup && observed.starts.Load() != 2 {
				t.Fatalf("device operations: %d", observed.starts.Load())
			}
			close(done)
			synctest.Wait()
			select {
			case err := <-stopped:
				assertCode(t, err, tc.want)
				if c.Stats().Attempts != 1 || rolledBack == setup || errors.Is(err, ErrTunnelCleanup) != setup {
					t.Fatalf("setup=%v, rollback=%v, attempts=%d, err=%v", setup, rolledBack, c.Stats().Attempts, err)
				}
				if setup {
					assertCode(t, c.Connect(t.Context()), CodeCleanup)
					assertCode(t, c.Close(), CodeCleanup)
				} else if err := c.Close(); err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("session exit did not join the forwarding workers")
			}
		})
	}
}
