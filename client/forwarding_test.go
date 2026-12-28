package client

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type failingForwardConn struct {
	tunnel.PacketConn
	read  func(context.Context) (int, error)
	write func(context.Context) error
}

func (c failingForwardConn) ReadPacket(ctx context.Context, b []byte) (int, error) {
	if c.read != nil {
		return c.read(ctx)
	}
	return c.PacketConn.ReadPacket(ctx, b)
}

func (c failingForwardConn) WritePacket(ctx context.Context, b []byte) error {
	if c.write != nil {
		return c.write(ctx)
	}
	return c.PacketConn.WritePacket(ctx, b)
}

func TestSessionLossDuringBlockedDeviceIO(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cause error
		code  ErrorCode
		next  int
	}{
		{"disabled", io.EOF, CodeNetwork, -1},
		{"reconnect", net.ErrClosed, CodeNetwork, 1},
		{"timeout", context.DeadlineExceeded, CodeTimeout, 1},
		{"restart", tlscontrol.ErrPeerRestartSame, CodePeerRestart, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var peer transport.PacketConn
				c := retryClient(t, fallbackEndpoints[:2], RetryPolicy{DisableReconnect: tc.next < 0, InitialBackoff: time.Millisecond},
					testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
						local, remote := testkit.PacketPipe(1, 64)
						peer = remote
						t.Cleanup(func() { remote.Close() })
						return local, nil
					}))
				c.config.PushUpdate = true
				var done chan struct{}
				c.handshakes[0] = func(_ context.Context, _ Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
					done = make(chan struct{})
					return expiringLink{updateTestLink{metadataLink{PacketConn: raw, done: done}, make(chan tunnel.Configuration)}, tc.cause}, nil
				}
				c.handshakes[1] = c.handshakes[0]
				if err := c.Connect(ctx); err != nil {
					t.Fatal(err)
				}
				if err := peer.WritePacket(ctx, []byte{1}); err != nil {
					t.Fatal(err)
				}
				// With no application traffic or buffer space, neither device
				// operation can finish until the client cancels its context.
				packet, app := testkit.PacketPipe(0, 64)
				defer app.Close()
				device := &observedTunnel{PacketConn: packet}
				result := make(chan error, 1)
				var rolledBack bool
				go func() {
					result <- c.RunConfigured(ctx, device, func(_ context.Context, gen TunnelGeneration) (func(), error) {
						if gen.Reason == TunnelReconnect {
							if tc.next < 0 || gen.Endpoint != fallbackEndpoints[tc.next] {
								t.Errorf("unexpected reconnect endpoint %v", gen.Endpoint)
							}
							cancel()
							return nil, nil
						}
						return func() { rolledBack = true }, nil
					})
				}()
				synctest.Wait()
				if device.starts.Load() != 2 {
					t.Fatalf("device operations = %d", device.starts.Load())
				}
				close(done)
				synctest.Wait()
				if !rolledBack {
					t.Fatal("session loss left the device workers blocked")
				}
				reports := c.CompletedGenerationReports(0)
				if len(reports) != 1 || reports[0].Code != tc.code || reports[0].PacketsReceived != 0 {
					t.Fatalf("first generation = %+v", reports)
				}
				if tc.next < 0 {
					assertCode(t, <-result, tc.code)
				} else {
					assertCode(t, <-result, CodeCanceled)
					if c.Stats().Reconnects != 1 {
						t.Fatal("did not reconnect")
					}
				}
			})
		})
	}
}

func TestRunConfiguredStopsOnIndependentDeviceFailure(t *testing.T) {
	for _, sessionFirst := range []bool{true, false} {
		dials := 0
		deviceErr := errors.New("private device detail")
		readingSession, readingDevice := make(chan struct{}), make(chan struct{})
		sessionRead := func(ctx context.Context) (int, error) {
			close(readingSession)
			if sessionFirst {
				<-readingDevice
			} else {
				<-ctx.Done()
			}
			return 0, io.EOF
		}
		deviceRead := func(ctx context.Context) (int, error) {
			close(readingDevice)
			if sessionFirst {
				<-ctx.Done()
			} else {
				<-readingSession
			}
			return 0, deviceErr
		}
		c := retryClient(t, fallbackEndpoints[:2], RetryPolicy{InitialBackoff: time.Millisecond},
			testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				dials++
				local, peer := testkit.PacketPipe(1, 64)
				t.Cleanup(func() { peer.Close() })
				return local, nil
			}))
		for i := range c.handshakes {
			c.handshakes[i] = func(_ context.Context, _ Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
				if dials > 1 {
					return nil, tlscontrol.ErrAuth
				}
				return failingForwardConn{PacketConn: raw, read: sessionRead}, nil
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		if err := c.Connect(ctx); err != nil {
			t.Fatal(err)
		}
		err := c.RunConfigured(ctx, failingForwardConn{read: deviceRead}, nil)
		if errorCode(err) != CodeTunnel || dials != 1 || err.Error() == deviceErr.Error() {
			t.Fatalf("session first %v: RunConfigured = %v, dials = %d", sessionFirst, err, dials)
		}
		c.Close()
	}
}

func TestForwardingIndependentWriteAndCancellation(t *testing.T) {
	readOne := func(context.Context) (int, error) { return 1, nil }
	for _, tc := range []struct {
		name          string
		write, second error
		want          ErrorCode
	}{
		{"device write", errors.New("dead device"), io.EOF, CodeTunnel},
		{"peer halt", errors.New("dead device"), tlscontrol.ErrPeerStopped, CodePeerStopped},
		{"peer auth", errors.New("dead device"), tlscontrol.ErrAuth, CodeAuthentication},
		{"cancelled device", net.ErrClosed, io.EOF, CodeNetwork},
		{"cancelled deadline", context.DeadlineExceeded, io.EOF, CodeNetwork},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			writing := make(chan struct{})
			device := failingForwardConn{
				read: func(ctx context.Context) (int, error) {
					<-writing
					return readOne(ctx)
				},
				write: func(ctx context.Context) error {
					close(writing)
					<-ctx.Done()
					return tc.write
				},
			}
			// The outgoing worker can report a session error from a write,
			// while the incoming worker is stuck in a device write.
			session := failingForwardConn{read: readOne, write: func(context.Context) error { return tc.second }}
			c := &Client{}
			got := c.forwardSession(ctx, device, &connection{link: session}, make([]byte, 64), make([]byte, 64))
			if got.err.Code != tc.want {
				t.Fatalf("forwarding = %v, want %v", got.err, tc.want)
			}
		})
	}
}
