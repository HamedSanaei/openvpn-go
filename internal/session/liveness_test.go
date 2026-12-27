package session

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/observability"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// Keep the real reliable streams and TLS handshake. Inject faults only at
// the client's packet boundary, inside the synctest clock.
type livenessConn struct {
	transport.PacketConn
	intercept func(context.Context, []byte) (handled bool, err error)
}

func (c livenessConn) WritePacket(ctx context.Context, packet []byte) error {
	if c.intercept != nil {
		if handled, err := c.intercept(ctx, packet); handled {
			return err
		}
	}
	return c.PacketConn.WritePacket(ctx, packet)
}

type livenessOpenResult struct {
	session *Session
	err     error
}

type livenessPeer struct {
	*control.Mux
	stream *control.Stream
	opts   tlscontrol.ServerOptions
	raw    transport.PacketConn
	result <-chan livenessOpenResult
}

func startLivenessHandshake(t *testing.T, ctx context.Context, intercept func(context.Context, []byte) (bool, error)) livenessPeer {
	t.Helper()
	pki := testkit.NewPKI(t)
	clientTLS, err := tlscontrol.ClientConfig(pki.CA, pki.Client.Certificate, pki.Client.PrivateKey, false, false)
	if err != nil {
		t.Fatal(err)
	}
	clientTLS.ServerName = testkit.TestServerName
	certificate, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	serverTLS, err := tlscontrol.ServerTLSConfig(certificate, clientTLS.RootCAs)
	if err != nil {
		t.Fatal(err)
	}

	client, server := testkit.PacketPipe(16, 4096)
	t.Cleanup(func() { server.Close() })
	mux, err := control.NewServerMux(server, 4096, false, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mux.Close)
	result := make(chan livenessOpenResult, 1)
	go func() {
		s, err := Open(ctx, livenessConn{client, intercept}, Options{
			TLS: tlscontrol.Options{
				TLS: clientTLS, Network: "tcp", Ciphers: []string{crypt.AES256GCM},
				Auth: tlscontrol.NewAuthentication(tlscontrol.Credentials{}),
			},
			MaxPacketSize: 4096, HandshakeLimit: 4 * time.Second, ReceiveQueueSize: 2,
		})
		result <- livenessOpenResult{s, err}
	}()
	stream, err := mux.AcceptInitial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	opts := tlscontrol.ServerOptions{
		TLS: serverTLS, Network: "tcp", PeerID: 1,
		Prefix:  netip.MustParsePrefix("10.49.0.0/24"),
		Gateway: netip.MustParseAddr("10.49.0.1"), ClientIP: netip.MustParseAddr("10.49.0.2"),
		PingInterval: time.Second, PingTimeout: 60 * time.Second,
	}
	return livenessPeer{mux, stream, opts, server, result}
}

func (p livenessPeer) establish(t *testing.T, ctx context.Context) (*Session, *tlscontrol.ServerLink, *data.Channel) {
	t.Helper()
	link, err := tlscontrol.EstablishServer(ctx, p.stream, p.opts)
	if err != nil {
		t.Fatal(err)
	}
	got := <-p.result
	if got.err != nil {
		t.Fatal(got.err)
	}
	t.Cleanup(func() { got.session.Close() })
	keys, err := link.DataKeys()
	if err != nil {
		t.Fatal(err)
	}
	sender, err := data.NewChannel(p.opts.PeerID, false, keys)
	if err != nil {
		t.Fatal(err)
	}
	return got.session, link, sender
}

func TestRefusedResetACKStopsBeforeTLS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var progress observability.Progress
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		var refused atomic.Int32
		p := startLivenessHandshake(t, observability.WithProgress(ctx, &progress), func(_ context.Context, packet []byte) (bool, error) {
			if wire.Opcode(packet[0]>>3) == wire.ACK {
				refused.Add(1)
				return true, errors.New("synthetic ACK write failure")
			}
			return false, nil
		})
		got := <-p.result
		if refused.Load() != 1 || got.session != nil || !errors.Is(got.err, control.ErrTransport) ||
			progress.Phase != observability.PhaseResetACK || ctx.Err() != nil {
			t.Fatalf("refused ACKs=%d phase=%s session=%t err=%v", refused.Load(), progress.Phase, got.session != nil, got.err)
		}
	})
}

func TestHandshakeInterruptedAfterTLS(t *testing.T) {
	for _, tc := range []struct {
		name string
		want error
	}{
		{"deadline", context.DeadlineExceeded},
		{"cancel", context.Canceled},
		{"link", control.ErrTransport},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var progress observability.Progress
				ctx, cancel := context.WithTimeout(t.Context(), time.Second)
				defer cancel()
				p := startLivenessHandshake(t, observability.WithProgress(ctx, &progress), nil)
				peer := tls.Server(p.stream.Conn(), p.opts.TLS)
				if err := peer.HandshakeContext(ctx); err != nil {
					t.Fatal(err)
				}
				// Consume the first KM2 bytes without ever replying.
				deadline, _ := ctx.Deadline()
				if err := peer.SetReadDeadline(deadline); err != nil {
					t.Fatal(err)
				}
				var header [5]byte
				if _, err := peer.Read(header[:]); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if progress.Phase != observability.PhaseKeyMethodRead {
					t.Fatalf("stalled in %s", progress.Phase)
				}
				switch tc.name {
				case "cancel":
					cancel()
				case "link":
					// Closing just the server stream leaves the shared packet
					// endpoint live. Force the actual transport to fail.
					p.raw.Close()
				}
				got := <-p.result
				if got.session != nil || !errors.Is(got.err, tc.want) {
					t.Fatalf("Open returned session=%t, error=%v, want %v", got.session != nil, got.err, tc.want)
				}
			})
		})
	}
}

func TestWithheldPushACKRollsBackAdmissionInOrder(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		var admitted atomic.Bool
		var withheld atomic.Int32
		p := startLivenessHandshake(t, ctx, func(_ context.Context, packet []byte) (bool, error) {
			if admitted.Load() && wire.Opcode(packet[0]>>3) == wire.ACK {
				withheld.Add(1)
				return true, nil
			}
			return false, nil
		})
		var calls []string
		p.opts.Authenticate = func(context.Context, tlscontrol.ServerAuthRequest) (string, error) {
			calls = append(calls, "authenticate")
			return "test-user", nil
		}
		p.opts.Admit = func(id tlscontrol.ServerIdentity) (tlscontrol.ServerAssignment, func(), error) {
			calls = append(calls, "admit "+id.UserID)
			admitted.Store(true)
			return tlscontrol.ServerAssignment{PeerID: p.opts.PeerID, Tunnel: tunnel.Configuration{
					IPv4: netip.PrefixFrom(p.opts.ClientIP, 24), GatewayIPv4: p.opts.Gateway,
					Topology: tunnel.TopologySubnet,
				}}, func() {
					if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
						t.Error("admission released before the ACK deadline")
					}
					calls = append(calls, "release")
				}, nil
		}
		link, err := tlscontrol.EstablishServer(ctx, p.stream, p.opts)
		if link != nil || !errors.Is(err, context.DeadlineExceeded) || ctx.Err() == nil {
			t.Fatalf("server committed without the final ACK or failed early: %v", err)
		}
		got := <-p.result
		if got.err != nil {
			t.Fatal(got.err)
		}
		defer got.session.Close()
		if withheld.Load() == 0 || !slices.Equal(calls, []string{"authenticate", "admit test-user", "release"}) {
			t.Fatalf("withheld ACKs=%d, callback order=%v", withheld.Load(), calls)
		}
	})
}

func TestStalledKeepaliveReceivesAndCancels(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		blocked := make(chan []byte, 1)
		returned := make(chan error, 1)
		p := startLivenessHandshake(t, ctx, func(ctx context.Context, packet []byte) (bool, error) {
			if wire.Opcode(packet[0]>>3) != wire.DataV2 {
				return false, nil
			}
			blocked <- bytes.Clone(packet)
			<-ctx.Done()
			returned <- ctx.Err()
			return true, ctx.Err()
		})
		s, _, sender := p.establish(t, ctx)
		select {
		case frame := <-blocked:
			plain, err := sender.Open(frame, time.Now())
			if err != nil || !data.IsKeepalive(plain) {
				t.Fatalf("blocked frame was not a keepalive: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("keepalive never reached transport")
		}
		time.Sleep(time.Second)
		for i := range 3 {
			packet, err := sender.Seal(validIPPacket(64, false, byte(i)))
			if err != nil {
				t.Fatal(err)
			}
			if err := p.Write(ctx, packet); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if _, stats := s.QueueStats(); stats.HighWater != 2 || stats.Dropped != 1 {
			t.Fatalf("inbound queue while write blocked: %+v", stats)
		}
		var buf [64]byte
		if n, err := s.ReadPacket(ctx, buf[:]); err != nil || !bytes.Equal(buf[:n], validIPPacket(64, false, 0)) {
			t.Fatalf("inbound forwarding: n=%d err=%v", n, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-returned:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("keepalive write: %v", err)
			}
		default:
			t.Fatal("Close returned before joining keepalive write")
		}
	})
}

func TestRekeyRetiresControlBeforeDataOverlapEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		p := startLivenessHandshake(t, ctx, nil)
		p.opts.PingInterval = 50 * time.Second
		s, first, sender := p.establish(t, ctx)
		oldLink := s.link
		seal := func(marker byte) []byte {
			t.Helper()
			frame, err := sender.Seal(validIPPacket(64, false, marker))
			if err != nil {
				t.Fatal(err)
			}
			return frame
		}
		// Separate, unseen frames distinguish expiry from replay rejection.
		overlap, late := seal(1), seal(2)
		p.Expect(p.stream, 1)
		next, err := p.StartServerRekey(1, control.Reset{})
		if err != nil {
			t.Fatal(err)
		}
		defer next.Close()
		replacement, err := tlscontrol.EstablishServerRekey(ctx, next, p.opts, first.Info, first.Identity)
		if err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if _, id := s.Info(); id != 1 {
			t.Fatalf("installed key ID = %d", id)
		}
		if err := oldLink.NotifyExit(ctx); err == nil || ctx.Err() != nil {
			t.Fatalf("retired control stream did not fail promptly: %v", err)
		}
		keys, err := replacement.DataKeys()
		if err != nil {
			t.Fatal(err)
		}
		// Use the documented 30-second peer-initiated overlap, independent
		// of the client's chosen retirement time.
		if err := sender.Promote(1, keys, time.Now().Add(30*time.Second)); err != nil {
			t.Fatal(err)
		}
		read := func(marker byte) {
			t.Helper()
			var buf [64]byte
			n, err := s.ReadPacket(ctx, buf[:])
			if err != nil || !bytes.Equal(buf[:n], validIPPacket(64, false, marker)) {
				t.Fatalf("expected payload %d, got %d bytes (marker %d), err=%v", marker, n, buf[20], err)
			}
		}
		time.Sleep(29 * time.Second)
		if err := p.Write(ctx, overlap); err != nil {
			t.Fatal(err)
		}
		read(1)
		// The next accepted packet must be the replacement's. The old
		// frame also must not reset the peer's liveness deadline.
		last := s.lastRecv
		time.Sleep(time.Second)
		if err := p.Write(ctx, late); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !s.lastRecv.Equal(last) || len(s.inbound) != 0 {
			t.Fatal("expired key refreshed liveness or delivered data")
		}
		if err := p.Write(ctx, seal(3)); err != nil {
			t.Fatal(err)
		}
		read(3)
	})
}
