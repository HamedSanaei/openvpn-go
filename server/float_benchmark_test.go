package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type floatBenchmarkTunnel struct {
	writes chan struct{}
}

func (t *floatBenchmarkTunnel) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func (t *floatBenchmarkTunnel) WritePacket(ctx context.Context, packet []byte) error {
	select {
	case t.writes <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *floatBenchmarkTunnel) Close() error { return nil }

// BenchmarkUDPFloatBoundTraffic measures authenticated established-session
// forwarding with endpoint-pinned UDP (Float disabled) versus Float enabled.
// It uses a real loopback OpenVPN Go client and server session and reports one
// round-trip-gated packet per iteration on the same host; it is development
// evidence, not production capacity qualification.
func BenchmarkUDPFloatBoundTraffic(b *testing.B) {
	pki := testkit.NewPKI(b)
	block, _ := pem.Decode(pki.CA)
	if block == nil {
		b.Fatal("invalid test CA")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		b.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cert, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		b.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		allow bool
	}{
		{"float_disabled", false},
		{"float_enabled", true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			port := uint16(socket.LocalAddr().(*net.UDPAddr).Port)
			cfg := Config{
				Certificate: cert, ClientCAs: roots,
				Gateway:       netip.MustParsePrefix("10.49.0.1/24"),
				ClientIP:      netip.MustParseAddr("10.49.0.2"),
				AllowUDPFloat: tc.allow,
				RekeyInterval: -1,
			}
			srv, err := NewUDP(cfg, socket)
			if err != nil {
				_ = socket.Close()
				b.Fatal(err)
			}
			sink := &floatBenchmarkTunnel{writes: make(chan struct{}, 128)}
			serverCtx, cancelServer := context.WithCancel(context.Background())
			serverDone := make(chan struct{})
			go func() {
				defer close(serverDone)
				_ = srv.Start(serverCtx, sink)
			}()
			b.Cleanup(func() {
				cancelServer()
				<-serverDone
				_ = srv.Close()
			})

			clientCfg := client.Config{
				Endpoints: []client.Endpoint{{
					Host: "127.0.0.1", Network: "udp4", Port: port,
					ServerName: testkit.TestServerName,
				}},
				TLS: &client.TLSConfig{
					CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey,
				},
				HandshakeTimeout:  5 * time.Second,
				DisableTimedRekey: true,
				Retry:             client.RetryPolicy{DisableReconnect: true},
			}
			c, err := client.New(clientCfg)
			if err != nil {
				b.Fatal(err)
			}
			clientCtx, cancelClient := context.WithCancel(context.Background())
			if err := c.Connect(clientCtx); err != nil {
				cancelClient()
				_ = c.Close()
				b.Fatal(err)
			}
			clientDevice, clientApp := testkit.PacketPipe(64, transport.DefaultPacketSize)
			clientDone := make(chan struct{})
			go func() {
				defer close(clientDone)
				_ = c.Run(clientCtx, clientDevice)
			}()
			b.Cleanup(func() {
				cancelClient()
				<-clientDone
				_ = c.Close()
				_ = clientDevice.Close()
				_ = clientApp.Close()
			})

			packet := ipv4Packet("10.49.0.2", "10.49.0.1", make([]byte, 1400-20))
			// Warm the path and establish both app and server workers before
			// measurement.
			if err := clientApp.WritePacket(context.Background(), packet); err != nil {
				b.Fatal(err)
			}
			select {
			case <-sink.writes:
			case <-time.After(3 * time.Second):
				b.Fatal("warmup packet not forwarded")
			}
			b.SetBytes(int64(len(packet)))
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if err := clientApp.WritePacket(context.Background(), packet); err != nil {
					b.Fatal(err)
				}
				select {
				case <-sink.writes:
				case <-time.After(3 * time.Second):
					b.Fatal("benchmark packet not forwarded")
				}
			}
			b.StopTimer()
		})
	}
}

var _ tunnel.PacketConn = (*floatBenchmarkTunnel)(nil)
