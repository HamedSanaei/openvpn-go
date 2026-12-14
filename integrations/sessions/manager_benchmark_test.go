package sessions

import (
	"context"
	"errors"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// BenchmarkManagerStartStop measures admission, reservation, client
// construction and lease cleanup through the public manager API. It uses a
// failing device factory so no network or privileged tunnel is required.
func BenchmarkManagerStartStop(b *testing.B) {
	pki := testkit.NewPKI(b)
	cfg := client.Config{
		Endpoints:        []client.Endpoint{{Host: "127.0.0.1"}},
		ReceiveQueueSize: 4,
		TLS:              &client.TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey},
	}
	m, err := NewWithResources(
		Limits{Sessions: 1, PacketBytes: transport.DefaultPacketSize},
		ResourceLimits{BufferBytes: 1 << 20, FileDescriptors: 8},
	)
	if err != nil {
		b.Fatal(err)
	}
	defer m.Close()
	b.ReportAllocs()
	for b.Loop() {
		lease, err := m.Start(b.Context(), "bench", cfg, func(context.Context) (tunnel.PacketConn, client.TunnelConfigurer, error) {
			return nil, nil, errors.New("benchmark stop")
		})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := lease.Wait(b.Context()); err != nil {
			b.Fatal(err)
		}
	}
	if usage := m.Usage(); usage != (Usage{}) {
		b.Fatalf("benchmark retained reservations: %+v", usage)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "starts/s")
}
