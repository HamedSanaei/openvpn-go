package server

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func TestReplayPolicyValidation(t *testing.T) {
	pki := testPKI(t)
	s := testServerConfig(t, pki)
	c := testClientConfig(pki, "udp", 1194)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	for _, policy := range []ReplayPolicy{
		{Packets: -1}, {Packets: 65}, {MaxAge: -time.Second},
		{MaxAge: time.Millisecond}, {MaxAge: 16 * time.Second},
	} {
		s.ReplayPolicy, c.ReplayPolicy = policy, policy
		if srv, err := NewUDP(s, socket); srv != nil || !errors.Is(err, ErrConfig) {
			t.Fatalf("server policy %+v: %v", policy, err)
		}
		var configErr *client.Error
		if cli, err := client.New(c); cli != nil || !errors.As(err, &configErr) || configErr.Code != client.CodeConfig {
			t.Fatalf("client policy %+v: %v", policy, err)
		}
	}
	if err := socket.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("server closed caller socket: %v", err)
	}
}

// Swap the first two encrypted data frames in both directions while leaving
// control traffic alone. The third frame is a sentinel for rejected packets.
type replayDialer struct{}

func (replayDialer) DialPacket(ctx context.Context, network, address string) (transport.PacketConn, error) {
	conn, err := (transport.SocketDialer{}).DialPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	return &replayConn{PacketConn: conn}, nil
}

type replayConn struct {
	transport.PacketConn
	out, in []byte
	release bool
}

func (c *replayConn) WritePacket(ctx context.Context, packet []byte) error {
	_, _, id, ok := data.ParseDataV2Header(packet)
	if ok && id == 1 {
		c.out = bytes.Clone(packet)
		return nil
	}
	if err := c.PacketConn.WritePacket(ctx, packet); err != nil {
		return err
	}
	if ok && id == 2 {
		return c.PacketConn.WritePacket(ctx, c.out)
	}
	return nil
}

func (c *replayConn) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if c.release {
		c.release = false
		return copy(dst, c.in), nil
	}
	for {
		n, err := c.PacketConn.ReadPacket(ctx, dst)
		if err != nil {
			return 0, err
		}
		_, _, id, ok := data.ParseDataV2Header(dst[:n])
		if ok && id == 1 {
			c.in = bytes.Clone(dst[:n])
			continue
		}
		c.release = ok && id == 2
		return n, nil
	}
}

func TestReplayPolicyUDPLoopback(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ReplayPolicy = ReplayPolicy{Packets: 1}
	srv, port, device, app := startTestServer(t, "udp", cfg)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()
	cc := testClientConfig(pki, "udp", port)
	cc.ReplayPolicy = client.ReplayPolicy{Packets: 1}
	cc.Dialer = replayDialer{}
	rc := startRunningClient(t, cc)
	for _, flow := range []struct {
		src, dst transport.PacketConn
		from, to string
	}{
		{rc.app, app, "10.49.0.2", "10.49.0.1"},
		{app, rc.app, "10.49.0.1", "10.49.0.2"},
	} {
		for _, id := range []byte{1, 2, 3} {
			if err := flow.src.WritePacket(ctx, ipv4Packet(flow.from, flow.to, []byte{id})); err != nil {
				t.Fatal(err)
			}
		}
		buf := make([]byte, 2048)
		for _, want := range []byte{2, 3} {
			n, err := flow.dst.ReadPacket(ctx, buf)
			if err != nil || n != 21 || buf[20] != want {
				t.Fatalf("to %s: expected payload %d, got %d bytes, payload %d, error %v", flow.to, want, n, buf[20], err)
			}
		}
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
