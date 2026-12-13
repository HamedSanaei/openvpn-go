package session

import (
	"context"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestAuthenticatedKeepaliveAndInvalidData(t *testing.T) {
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		raw := make([]byte, size)
		for i := range raw {
			raw[i] = byte(i)
		}
		return raw, nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	keys.Send, keys.Receive = keys.Receive, keys.Send
	peer, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{
		channel: channel, inbound: make(chan []byte, 1), rotate: make(chan struct{}, 1),
		info:      tlscontrol.Negotiation{PingTimeout: time.Second},
		packetMTU: 1280, opts: Options{MaxPacketSize: 1400, TunnelMTU: 1280},
	}
	packet, err := peer.Seal([]byte(data.Keepalive))
	if err != nil {
		t.Fatal(err)
	}
	s.receive(packet)
	authenticated := s.lastRecv
	if authenticated.IsZero() || len(s.inbound) != 0 {
		t.Fatal("keepalive was forwarded or did not update authenticated liveness")
	}
	if drops := s.DropStats(); drops != (DropStats{}) {
		t.Fatalf("keepalive was counted as a drop: %+v", drops)
	}
	s.receive(packet)
	if !authenticated.Equal(s.lastRecv) {
		t.Fatal("a replay extended liveness")
	}

	packet, err = peer.Seal([]byte{42})
	if err != nil {
		t.Fatal(err)
	}
	s.receive(packet)
	if !authenticated.Equal(s.lastRecv) || len(s.inbound) != 0 {
		t.Fatal("non-IP data extended liveness or was forwarded")
	}
	if _, err := s.maintain(authenticated.Add(time.Second)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("liveness timeout = %v", err)
	}
	s.info.PingExit = true
	if _, err := s.maintain(authenticated.Add(time.Second)); !errors.Is(err, tlscontrol.ErrPeerStopped) {
		t.Fatalf("peer-requested exit = %v", err)
	}
	for _, size := range []int{1281, 1280} {
		cleartext := make([]byte, size)
		cleartext[0] = 0x60
		binary.BigEndian.PutUint16(cleartext[4:], uint16(size-40))
		if size > s.packetMTU && !errors.Is(s.WritePacket(t.Context(), cleartext), tunnel.ErrMTUExceeded) {
			t.Fatal("outbound packet above the inner MTU was accepted")
		}
		packet, err = peer.Seal(cleartext)
		if err != nil {
			t.Fatal(err)
		}
		s.receive(packet)
		if size > s.packetMTU {
			if len(s.inbound) != 0 || !s.lastRecv.Equal(authenticated) {
				t.Fatal("oversized authenticated packet was forwarded or refreshed liveness")
			}
		} else if len(s.inbound) != 1 || len(<-s.inbound) != size {
			t.Fatal("packet at the MTU was dropped")
		}
	}
	if err := s.WritePacket(t.Context(), make([]byte, 1400)); !errors.Is(err, tunnel.ErrMTUExceeded) {
		t.Fatalf("configured tunnel limit overrides outbound hard frame error: %v", err)
	}
	s.opts.TunnelMTU, s.packetMTU = 0, 1400-data.Overhead
	if err := s.WritePacket(t.Context(), make([]byte, 1400)); !errors.Is(err, tunnel.ErrMTUExceeded) {
		t.Fatalf("hard frame limit = %v", err)
	}

	ip := make([]byte, 40)
	ip[0] = 0x60
	for range 3 {
		frame, err := peer.Seal(ip)
		if err != nil {
			t.Fatal(err)
		}
		s.receive(frame)
	}
	if stats := s.inboundQueue.Stats(); stats.Dropped != 2 || stats.HighWater != 1 {
		t.Fatalf("authenticated inbound drops = %+v", stats)
	}
	drops := s.DropStats()
	if drops.InvalidPayloadDrops != 1 || drops.OversizedPayloadDrops != 1 ||
		drops.IPv6PolicyDrops != 0 || drops.FragmentRejectedDrops != 0 ||
		drops.FragmentExpiredDrops != 0 || drops.FragmentOverflowDrops != 0 {
		t.Fatalf("authenticated payload drop accounting = %+v", drops)
	}
}

func TestIPv6PolicyDropAccounting(t *testing.T) {
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		return make([]byte, size), nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	keys.Send, keys.Receive = keys.Receive, keys.Send
	peer, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{
		channel: channel, inbound: make(chan []byte, 1), rotate: make(chan struct{}, 1),
		info:      tlscontrol.Negotiation{Tunnel: tunnel.Configuration{BlockIPv6: true}},
		packetMTU: 1280, opts: Options{MaxPacketSize: 1400, TunnelMTU: 1280},
	}
	ipv6 := make([]byte, 40)
	ipv6[0] = 0x60
	binary.BigEndian.PutUint16(ipv6[4:6], 0)
	frame, err := peer.Seal(ipv6)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.receive(frame); err != nil {
		t.Fatal(err)
	}
	if drops := s.DropStats(); drops.IPv6PolicyDrops != 1 {
		t.Fatalf("IPv6 policy drops = %+v", drops)
	}
	if !s.lastRecv.IsZero() || len(s.inbound) != 0 {
		t.Fatal("blocked IPv6 payload refreshed liveness or was delivered")
	}
}
