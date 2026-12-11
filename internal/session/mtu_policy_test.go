package session

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestEffectiveTunnelMTUDefaultPolicy(t *testing.T) {
	ipv6 := netip.MustParsePrefix("fd00::/64")
	for _, test := range []struct {
		name       string
		frameMTU   int
		configured int
		pushed     int
		ipv6       bool
		want       int
		wantErr    bool
	}{
		{"implicit_default", 16360, 0, 0, false, 1500, false},
		{"explicit_1400", 16360, 1400, 0, false, 1400, false},
		{"explicit_2000", 16360, 2000, 0, false, 2000, false},
		{"peer_larger_than_default", 16360, 0, 1600, false, 1600, false},
		{"peer_lower_than_explicit", 16360, 1400, 1200, false, 1200, false},
		{"explicit_cap_beats_larger_push", 16360, 1400, 1600, false, 1400, false},
		{"peer_push_bounded_by_explicit", 2000, 2000, 1600, false, 1600, false},
		{"peer_push_cannot_exceed_frame", 1600, 2000, 2200, false, 1600, false},
		{"frame_below_default", 1200, 0, 0, false, 1200, false},
		{"frame_below_push", 1200, 0, 1600, false, 1200, false},
		{"explicit_below_default", 1200, 1400, 0, false, 1200, false},
		{"ipv6_minimum", 16360, 0, 1280, true, 1280, false},
		{"ipv6_below_minimum", 1200, 0, 0, true, 1200, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			info := tlscontrol.Negotiation{
				Tunnel: tunnel.Configuration{MTU: uint16(test.pushed)},
			}
			if test.ipv6 {
				info.Tunnel.IPv6 = ipv6
			}
			err := applyTunnelMTU(&info, test.frameMTU, test.configured)
			if (err != nil) != test.wantErr {
				t.Fatalf("effective MTU error = %v, want error %t", err, test.wantErr)
			}
			if test.wantErr {
				return
			}
			if int(info.Tunnel.MTU) != test.want || info.PacketMTU != test.want {
				t.Fatalf("reported tunnel MTU = %d, packet ceiling = %d, want %d",
					info.Tunnel.MTU, info.PacketMTU, test.want)
			}
		})
	}
}

func TestTunnelMTUPacketBoundary(t *testing.T) {
	for _, test := range []struct {
		name       string
		mtu        int
		frameLimit int
		ipv6       bool
	}{
		{"default_1500", 1500, transport.DefaultPacketSize, false},
		{"explicit_1400", 1400, transport.DefaultPacketSize, false},
		{"explicit_2000", 2000, transport.DefaultPacketSize, false},
		{"frame_bound_1376", 1376, 1400, false},
		{"ipv6_1280", 1280, transport.DefaultPacketSize, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, peer := newMTUSession(t, test.mtu, test.frameLimit, test.ipv6)
			atLimit := validIPPacket(test.mtu, test.ipv6)
			if err := s.WritePacket(t.Context(), atLimit); err != nil {
				t.Fatalf("packet at MTU was rejected: %v", err)
			}
			overLimit := validIPPacket(test.mtu+1, test.ipv6)
			if err := s.WritePacket(t.Context(), overLimit); !errors.Is(err, tunnel.ErrMTUExceeded) {
				t.Fatalf("outbound packet above MTU = %v", err)
			}

			frame, err := peer.Seal(atLimit)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.receive(frame); err != nil {
				t.Fatal(err)
			}
			if len(s.inbound) != 1 {
				t.Fatal("packet at MTU was not delivered")
			}
			frame, err = peer.Seal(overLimit)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.receive(frame); err != nil {
				t.Fatal(err)
			}
			if len(s.inbound) != 1 || s.DropStats().OversizedPayloadDrops != 1 {
				t.Fatalf("inbound boundary accounting = %d queued, %+v", len(s.inbound), s.DropStats())
			}
		})
	}
}

func TestRekeyKeepsActivePacketCeiling(t *testing.T) {
	// Rekey installs a copy of the previous authenticated negotiation but
	// leaves the active packetMTU untouched. The next packet must still be
	// measured against the original effective ceiling.
	s := &Session{
		packetMTU: 1500,
		info: tlscontrol.Negotiation{
			Tunnel:    tunnel.Configuration{MTU: 1500},
			PacketMTU: 1500,
		},
	}
	if err := s.WritePacket(t.Context(), validIPPacket(1501, false)); !errors.Is(err, tunnel.ErrMTUExceeded) {
		t.Fatalf("rekey changed the active ceiling: %v", err)
	}
}

func newMTUSession(t *testing.T, mtu, frameLimit int, ipv6 bool) (*Session, *data.Channel) {
	t.Helper()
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
	raw, other := testkit.PacketPipe(4, frameLimit)
	t.Cleanup(func() { other.Close() })
	mux, err := control.NewMux(raw, control.Protection{}, frameLimit, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mux.Close() })
	s := &Session{
		mux: mux, ctx: t.Context(), packetMTU: mtu, channel: channel,
		writeGate: make(chan struct{}, 1), inbound: make(chan []byte, 2),
		rotate: make(chan struct{}, 1),
		info:   tlscontrol.Negotiation{Tunnel: tunnel.Configuration{IPv6: netip.MustParsePrefix("fd00::/64")}},
	}
	if !ipv6 {
		s.info.Tunnel.IPv6 = netip.Prefix{}
	}
	return s, peer
}

func validIPPacket(size int, ipv6 bool) []byte {
	packet := make([]byte, size)
	if ipv6 {
		packet[0] = 0x60
		binary.BigEndian.PutUint16(packet[4:6], uint16(size-40))
		return packet
	}
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(size))
	return packet
}
