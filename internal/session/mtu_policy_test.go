package session

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"time"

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

func TestPacketBudgetAndApplyTunnelMTUComposition(t *testing.T) {
	for _, tc := range []struct {
		name          string
		udp           bool
		maxPacketSize int
		tunnelMTU     int
		fragmentSize  int
		pushedMTU     int
		wantEffective int
	}{
		{"udp_default_no_push", true, transport.DefaultPacketSize, 0, 0, 0, 1500},
		{"tcp_default_no_push", false, transport.DefaultPacketSize, 0, 0, 0, 1500},
		{"udp_explicit_below_1500", true, transport.DefaultPacketSize, 1400, 0, 0, 1400},
		{"tcp_explicit_above_1500", false, transport.DefaultPacketSize, 2000, 0, 0, 2000},
		{"udp_pushed_smaller", true, transport.DefaultPacketSize, 0, 0, 1320, 1320},
		{"udp_pushed_larger", true, transport.DefaultPacketSize, 0, 0, 1600, 1600},
		{"udp_frame_budget_limited", true, 1400, 0, 0, 0, 1376},
		{"tcp_frame_budget_caps_explicit", false, 1400, 2000, 0, 0, 1376},
		{"udp_fragmented_default", true, transport.DefaultPacketSize, 0, 1200, 0, 1500},
		{"udp_fragmented_explicit_2000", true, transport.DefaultPacketSize, 2000, 1200, 0, 2000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				MaxPacketSize: tc.maxPacketSize,
				TunnelMTU:     tc.tunnelMTU,
				FragmentSize:  tc.fragmentSize,
			}
			_, budgetMTU, fragments, err := packetBudget(nil, opts, tc.udp)
			if err != nil {
				t.Fatal(err)
			}
			if (tc.fragmentSize != 0) != (fragments != nil) {
				t.Fatalf("fragmenter presence = %t, want %t", fragments != nil, tc.fragmentSize != 0)
			}
			info := tlscontrol.Negotiation{Tunnel: tunnel.Configuration{MTU: uint16(tc.pushedMTU)}}
			if err := applyTunnelMTU(&info, budgetMTU, opts.TunnelMTU); err != nil {
				t.Fatal(err)
			}
			if int(info.Tunnel.MTU) != tc.wantEffective || info.PacketMTU != tc.wantEffective {
				t.Fatalf("effective MTU = (Tunnel.MTU=%d PacketMTU=%d), want %d",
					info.Tunnel.MTU, info.PacketMTU, tc.wantEffective)
			}
		})
	}
}

func TestUncompressedLZOWithoutFragmentation(t *testing.T) {
	const frameLimit = 1400
	opts := Options{MaxPacketSize: frameLimit, TLS: tlscontrol.Options{Framing: tlscontrol.LZOStub}}
	_, mtu, fragments, err := packetBudget(nil, opts, false)
	if err != nil || mtu != frameLimit-data.Overhead-1 || fragments != nil {
		t.Fatalf("stub framing budget = %d, fragments present = %v, error = %v", mtu, fragments != nil, err)
	}
	s, peer, wirePeer, _ := newMTUSession(t, mtu, frameLimit, false, false, 0, false)
	s.opts = opts
	packet := validIPPacket(mtu, false, 1)
	if err := s.WritePacket(t.Context(), packet); err != nil {
		t.Fatal(err)
	}
	for _, b := range s.plainBuffer[:len(packet)+1] {
		if b != 0 {
			t.Fatal("LZO scratch buffer retained plaintext after sealing")
		}
	}
	framed := append([]byte{uncompressedLZO}, packet...)
	if got := readOutboundFromPeer(t, wirePeer, peer, nil, mtu); !bytes.Equal(got, framed) {
		t.Fatal("outbound AEAD payload has incorrect stub framing")
	}

	badMarker := bytes.Clone(framed)
	badMarker[0] = 0x66 // Compressed LZO marker.
	for _, plain := range [][]byte{badMarker, packet, framed} {
		wire, err := peer.Seal(plain)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.receive(wire); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.inbound) != 1 || s.DropStats().InvalidPayloadDrops != 2 {
		t.Fatalf("inbound stub framing accepted invalid payloads: queued=%d, drops=%+v", len(s.inbound), s.DropStats())
	}
	if got := <-s.inbound; !bytes.Equal(got, packet) {
		t.Fatal("inbound stub marker was not stripped")
	}
}

func TestTunnelMTUPacketBoundary(t *testing.T) {
	for _, test := range []struct {
		name         string
		mtu          int
		frameLimit   int
		udp          bool
		dataV1       bool
		fragmentSize int
		ipv6         bool
	}{
		{"udp_v2_default_1500", 1500, transport.DefaultPacketSize, true, false, 0, false},
		{"udp_v2_explicit_1400", 1400, transport.DefaultPacketSize, true, false, 0, false},
		{"udp_v2_explicit_2000", 2000, transport.DefaultPacketSize, true, false, 0, false},
		{"udp_v2_frame_bound_1376", 1376, 1400, true, false, 0, false},
		{"udp_v2_ipv6_1280", 1280, transport.DefaultPacketSize, true, false, 0, true},
		{"tcp_v2_default_1500", 1500, transport.DefaultPacketSize, false, false, 0, false},
		{"tcp_v2_explicit_1400", 1400, transport.DefaultPacketSize, false, false, 0, false},
		{"tcp_v2_explicit_2000", 2000, transport.DefaultPacketSize, false, false, 0, false},
		{"udp_v1_default_1500", 1500, transport.DefaultPacketSize, true, true, 0, false},
		{"udp_v1_explicit_1400", 1400, transport.DefaultPacketSize, true, true, 0, false},
		{"tcp_v1_default_1500", 1500, transport.DefaultPacketSize, false, true, 0, false},
		{"udp_fragment_default_1500", 1500, transport.DefaultPacketSize, true, false, 1200, false},
		{"udp_fragment_explicit_2000", 2000, transport.DefaultPacketSize, true, false, 1200, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			s, peer, wirePeer, peerFrag := newMTUSession(t, test.mtu, test.frameLimit, test.udp, test.dataV1, test.fragmentSize, test.ipv6)

			atLimit := validIPPacket(test.mtu, test.ipv6, 0x11)
			if err := s.WritePacket(t.Context(), atLimit); err != nil {
				t.Fatalf("packet at MTU was rejected: %v", err)
			}
			gotOutbound := readOutboundFromPeer(t, wirePeer, peer, peerFrag, test.mtu)
			if !bytes.Equal(gotOutbound, atLimit) {
				t.Fatalf("outbound payload at MTU did not match (got %d bytes, want %d)", len(gotOutbound), len(atLimit))
			}

			overLimit := validIPPacket(test.mtu+1, test.ipv6, 0x22)
			if err := s.WritePacket(t.Context(), overLimit); !errors.Is(err, tunnel.ErrMTUExceeded) {
				t.Fatalf("outbound packet above MTU = %v", err)
			}

			// A subsequent valid packet after rejection must remain functional
			// and be the next packet observed by the peer.
			afterReject := validIPPacket(test.mtu, test.ipv6, 0x33)
			if err := s.WritePacket(t.Context(), afterReject); err != nil {
				t.Fatalf("subsequent outbound packet after rejection failed: %v", err)
			}
			gotAfter := readOutboundFromPeer(t, wirePeer, peer, peerFrag, test.mtu)
			if !bytes.Equal(gotAfter, afterReject) {
				t.Fatalf("subsequent outbound payload mismatch after rejection")
			}

			sealInbound := func(plain []byte) [][]byte {
				t.Helper()
				if peerFrag != nil {
					frames, err := peerFrag.seal(peer, plain)
					if err != nil {
						t.Fatal(err)
					}
					return frames
				}
				frame, err := peer.Seal(plain)
				if err != nil {
					t.Fatal(err)
				}
				return [][]byte{frame}
			}

			for _, frame := range sealInbound(atLimit) {
				if err := s.receive(frame); err != nil {
					t.Fatal(err)
				}
			}
			if len(s.inbound) != 1 {
				t.Fatal("packet at MTU was not delivered")
			}
			if got := <-s.inbound; !bytes.Equal(got, atLimit) {
				t.Fatal("inbound packet at MTU payload mismatch")
			}

			for _, frame := range sealInbound(overLimit) {
				if err := s.receive(frame); err != nil {
					t.Fatal(err)
				}
			}
			drops := s.DropStats()
			wantOversized, wantFragRejected := uint64(1), uint64(0)
			if peerFrag != nil {
				// Fragmented inbound bounds reassembly to mtu+1 (including the
				// 1-byte LZO marker) and classifies oversize fragments as rejected.
				wantOversized, wantFragRejected = 0, 1
			}
			if len(s.inbound) != 0 || drops.OversizedPayloadDrops != wantOversized || drops.FragmentRejectedDrops != wantFragRejected {
				t.Fatalf("inbound boundary accounting = %d queued, %+v (want oversized=%d fragment_rejected=%d)",
					len(s.inbound), drops, wantOversized, wantFragRejected)
			}

			// Subsequent valid inbound packet after oversized drop must still deliver cleanly.
			for _, frame := range sealInbound(afterReject) {
				if err := s.receive(frame); err != nil {
					t.Fatal(err)
				}
			}
			afterDrops := s.DropStats()
			if len(s.inbound) != 1 || afterDrops.OversizedPayloadDrops != wantOversized || afterDrops.FragmentRejectedDrops != wantFragRejected {
				t.Fatalf("post-drop inbound delivery = %d queued, %+v", len(s.inbound), afterDrops)
			}
			if got := <-s.inbound; !bytes.Equal(got, afterReject) {
				t.Fatal("subsequent inbound payload mismatch after drop")
			}
		})
	}
}

func readOutboundFromPeer(t *testing.T, wirePeer transport.PacketConn, peer *data.Channel, peerFrag *fragmenter, mtu int) []byte {
	t.Helper()
	buf := make([]byte, transport.MaxPacketSize)
	now := time.Now()
	for {
		n, err := wirePeer.ReadPacket(t.Context(), buf)
		if err != nil {
			t.Fatal(err)
		}
		wrapped := append([]byte(nil), buf[:n]...)
		plain, err := peer.Open(wrapped, now)
		if err != nil {
			t.Fatal(err)
		}
		if peerFrag == nil {
			return plain
		}
		reassembled, outcome := peerFrag.open(wrapped, plain, 1, mtu, now)
		if outcome == fragmentDelivered {
			return reassembled
		}
		if outcome != fragmentIncomplete {
			t.Fatalf("peer fragment reassembly outcome = %v", outcome)
		}
	}
}

func newMTUSession(t *testing.T, mtu, frameLimit int, udp, dataV1 bool, fragmentSize int, ipv6 bool) (*Session, *data.Channel, transport.PacketConn, *fragmenter) {
	t.Helper()
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		return make([]byte, size), nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	channel, err := data.NewChannelForFormat(0, udp, keys, dataV1)
	if err != nil {
		t.Fatal(err)
	}
	keys.Send, keys.Receive = keys.Receive, keys.Send
	peer, err := data.NewChannelForFormat(0, udp, keys, dataV1)
	if err != nil {
		t.Fatal(err)
	}
	raw, other := testkit.PacketPipe(16, frameLimit)
	t.Cleanup(func() { other.Close() })
	mux, err := control.NewMuxForDataFormat(raw, control.Protection{}, frameLimit, udp, 0, dataV1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { mux.Close() })
	var localFrag, peerFrag *fragmenter
	if fragmentSize != 0 {
		chunk := (min(fragmentSize, frameLimit) - fragmentHeaderSize - data.Overhead) &^ 3
		localFrag = &fragmenter{chunkSize: chunk, framing: tlscontrol.LZOStub}
		peerFrag = &fragmenter{chunkSize: chunk, framing: tlscontrol.LZOStub}
	}
	s := &Session{
		mux: mux, ctx: t.Context(), packetMTU: mtu, channel: channel, fragments: localFrag,
		writeGate: make(chan struct{}, 1), inbound: make(chan []byte, 2),
		rotate: make(chan struct{}, 1),
		info:   tlscontrol.Negotiation{Tunnel: tunnel.Configuration{IPv6: netip.MustParsePrefix("fd00::/64")}},
	}
	if !ipv6 {
		s.info.Tunnel.IPv6 = netip.Prefix{}
	}
	return s, peer, other, peerFrag
}

func validIPPacket(size int, ipv6 bool, marker byte) []byte {
	packet := make([]byte, size)
	if ipv6 {
		packet[0] = 0x60
		binary.BigEndian.PutUint16(packet[4:6], uint16(size-40))
		if size > 40 {
			packet[40] = marker
			packet[size-1] = marker
		}
		return packet
	}
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(size))
	if size > 20 {
		packet[20] = marker
		packet[size-1] = marker
	}
	return packet
}
