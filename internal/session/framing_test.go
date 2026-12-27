package session

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestStubFramingMarkers(t *testing.T) {
	// Marker bytes in the payload must be preserved, including the last
	// byte, which sits immediately before the displaced byte in stub mode.
	plain := []byte{0x45, 0x50, 0x00, 0xfa, 0xfb}
	for _, tc := range []struct {
		mode tlscontrol.Framing
		wire []byte
	}{
		{"", plain},
		{tlscontrol.LZOStub, []byte{0xfa, 0x45, 0x50, 0x00, 0xfa, 0xfb}},
		{tlscontrol.Stub, []byte{0xfb, 0x50, 0x00, 0xfa, 0xfb, 0x45}},
		{tlscontrol.StubV2, plain},
	} {
		packet := bytes.Clone(plain)
		got := framePacket(tc.mode, make([]byte, 0, 6), packet)
		if !bytes.Equal(got, tc.wire) || !bytes.Equal(packet, plain) {
			t.Fatalf("mode %q changed caller data or encoded the wrong marker", tc.mode)
		}
		if !bytes.Equal(unframePacket(tc.mode, got), plain) {
			t.Fatalf("mode %q did not recover original payload", tc.mode)
		}
	}
}

func TestStubFramingRejectsCompressedAndEscapedTUN(t *testing.T) {
	for _, mode := range []tlscontrol.Framing{tlscontrol.Stub, tlscontrol.StubV2, tlscontrol.LZOStub} {
		for _, size := range []int{0, 256} {
			s, peer, _, sender := newMTUSession(t, 1500, 2048, true, false, size, false)
			s.opts.TLS.Framing = mode
			if sender != nil {
				s.fragments.framing = mode
				sender.framing = "" // Feed already-encoded, invalid bodies.
			}
			ip := validIPPacket(512, false, 0x50)
			bad := [][]byte{{0x50}, {0x50, 0}, {0x50, 0, 0x50},
				append([]byte{0x50, 0}, ip...), append([]byte{0x50, 1}, ip...),
				append([]byte{0x50, 2}, ip...), append([]byte{0x66}, ip...), append([]byte{0x69}, ip...)}
			for _, body := range bad {
				var records [][]byte
				if sender != nil {
					var err error
					records, err = sender.seal(peer, body)
					if err != nil {
						t.Fatal(err)
					}
				} else {
					wire, err := peer.Seal(body)
					if err != nil {
						t.Fatal(err)
					}
					records = [][]byte{wire}
				}
				for _, record := range records {
					if err := s.receive(record); err != nil {
						t.Fatal(err)
					}
				}
			}
			drops := s.DropStats()
			if len(s.inbound) != 0 || !s.lastRecv.IsZero() || drops.InvalidPayloadDrops+drops.FragmentRejectedDrops != uint64(len(bad)) {
				t.Fatalf("mode %q fragment %d accepted invalid input: %+v", mode, size, drops)
			}
			// Neither IPv4, IPv6 nor keepalive can require a v2 escape.
			ip[0] = stubV2Escape
			if err := s.WritePacket(t.Context(), ip); !errors.Is(err, tunnel.ErrInvalidPacket) {
				t.Fatalf("accepted invalid TUN version: %v", err)
			}
		}
	}
}

func TestFragmentFramingCapacityAndSequenceWrap(t *testing.T) {
	for _, mode := range []tlscontrol.Framing{"", tlscontrol.LZOStub, tlscontrol.Stub, tlscontrol.StubV2} {
		opts := Options{MaxPacketSize: transport.MaxPacketSize, FragmentSize: 257, TLS: tlscontrol.Options{Framing: mode}}
		_, mtu, receiver, err := packetBudget(nil, opts, true)
		if err != nil || receiver.chunkSize != 228 || mtu != 228*32-framingOverhead(mode) {
			t.Fatalf("mode %q budget=%d, err=%v", mode, mtu, err)
		}
		s, peer, _, sender := newMTUSession(t, mtu, 2048, true, false, opts.FragmentSize, false)
		s.fragments = receiver
		sender.framing, sender.sequence = mode, 255
		if _, err := sender.seal(peer, validIPPacket(mtu+1, false, 1)); !errors.Is(err, tunnel.ErrMTUExceeded) || peer.KeyUsage().Sent != 0 {
			t.Fatal("fragment overflow consumed a packet ID")
		}
		packet := validIPPacket(mtu, true, 1)
		records, err := sender.seal(peer, packet)
		if err != nil || len(records) != maxFragments || sender.sequence != 0 {
			t.Fatalf("wrapped sequence records=%d, err=%v", len(records), err)
		}
		replayed := bytes.Clone(records[31])
		for i := 31; i >= 0; i-- {
			if len(records[i]) > opts.FragmentSize {
				t.Fatal("fragment exceeded configured UDP payload ceiling")
			}
			if err := s.receive(records[i]); err != nil {
				t.Fatal(err)
			}
			if i == 31 {
				if err := s.receive(replayed); !errors.Is(err, data.ErrPacket) {
					t.Fatalf("duplicate authenticated record accepted: %v", err)
				}
			}
		}
		if len(s.inbound) != 1 || !bytes.Equal(<-s.inbound, packet) || len(receiver.pending) != 0 {
			t.Fatalf("mode %q failed out-of-order 32-record round trip", mode)
		}
	}
}

func TestFragmentRekeyDoesNotJoinGenerations(t *testing.T) {
	s, peer, _, sender := newMTUSession(t, 1500, 2048, true, false, 256, false)
	s.fragments.framing, sender.framing = "", ""
	send := func(marker byte) ([][]byte, []byte) {
		t.Helper()
		sender.sequence = 255
		ip := validIPPacket(400, false, marker)
		records, err := sender.seal(peer, ip)
		if err != nil || len(records) != 2 || sender.sequence != 0 {
			t.Fatalf("fragment generation failed: %v", err)
		}
		return records, ip
	}
	old, _ := send(1)
	if err := s.receive(old[0]); err != nil {
		t.Fatal(err)
	}
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		return bytes.Repeat([]byte{0x12}, size), nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Minute)
	if err := s.channel.Promote(1, keys, expires); err != nil {
		t.Fatal(err)
	}
	keys.Send, keys.Receive = keys.Receive, keys.Send
	if err := peer.Promote(1, keys, expires); err != nil {
		t.Fatal(err)
	}
	fresh, want := send(2)
	if err := s.receive(fresh[1]); err != nil || len(s.inbound) != 0 || len(s.fragments.pending) != 2 {
		t.Fatalf("same packet IDs and sequence crossed generations: %v", err)
	}
	s.channel.Retire(expires)
	s.fragments.retire(s.channel)
	if len(s.fragments.pending) != 1 {
		t.Fatal("old generation retained after retirement")
	}
	if err := s.receive(old[1]); !errors.Is(err, data.ErrKeyID) {
		t.Fatal("received an expired key fragment")
	}
	if err := s.receive(fresh[0]); err != nil || len(s.inbound) != 1 || !bytes.Equal(<-s.inbound, want) {
		t.Fatalf("new generation failed after retirement: %v", err)
	}
}

func TestFragmentMalformedDuplicateAndMemoryCap(t *testing.T) {
	now := time.Now()
	f := fragmenter{}
	open := func(pid, header uint32, n int) fragmentOutcome {
		t.Helper()
		wrapped := binary.BigEndian.AppendUint32(make([]byte, 4), pid)
		frame := append(binary.BigEndian.AppendUint32(nil, header), bytes.Repeat([]byte{1}, n)...)
		_, outcome := f.open(wrapped, frame, 1, 1500, now)
		return outcome
	}
	for _, bad := range []struct {
		header uint32
		n      int
	}{
		{0, 1501}, {1, 0}, {1, 3}, {1 | 1<<15, 4}, {1 | 31<<10, 4},
		{2, 1}, {2 | 1<<10, 1}, {2 | 1<<10 | 1<<15, 5}, {1 | 1<<29, 4}, {4, 4},
	} {
		if open(32, bad.header, bad.n) != fragmentRejected || len(f.pending) != 0 {
			t.Fatalf("retained malformed fragment %x, size %d", bad.header, bad.n)
		}
	}
	if open(1, 1, 4) != fragmentIncomplete || open(1, 1, 4) != fragmentRejected || len(f.pending) != 0 {
		t.Fatal("duplicate index did not invalidate the set")
	}
	for pid := uint32(1); pid <= maxPendingPackets; pid++ {
		if open(pid, 1, 4) != fragmentIncomplete {
			t.Fatal("reused sequence number merged different packet IDs")
		}
	}
	if open(33, 1, 4) != fragmentOverflow || len(f.pending) != maxPendingPackets {
		t.Fatal("pending set limit bypassed")
	}
	var buffers [][]byte
	for _, set := range f.pending {
		if cap(set.bytes) != 1500 {
			t.Fatal("unexpected per-set allocation")
		}
		buffers = append(buffers, set.bytes)
	}
	now = now.Add(fragmentTTL)
	if open(33, 1, 4) != fragmentIncomplete || len(f.pending) != 1 || f.expired != maxPendingPackets {
		t.Fatal("expired sets did not release capacity")
	}
	for _, b := range buffers {
		if !bytes.Equal(b, make([]byte, len(b))) {
			t.Fatal("expired set retained plaintext")
		}
	}
}

func FuzzFragmentFraming(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 0xfb, 0, 0, 0}, []byte{0, 0, 0x84, 2, 0x45})
	f.Add([]byte{0, 0, 0, 0, 0x50, 0, 0x50}, []byte{})
	f.Fuzz(func(t *testing.T, first, last []byte) {
		if len(first)+len(last) > 4096 {
			return
		}
		for _, mode := range []tlscontrol.Framing{"", tlscontrol.Stub, tlscontrol.StubV2, tlscontrol.LZOStub} {
			frag := fragmenter{framing: mode}
			for i, body := range [][]byte{last, first} {
				wrapped := binary.BigEndian.AppendUint32(make([]byte, 4), uint32(2-i))
				packet, outcome := frag.open(wrapped, bytes.Clone(body), 1, 1500, time.Time{})
				if len(packet) > 1500 || (packet != nil) != (outcome == fragmentDelivered) {
					t.Fatal("invalid delivery or reassembly bound")
				}
			}
		}
	})
}
