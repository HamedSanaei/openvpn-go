package mss

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestMSSClamp(t *testing.T) {
	for _, tc := range []struct {
		name string
		v6   bool
		odd  bool
		frag bool
		want uint16
	}{
		{"IPv4", false, false, false, 1260},
		{"IPv4 odd TCP option offset", false, true, false, 1260},
		{"IPv4 fragment", false, false, true, 0},
		{"IPv6 extension and odd TCP option offset", true, true, false, 1240},
		{"IPv6 fragment", true, false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ipHeader := 20
			if tc.v6 {
				ipHeader = 48
			}
			packet := make([]byte, ipHeader+28)
			if tc.v6 {
				packet[0], packet[6], packet[40] = 0x60, 60, 6
				binary.BigEndian.PutUint16(packet[4:], uint16(len(packet)-40))
				if tc.frag {
					packet[6] = 44
				}
			} else {
				packet[0], packet[9] = 0x45, 6
				binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
				if tc.frag {
					packet[6] = 0x20
				}
			}
			tcp := packet[ipHeader:]
			tcp[12], tcp[13] = 0x70, 0x02
			option := 20
			if tc.odd {
				tcp[option] = 1
				option++
			}
			tcp[option], tcp[option+1] = 2, 4
			binary.BigEndian.PutUint16(tcp[option+2:], 1460)
			// The fixture has all-zero addresses. Its pseudo-header sum
			// then consists of the upper-layer length and protocol number.
			binary.BigEndian.PutUint16(tcp[16:], ^tcpSum(tcp))
			before := bytes.Clone(packet)
			clamped, changed := ClampCopy(packet, 1300)
			if changed != (tc.want != 0) || !bytes.Equal(packet, before) {
				t.Fatal("incorrect change or modified borrowed packet")
			}
			offset, value := mssChange(packet, 1300)
			if value != tc.want {
				t.Fatalf("replacement = %d, want %d", value, tc.want)
			}
			if offset != 0 {
				Clamp(packet, 1300)
				if !bytes.Equal(clamped, packet) {
					t.Fatal("copy and in-place clamp disagree")
				}
				if !bytes.Equal(before[:ipHeader], packet[:ipHeader]) ||
					binary.BigEndian.Uint16(tcp[option+2:]) != tc.want || tcpSum(tcp) != 0xffff {
					t.Fatal("invalid TCP checksum or changed IP header")
				}
			} else if !bytes.Equal(before, packet) {
				t.Fatal("unsupported packet was modified")
			}
		})
	}
}

func synACK() []byte {
	p := make([]byte, 48)
	p[0], p[3], p[9] = 0x45, 48, 6
	p[32], p[33] = 0x70, 0x12
	copy(p[40:], []byte{2, 4, 5, 180, 1, 1, 1, 0})
	binary.BigEndian.PutUint16(p[36:], ^tcpSum(p[20:]))
	return p
}

func TestMSSMalformedAndUnrelated(t *testing.T) {
	packet := synACK()
	Clamp(packet, 1200)
	if binary.BigEndian.Uint16(packet[42:]) != 1160 || tcpSum(packet[20:]) != 0xffff {
		t.Fatal("invalid SYN-ACK clamp")
	}
	check := func(p []byte, mtu int) {
		t.Helper()
		before := bytes.Clone(p)
		Clamp(p, mtu)
		if !bytes.Equal(before, p) {
			t.Fatal("unexpected packet mutation")
		}
	}
	for _, mtu := range []int{-1, 0, 40, 60, 67, 1500, 65536} {
		check(synACK(), mtu)
	}
	for n := range len(packet) {
		p := synACK()
		p[3] = byte(n)
		check(p[:n], 1200)
	}
	for _, tc := range []struct {
		offset int
		value  []byte
	}{
		{0, []byte{0x44}}, {0, []byte{0x4f}}, {3, []byte{47}},
		{7, []byte{1}}, {9, []byte{17}}, {9, []byte{1}},
		{32, []byte{0x40}}, {32, []byte{0xf0}}, {33, []byte{0x10}}, {33, []byte{6}},
		{40, []byte{0}}, {41, []byte{3}}, {42, []byte{4, 0}},
		{44, []byte{2, 4, 5, 180}}, {44, []byte{3, 0}}, {44, []byte{3, 5}},
		{44, []byte{19, 4}}, {44, []byte{29, 4}}, {47, []byte{3}},
	} {
		p := synACK()
		copy(p[tc.offset:], tc.value)
		check(p, 1200)
	}
	v6 := make([]byte, 76)
	v6[0], v6[5], v6[6], v6[40], v6[41] = 0x60, 36, 60, 6, 255
	copy(v6[48:], synACK()[20:])
	check(v6, 1200)
}

func FuzzMSSClamp(f *testing.F) {
	f.Add(synACK(), 1200)
	f.Add([]byte{0x60}, 1280)
	f.Fuzz(func(t *testing.T, packet []byte, mtu int) {
		dst := bytes.Clone(packet)
		Clamp(dst, mtu)
		if _, changed := ClampCopy(dst, mtu); changed {
			t.Fatal("non-idempotent clamp")
		}
	})
}

func tcpSum(payload []byte) uint16 {
	sum := uint32(len(payload) + 6)
	for i := 0; i < len(payload); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(payload[i:]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return uint16(sum)
}
