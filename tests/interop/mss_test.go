//go:build linux

package interop_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// The server's own MSS rewriting is disabled. A raw IP socket bound to its
// isolated TUN address observes the synthetic SYN after decapsulation, and
// a kernel TCP listener supplies an independent SYN-ACK in the other direction.
func TestOpenVPNMSSFix(t *testing.T) {
	pki := testkit.NewPKI(t)
	f := makeFixture(t, interopPeer(t), pki)
	for _, family := range []string{"4", "6"} {
		t.Run("udp"+family, func(t *testing.T) {
			args := []string{"--dev", dataDevice, "--mssfix", "0"}
			dst := net.IPv4(10, 49, 0, 1).To4()
			cidr, host := "10.49.0.1/24", "127.0.0.1"
			ipLen, proto, want := 20, 9, 1400-28-24-40
			var flags []string
			if family == "6" {
				args = append(args, "--proto", "udp6", "--local", "::1", "--server-ipv6", "fd4d:49::/64")
				dst = net.ParseIP("fd4d:49::1")
				cidr, host = "fd4d:49::1/64", "::1"
				ipLen, proto, want = 40, 6, 1400-48-24-60
				flags = []string{"nodad"}
			}
			port := f.start(t, "udp", "tls", false, args...)
			configureTestLink(t, cidr, flags...)
			cfg := f.config(pki, "udp", "tls", port, false)
			cfg.Endpoints[0].Network, cfg.Endpoints[0].Host = "udp", host
			cfg.Endpoints[0].MSSFix = tunnel.MSSFix{Mode: tunnel.MSSMTU, Max: 1400}
			c, app := connectData(t, cfg)
			info, ok := c.ControlInfo()
			src := info.TunnelIP.AsSlice()
			if family == "6" {
				src = info.TunnelIPv6.Addr().AsSlice()
			}
			if !ok || len(src) != len(dst) {
				t.Fatal("missing tunnel address")
			}
			listener, err := net.ListenTCP("tcp"+family, &net.TCPAddr{IP: dst})
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			peer, err := net.ListenIP("ip"+family+":tcp", &net.IPAddr{IP: dst})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			const sport = 26500
			dport := uint16(listener.Addr().(*net.TCPAddr).Port)
			syn := make([]byte, ipLen+24)
			if family == "4" {
				syn[0], syn[8] = 0x45, 64
				binary.BigEndian.PutUint16(syn[2:], uint16(len(syn)))
			} else {
				syn[0], syn[7] = 0x60, 64
				binary.BigEndian.PutUint16(syn[4:], 24)
			}
			syn[proto] = 6
			addresses := syn[ipLen-2*len(dst) : ipLen]
			copy(addresses, src)
			copy(addresses[len(dst):], dst)
			if family == "4" {
				binary.BigEndian.PutUint16(syn[10:], checksum(syn[:ipLen], 0))
			}
			tcp := syn[ipLen:]
			binary.BigEndian.PutUint16(tcp, sport)
			binary.BigEndian.PutUint16(tcp[2:], dport)
			tcp[12], tcp[13], tcp[14], tcp[20], tcp[21] = 0x60, 2, 32, 2, 4
			binary.BigEndian.PutUint16(tcp[22:], 1460)
			pseudo := uint32(^checksum(addresses, 0)) + 6
			binary.BigEndian.PutUint16(tcp[16:], checksum(tcp, pseudo+24))
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := peer.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if err := app.WritePacket(ctx, syn); err != nil {
				t.Fatal(err)
			}
			check := func(segment []byte, flags byte) {
				t.Helper()
				if len(segment) < 24 || segment[13]&0x17 != flags ||
					!bytes.Equal(segment[20:22], []byte{2, 4}) ||
					int(binary.BigEndian.Uint16(segment[22:])) != want ||
					checksum(segment, pseudo+uint32(len(segment))) != 0 {
					t.Fatalf("invalid TCP flags, MSS (want %d) or checksum in segment with expected flags %#x", want, flags)
				}
			}
			var buf [2048]byte
			n, from, err := peer.ReadFromIP(buf[:])
			if err != nil || !from.IP.Equal(src) {
				t.Fatalf("reading synthetic SYN at peer: %v", err)
			}
			check(buf[:n], 2)
			for {
				n, err := app.ReadPacket(ctx, buf[:])
				if err != nil {
					t.Fatalf("reading returned SYN-ACK: %v", err)
				}
				if n >= ipLen+4 && buf[proto] == 6 && binary.BigEndian.Uint16(buf[ipLen:]) == dport &&
					binary.BigEndian.Uint16(buf[ipLen+2:]) == sport {
					check(buf[ipLen:n], 0x12)
					break
				}
			}
		})
	}
}
