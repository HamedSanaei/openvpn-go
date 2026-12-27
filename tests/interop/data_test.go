//go:build linux

package interop_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
)

const dataDevice = "tun-m3"

func TestDataOpenVPN26(t *testing.T) {
	binaryPath := interopPeer(t)
	pki := testkit.NewPKI(t)
	f := makeFixture(t, binaryPath, pki)
	for _, network := range []string{"udp", "tcp"} {
		for _, mode := range []string{"tls", "tls-auth", "tls-crypt", "v2", "v2-cookie"} {
			for _, auth := range []bool{false, true} {
				for _, version := range []string{"1.2", "1.3"} {
					for _, cipher := range []string{"AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"} {
						t.Run(fmt.Sprintf("%s/%s/auth=%t/TLS%s/%s", network, mode, auth, version, cipher), func(t *testing.T) {
							port, echo := startDataPeer(t, f, network, mode, auth, version, cipher)
							cfg := f.config(pki, network, mode, port, auth)
							cfg.DataCiphers = []string{cipher}
							c, app := connectData(t, cfg)
							info, ok := c.ControlInfo()
							wantVersion := uint16(tls.VersionTLS12)
							if version == "1.3" {
								wantVersion = tls.VersionTLS13
							}
							if !ok || info.DataCipher != cipher || info.TLSVersion != wantVersion {
								t.Fatalf("negotiation = %+v", info)
							}
							roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("initial generation"))
						})
					}
				}
			}
		}
	}
}

func TestDataIPv6OpenVPN26(t *testing.T) {
	binaryPath := interopPeer(t)
	pki := testkit.NewPKI(t)
	f := makeFixture(t, binaryPath, pki)
	port := f.start(t, "udp", "tls", false, "--dev", dataDevice, "--proto", "udp6", "--local", "::1",
		"--server-ipv6", "fd4d:49::/64", "--verb", "3")
	configureTestLink(t, "fd4d:49::1/64", "nodad")
	echo, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("fd4d:49::1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })

	cfg := f.config(pki, "udp", "tls", port, false)
	cfg.Endpoints[0].Network, cfg.Endpoints[0].Host = "udp6", "::1"
	c, app := connectData(t, cfg)
	info, ok := c.ControlInfo()
	if !ok || !info.TunnelIPv6.IsValid() {
		t.Fatalf("expected an assigned IPv6 address, got %+v", info)
	}
	roundtrip(t, app, echo, info.TunnelIPv6.Addr().AsSlice(), []byte("IPv6 through IPv6"))
}

func TestDataRekeyOpenVPN26(t *testing.T) {
	binaryPath := interopPeer(t)
	pki := testkit.NewPKI(t)
	f := makeFixture(t, binaryPath, pki)
	for _, test := range []struct {
		name    string
		network string
		mode    string
		reneg   string
		first   int32
		rounds  int
	}{
		{"server-initiated", "udp", "v2-cookie", "2", 1, 1},
		{"client-initiated-rollover", "tcp", "tls-auth", "300", 2, 10},
	} {
		t.Run(test.name, func(t *testing.T) {
			port, echo := startDataPeer(t, f, test.network, test.mode, true, "1.3", "AES-256-GCM",
				"--reneg-sec", test.reneg, "--auth-gen-token", "120", "120", "--push", "tun-mtu 1320")
			cfg := f.config(pki, test.network, test.mode, port, true)
			cfg.TunnelMTU = 1400
			if test.first == 2 {
				cfg.RekeyInterval = time.Second
			}
			var observer rekeyObserver
			cfg.Dialer = testkit.DialerFunc(func(ctx context.Context, network, address string) (transport.PacketConn, error) {
				c, err := (transport.SocketDialer{}).DialPacket(ctx, network, address)
				if err != nil {
					return nil, err
				}
				observer.PacketConn = c
				return &observer, nil
			})
			c, app := connectData(t, cfg)
			const effectiveMTU = 1320
			info, ok := c.ControlInfo()
			if !ok || info.KeyID != 0 || !info.TunnelIP.Is4() ||
				int(info.Tunnel.MTU) != effectiveMTU || info.MaxTunnelPacketSize != effectiveMTU {
				t.Fatalf("initial negotiation = %+v", info)
			}
			for i := 0; i <= test.rounds; i++ {
				if i != 0 {
					want := uint8((i-1)%7 + 1)
					waitForKeyID(t, c, want)
					info, ok = c.ControlInfo()
					if !ok || info.KeyID != want || int(info.Tunnel.MTU) != effectiveMTU ||
						info.MaxTunnelPacketSize != effectiveMTU {
						t.Fatalf("generation %d negotiation = %+v", i, info)
					}
				}
				checkMTUBoundary(t, c, app, echo, info.TunnelIP.AsSlice(), effectiveMTU, true)
				roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("packet through generation "+strconv.Itoa(i)))
			}
			rekeys := c.RekeyReports()
			retained := min(test.rounds, 8)
			if len(rekeys) != retained {
				t.Fatalf("retained rekey reports = %d, want %d", len(rekeys), retained)
			}
			for i, report := range rekeys {
				expectedID := uint8((test.rounds-retained+i)%7 + 1)
				if report.Code != "" || report.Generation != 1 || report.PeerInitiated != (test.first == 1) ||
					report.KeyID != expectedID || report.Phase != client.PhaseRekeyInstall || report.Duration <= 0 {
					t.Fatalf("unexpected rekey report: %+v", report)
				}
			}
			if first := observer.first.Load(); first != test.first {
				t.Fatalf("rekey initiator = %d; want %d (1 peer, 2 client)", first, test.first)
			}
		})
	}
}

func TestRekeyUsageOpenVPN(t *testing.T) {
	pki := testkit.NewPKI(t)
	f := makePKIFixture(t, interopPeer(t), pki)
	for _, network := range []string{"tcp", "udp"} {
		for _, trigger := range []string{"bytes", "packets"} {
			t.Run(network+"/"+trigger, func(t *testing.T) {
				port, echo := startDataPeer(t, f, network, "tls", false, "1.3", "AES-256-GCM", "--reneg-sec", "0")
				cfg := f.config(pki, network, "tls", port, false)
				cfg.DisableTimedRekey = true
				if trigger == "bytes" {
					cfg.RekeyBytes = 512
				} else {
					cfg.RekeyPackets = 4
				}
				c, app := connectData(t, cfg)
				info, ok := c.ControlInfo()
				if !ok || info.KeyID != 0 {
					t.Fatal("missing initial generation")
				}
				for i := range 2 {
					roundtrip(t, app, echo, info.TunnelIP.AsSlice(), bytes.Repeat([]byte{byte(i)}, 128))
				}
				waitForKeyID(t, c, 1)
				roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("after usage rekey"))
				reports := c.RekeyReports()
				if len(reports) != 1 || reports[0].Code != "" || reports[0].KeyID != 1 ||
					reports[0].PeerInitiated || !reports[0].KeyUsage || !reports[0].PeerDataReceived {
					t.Fatalf("usage rekey handoff = %+v", reports)
				}
			})
		}
	}
}

func interopPeer(t *testing.T) string {
	t.Helper()
	path := os.Getenv("OPENVPN_INTEROP_BIN")
	if path == "" {
		t.Skip("set OPENVPN_INTEROP_BIN to a pinned modern OpenVPN test binary")
	}
	version := os.Getenv("OPENVPN_INTEROP_VERSION")
	switch version {
	case "":
		version = "2.6.23"
	case "2.6.22", "2.6.23", "2.7.0", "2.7.9":
	default:
		t.Fatal("unsupported reference peer version")
	}
	output, err := exec.CommandContext(t.Context(), path, "--version").Output()
	if err != nil || !bytes.HasPrefix(output, []byte("OpenVPN "+version+" ")) {
		t.Fatalf("expected OpenVPN %s: %v", version, err)
	}
	return path
}

func startDataPeer(t *testing.T, f fixture, network, mode string, auth bool, version, cipher string, extra ...string) (uint16, *net.UDPConn) {
	t.Helper()
	args := []string{
		"--dev", dataDevice, "--tls-version-min", version, "--tls-version-max", version, "--data-ciphers", cipher,
		"--keepalive", "1", "15", "--verb", "3",
	}
	port := f.start(t, network, mode, auth, append(args, extra...)...)
	configureTestLink(t, "10.49.0.1/24")
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(10, 49, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return port, listener
}

func configureTestLink(t *testing.T, address string, flags ...string) {
	t.Helper()
	configureLink(t, dataDevice, address, flags...)
}

func configureLink(t *testing.T, device, address string, flags ...string) {
	t.Helper()
	for _, command := range [][]string{
		append([]string{"address", "add", address, "dev", device}, flags...),
		{"link", "set", "dev", device, "up"},
	} {
		if output, err := exec.CommandContext(t.Context(), "ip", command...).CombinedOutput(); err != nil {
			t.Fatalf("prepare isolated server TUN: %v: %s", err, output)
		}
	}
}

func connectData(t *testing.T, cfg client.Config) (*client.Client, transport.PacketConn) {
	t.Helper()
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	device, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() { device.Close() })
	t.Cleanup(func() { app.Close() })
	ctx, cancel := context.WithCancel(t.Context())
	running := make(chan error, 1)
	go func() { running <- c.Run(ctx, device) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-running:
			if err != nil && !errors.Is(err, context.Canceled) {
				t.Errorf("Run: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("Run did not terminate on cancellation")
		}
	})
	return c, app
}

func roundtrip(t *testing.T, app transport.PacketConn, echo *net.UDPConn, source, payload []byte) {
	t.Helper()
	if len(source) != 4 && len(source) != 16 {
		t.Fatalf("expected an assigned IP address, got %v", source)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if err := echo.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const sourcePort = 26617
	dest := echo.LocalAddr().(*net.UDPAddr)
	ipLen, protoIndex, addrOffset := 20, 9, 12
	ip := dest.IP.To4()
	var packet []byte
	if len(source) == 16 {
		ipLen, protoIndex, addrOffset = 40, 6, 8
		ip = dest.IP.To16()
		packet = ipv6UDP(source, ip, sourcePort, uint16(dest.Port), payload)
	} else {
		packet = ipv4UDP(source, ip, sourcePort, uint16(dest.Port), payload)
	}
	if err := app.WritePacket(ctx, packet); err != nil {
		t.Fatal(err)
	}
	var buffer [2048]byte
	n, remote, err := echo.ReadFromUDP(buffer[:])
	if err != nil {
		t.Fatalf("client-to-server tunnel packet: %v", err)
	}
	remoteIP := remote.IP.To4()
	if len(source) == 16 {
		remoteIP = remote.IP.To16()
	}
	if !bytes.Equal(buffer[:n], payload) || !bytes.Equal(remoteIP, source) || remote.Port != sourcePort {
		t.Fatalf("UDP request: %q from %v; expected %q from %v:%d", buffer[:n], remote, payload, source, sourcePort)
	}
	response := append([]byte("response: "), payload...)
	if _, err := echo.WriteToUDP(response, remote); err != nil {
		t.Fatal(err)
	}
	for {
		n, err := app.ReadPacket(ctx, buffer[:])
		if err != nil {
			t.Fatalf("server-to-client tunnel packet: %v", err)
		}
		if n < ipLen+8 || buffer[protoIndex] != 17 || !bytes.Equal(buffer[addrOffset:addrOffset+len(ip)], ip) ||
			!bytes.Equal(buffer[addrOffset+len(ip):addrOffset+2*len(ip)], source) ||
			binary.BigEndian.Uint16(buffer[ipLen+2:ipLen+4]) != sourcePort {
			// The server kernel may send other valid packets, such as an
			// IPv6 router solicitation, through this interface.
			continue
		}
		if !bytes.Equal(buffer[ipLen+8:n], response) {
			t.Fatalf("unexpected UDP payload through the tunnel: %q", buffer[ipLen+8:n])
		}
		return
	}
}

func ipv4UDP(src, dst []byte, sport, dport uint16, payload []byte) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	copy(packet[12:16], src)
	copy(packet[16:20], dst)
	binary.BigEndian.PutUint16(packet[10:12], checksum(packet[:20], 0))
	binary.BigEndian.PutUint16(packet[20:22], sport)
	binary.BigEndian.PutUint16(packet[22:24], dport)
	binary.BigEndian.PutUint16(packet[24:26], uint16(len(packet)-20))
	copy(packet[28:], payload)
	return packet
}

func ipv6UDP(src, dst []byte, sport, dport uint16, payload []byte) []byte {
	packet := make([]byte, 48+len(payload))
	packet[0], packet[6], packet[7] = 0x60, 17, 64
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
	copy(packet[8:24], src)
	copy(packet[24:40], dst)
	binary.BigEndian.PutUint16(packet[40:42], sport)
	binary.BigEndian.PutUint16(packet[42:44], dport)
	binary.BigEndian.PutUint16(packet[44:46], uint16(len(packet)-40))
	copy(packet[48:], payload)
	sum := checksum(packet[8:], uint32(len(packet)-40)+17)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(packet[46:48], sum)
	return packet
}

func checksum(payload []byte, sum uint32) uint16 {
	for len(payload) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(payload[:2]))
		payload = payload[2:]
	}
	if len(payload) == 1 {
		sum += uint32(payload[0]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func waitForKeyID(t *testing.T, c *client.Client, want uint8) {
	t.Helper()
	waitForKeyIDWithin(t, c, want, 8*time.Second)
}

func waitForKeyIDWithin(t *testing.T, c *client.Client, want uint8, timeout time.Duration) {
	t.Helper()
	until := time.Now().Add(timeout)
	for time.Now().Before(until) {
		info, ok := c.ControlInfo()
		if !ok {
			t.Fatalf("session closed while waiting for key ID %d", want)
		}
		if info.KeyID == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	info, _ := c.ControlInfo()
	t.Fatalf("timed out waiting for key ID %d; current ID is %d", want, info.KeyID)
}

type rekeyObserver struct {
	transport.PacketConn
	first atomic.Int32
}

func (o *rekeyObserver) ReadPacket(ctx context.Context, buffer []byte) (int, error) {
	n, err := o.PacketConn.ReadPacket(ctx, buffer)
	if err == nil && n > 0 && wire.Opcode(buffer[0]>>3) == wire.SoftReset {
		o.first.CompareAndSwap(0, 1)
	}
	return n, err
}

func (o *rekeyObserver) WritePacket(ctx context.Context, packet []byte) error {
	if len(packet) > 0 && wire.Opcode(packet[0]>>3) == wire.SoftReset {
		o.first.CompareAndSwap(0, 2)
	}
	return o.PacketConn.WritePacket(ctx, packet)
}

func TestNativeUDPFrameLimitInAuthenticatedMTU(t *testing.T) {
	pki := testkit.NewPKI(t)
	f := makeFixture(t, interopPeer(t), pki)
	for _, tc := range []struct {
		name      string
		network   string
		local     int
		push      string
		serverMTU int
		want      int
	}{
		{"udp_implicit", "udp", 0, "", 1500, 1500},
		{"udp_explicit_below_1500", "udp", 1400, "", 1500, 1400},
		{"udp_local_above_1500", "udp", 1800, "", 1900, 1800},
		{"udp_pushed_above_1500", "udp", 0, "tun-mtu 1600", 1700, 1600},
		{"udp_combined_local_cap", "udp", 1500, "tun-mtu 1600", 1700, 1500},
		{"tcp_implicit", "tcp", 0, "", 1500, 1500},
		{"tcp_pushed_smaller", "tcp", 1400, "tun-mtu 1320", 1500, 1320},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// push-remove is legal only in a client-specific config. Use
			// the client-connect hook to select the authenticated MTU.
			script := "#!/bin/sh\nprintf '%s\\n' 'push-remove tun-mtu'"
			if tc.push != "" {
				script += " 'push \"" + tc.push + "\"'"
			}
			script += " > \"$1\"\n"
			if err := os.WriteFile(filepath.Join(f.dir, "select-mtu"), []byte(script), 0700); err != nil {
				t.Fatal(err)
			}
			port, echo := startDataPeer(t, f, tc.network, "tls", false, "1.3", "AES-256-GCM",
				"--tun-mtu", strconv.Itoa(tc.serverMTU),
				"--script-security", "2", "--client-connect", "./select-mtu")
			if tc.serverMTU > 1500 {
				if output, err := exec.CommandContext(t.Context(), "ip", "link", "set", "dev", dataDevice, "mtu", strconv.Itoa(tc.serverMTU)).CombinedOutput(); err != nil {
					t.Fatalf("set isolated server TUN MTU %d: %v: %s", tc.serverMTU, err, output)
				}
			}
			cfg := f.config(pki, tc.network, "tls", port, false)
			cfg.MaxPacketSize, cfg.TunnelMTU = transport.MaxPacketSize, tc.local
			c, app := connectData(t, cfg)
			info, ok := c.ControlInfo()
			if !ok || info.MaxTunnelPacketSize != tc.want {
				t.Fatalf("published packet ceiling = %d, want %d", info.MaxTunnelPacketSize, tc.want)
			}
			if int(info.Tunnel.MTU) != tc.want {
				t.Fatalf("published tunnel MTU = %d, want %d", info.Tunnel.MTU, tc.want)
			}
			checkMTUBoundary(t, c, app, echo, info.TunnelIP.AsSlice(), tc.want, tc.serverMTU > tc.want)
			roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("native frame budget "+tc.name))
		})
	}
}

func checkMTUBoundary(t *testing.T, c *client.Client, app transport.PacketConn, echo *net.UDPConn, source []byte, mtu int, checkInboundOversize bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	if err := echo.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const sourcePort = 26617
	dest := echo.LocalAddr().(*net.UDPAddr)
	makePayload := func(size int, seed byte) []byte {
		out := make([]byte, size)
		for i := range out {
			out[i] = byte((int(seed) + i) & 0xff)
		}
		return out
	}
	readMatchingClient := func(want []byte) {
		t.Helper()
		buffer := make([]byte, mtu+64)
		for {
			n, err := app.ReadPacket(ctx, buffer)
			if err != nil {
				t.Fatalf("client did not receive expected %d-byte payload: %v", len(want), err)
			}
			if n < 28 || buffer[9] != 17 || binary.BigEndian.Uint16(buffer[20:22]) != uint16(dest.Port) ||
				binary.BigEndian.Uint16(buffer[22:24]) != sourcePort ||
				!bytes.Equal(buffer[12:16], dest.IP.To4()) || !bytes.Equal(buffer[16:20], source) {
				continue
			}
			if n != 28+len(want) || !bytes.Equal(buffer[28:n], want) {
				t.Fatalf("client inbound payload = %d bytes (want %d with exact content)", n-28, len(want))
			}
			return
		}
	}

	// 1. N-byte valid outbound and inbound payloads must succeed with exact bytes.
	payload := makePayload(mtu-28, 0x31)
	if err := app.WritePacket(ctx, ipv4UDP(source, dest.IP.To4(), sourcePort, uint16(dest.Port), payload)); err != nil {
		t.Fatalf("packet at MTU was rejected: %v", err)
	}
	buffer := make([]byte, mtu+64)
	n, remote, err := echo.ReadFromUDP(buffer)
	if err != nil || n != len(payload) || !bytes.Equal(buffer[:n], payload) ||
		!bytes.Equal(remote.IP.To4(), source) || remote.Port != sourcePort {
		t.Fatalf("server received %d bytes from %v at MTU %d: %v", n, remote, mtu, err)
	}
	response := makePayload(mtu-28, 0x71)
	if _, err := echo.WriteToUDP(response, remote); err != nil {
		t.Fatal(err)
	}
	readMatchingClient(response)

	// 2. N+1-byte outbound packet must be dropped locally, increment PacketDrops
	// by 1, never reach the peer, and leave a subsequent valid N-byte packet working.
	drops := c.Stats().PacketDrops
	oversized := ipv4UDP(source, dest.IP.To4(), sourcePort, uint16(dest.Port), makePayload(mtu-28+1, 0x91))
	if err := app.WritePacket(ctx, oversized); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for c.Stats().PacketDrops < drops+1 {
		if time.Now().After(deadline) {
			t.Fatal("outbound packet above MTU was not dropped")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := c.Stats().PacketDrops; got != drops+1 {
		t.Fatalf("outbound oversized PacketDrops = %d, want %d", got, drops+1)
	}
	followup := makePayload(mtu-28, 0x51)
	if err := app.WritePacket(ctx, ipv4UDP(source, dest.IP.To4(), sourcePort, uint16(dest.Port), followup)); err != nil {
		t.Fatalf("subsequent outbound packet at MTU failed: %v", err)
	}
	n, remote, err = echo.ReadFromUDP(buffer)
	if err != nil || n != len(followup) || !bytes.Equal(buffer[:n], followup) ||
		!bytes.Equal(remote.IP.To4(), source) || remote.Port != sourcePort {
		t.Fatalf("server received %d bytes after oversized drop (want %d-byte followup): %v", n, len(followup), err)
	}

	// 3. When the peer TUN allows N+1 bytes, verify inbound N+1-byte packet is
	// dropped with OversizedPayloadDrops++ and never delivered to the app, while
	// a subsequent valid N-byte inbound packet succeeds.
	if checkInboundOversize {
		beforeOversized := c.Stats().OversizedPayloadDrops
		if _, err := echo.WriteToUDP(makePayload(mtu-28+1, 0xb1), remote); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for c.Stats().OversizedPayloadDrops < beforeOversized+1 {
			if time.Now().After(deadline) {
				t.Fatal("inbound packet above MTU was not dropped")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if got := c.Stats().OversizedPayloadDrops; got != beforeOversized+1 {
			t.Fatalf("inbound OversizedPayloadDrops = %d, want %d", got, beforeOversized+1)
		}
		followupResp := makePayload(mtu-28, 0xd1)
		if _, err := echo.WriteToUDP(followupResp, remote); err != nil {
			t.Fatal(err)
		}
		readMatchingClient(followupResp)
	}
}
