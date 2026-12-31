//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/integrations/tun"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func ipv4Checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func echoIPv4UDP(pkt []byte) ([]byte, bool) {
	if len(pkt) < 28 || pkt[0]>>4 != 4 {
		return nil, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl+8 || pkt[9] != 17 {
		return nil, false
	}
	reply := bytes.Clone(pkt)
	// Swap IPv4 source and destination addresses.
	copy(reply[12:16], pkt[16:20])
	copy(reply[16:20], pkt[12:16])
	reply[10], reply[11] = 0, 0
	binary.BigEndian.PutUint16(reply[10:12], ipv4Checksum(reply[:ihl]))
	// Swap UDP source and destination ports; zero UDP checksum (valid for IPv4).
	copy(reply[ihl:ihl+2], pkt[ihl+2:ihl+4])
	copy(reply[ihl+2:ihl+4], pkt[ihl:ihl+2])
	reply[ihl+6], reply[ihl+7] = 0, 0
	return reply, true
}

// TestLinuxRealTUNClientAndServerInNamespace exercises real /dev/net/tun
// devices, real iproute2 managed routing + policy rules, real Linux kernel UDP
// socket traffic routed across the encrypted OpenVPN tunnel, and complete
// teardown inside an isolated Linux network namespace.
func TestLinuxRealTUNClientAndServerInNamespace(t *testing.T) {
	if os.Getenv("OPENVPN_TEST_HOSTNET") != "1" {
		t.Skip("requires an explicitly isolated Linux network namespace with CAP_NET_ADMIN and /dev/net/tun")
	}

	// Ensure loopback is up inside the isolated network namespace.
	if out, err := exec.Command(linuxIPCommand, "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("bring up lo: %v %s", err, out)
	}

	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)

	// 1. Verify real Linux server /dev/net/tun creation, gateway address/MTU
	// configuration and clean rollback on shutdown.
	srvPort1 := reserveLoopbackPort(t)
	configureTrue := true
	requirePurposeFalse := false
	realSrvCfg := defaultServerTemplate()
	realSrvCfg.Network = "udp"
	realSrvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", srvPort1)
	realSrvCfg.RequireClientPurpose = &requirePurposeFalse
	realSrvCfg.Gateway = "10.61.0.1/24"
	realSrvCfg.TunName = "ovpnsrv0"
	realSrvCfg.ConfigureInterface = &configureTrue
	realSrvPath := filepath.Join(dir, "real-server.json")
	raw1, _ := json.Marshal(realSrvCfg)
	if err := os.WriteFile(realSrvPath, raw1, 0600); err != nil {
		t.Fatal(err)
	}

	srvCtx1, srvCancel1 := context.WithTimeout(t.Context(), 10*time.Second)
	defer srvCancel1()
	srvJDir1 := filepath.Join(dir, "journal-real-srv")
	var srvOut1, srvErr1 bytes.Buffer
	srvDone1 := make(chan int, 1)
	go func() {
		srvDone1 <- run(srvCtx1, []string{"server", "run", "--config", realSrvPath, "--journal-dir", srvJDir1}, nil, &srvOut1, &srvErr1, defaultHooks())
	}()

	deadline := time.Now().Add(4 * time.Second)
	var srvAddrOut string
	for time.Now().Before(deadline) {
		if out, err := exec.Command(linuxIPCommand, "-4", "addr", "show", "dev", "ovpnsrv0").CombinedOutput(); err == nil && strings.Contains(string(out), "10.61.0.1/24") {
			srvAddrOut = string(out)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(srvAddrOut, "10.61.0.1/24") {
		srvCancel1()
		<-srvDone1
		t.Fatalf("real server TUN ovpnsrv0 did not configure 10.61.0.1/24 (stdout=%s stderr=%s)", srvOut1.String(), srvErr1.String())
	}
	srvCancel1()
	if code := <-srvDone1; code != exitOK {
		t.Fatalf("real server exit = %d, stderr=%s", code, srvErr1.String())
	}
	if out, err := exec.Command(linuxIPCommand, "link", "show", "dev", "ovpnsrv0").CombinedOutput(); err == nil {
		t.Fatalf("real server TUN ovpnsrv0 leaked after shutdown: %s", out)
	}

	// 2. Verify real Linux client /dev/net/tun + managed hostnet routing/policy
	// rules with live kernel UDP socket traffic crossing the encrypted tunnel
	// to a standalone server, followed by full route/rule/address cleanup.
	srvPort2 := reserveLoopbackPort(t)
	configureFalse := false
	pipeSrvCfg := defaultServerTemplate()
	pipeSrvCfg.Network = "udp"
	pipeSrvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", srvPort2)
	pipeSrvCfg.RequireClientPurpose = &requirePurposeFalse
	pipeSrvCfg.Gateway = "10.62.0.1/24"
	pipeSrvCfg.ConfigureInterface = &configureFalse
	pipeSrvPath := filepath.Join(dir, "pipe-server.json")
	raw2, _ := json.Marshal(pipeSrvCfg)
	if err := os.WriteFile(pipeSrvPath, raw2, 0600); err != nil {
		t.Fatal(err)
	}

	clientProfile := fmt.Sprintf(
		"client\ndev tun\nproto udp\nremote 127.0.0.1 %d\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
		srvPort2, string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
	)
	clientPath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(clientPath, []byte(clientProfile), 0600); err != nil {
		t.Fatal(err)
	}

	serverSide, serverHost := testkit.PacketPipe(32, 2048)
	defer serverHost.Close()

	runCtx, runCancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer runCancel()

	var srvOut2, srvErr2 bytes.Buffer
	srvDone2 := make(chan int, 1)
	go func() {
		srvDone2 <- run(runCtx, []string{"server", "run", "--config", pipeSrvPath}, nil, &srvOut2, &srvErr2, runtimeHooks{
			openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) { return serverSide, cfg.Name, nil },
		})
	}()

	// Echo valid IPv4/UDP packets arriving at the server tunnel back to the client.
	go func() {
		buf := make([]byte, 2048)
		for {
			n, err := serverHost.ReadPacket(runCtx, buf)
			if err != nil {
				return
			}
			if reply, ok := echoIPv4UDP(buf[:n]); ok {
				_ = serverHost.WritePacket(runCtx, reply)
			}
		}
	}()

	time.Sleep(100 * time.Millisecond)

	jDir := filepath.Join(dir, "journal-real-tun")
	var cliOut, cliErr bytes.Buffer
	cliCtx, cliCancel := context.WithTimeout(runCtx, 12*time.Second)
	defer cliCancel()
	cliDone := make(chan int, 1)
	go func() {
		cliDone <- run(cliCtx, []string{
			"client", "run",
			"--config", clientPath,
			"--mode", "managed",
			"--tun", "ovpncli0",
			"--table", "1062",
			"--journal-dir", jDir,
			"--server-trust", "common-name",
			"--server-name", testkit.TestServerName,
		}, nil, &cliOut, &cliErr, defaultHooks())
	}()

	// Wait until managed hostnet installs the gateway route + policy rule in table 1062.
	deadline = time.Now().Add(6 * time.Second)
	routeReady := false
	for time.Now().Before(deadline) {
		if out, err := exec.Command(linuxIPCommand, "-4", "route", "get", "10.62.0.1").CombinedOutput(); err == nil &&
			strings.Contains(string(out), "dev ovpncli0") && strings.Contains(string(out), "table 1062") {
			routeReady = true
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !routeReady {
		cliCancel()
		<-cliDone
		t.Fatalf("managed client route/rule for 10.62.0.1 did not become active (cliOut=%s cliErr=%s srvErr=%s)", cliOut.String(), cliErr.String(), srvErr2.String())
	}

	// Send a real Linux kernel UDP datagram through ovpncli0 -> encrypted OpenVPN -> server echo -> back to socket!
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(10, 62, 0, 1), Port: 49152})
	if err != nil {
		t.Fatalf("DialUDP to tunnel gateway: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatal(err)
	}
	wantPayload := []byte("real-linux-tun-bidirectional-ok")
	if _, err := conn.Write(wantPayload); err != nil {
		t.Fatalf("UDP write through real TUN: %v", err)
	}
	recv := make([]byte, 256)
	n, err := conn.Read(recv)
	if err != nil {
		t.Fatalf("UDP read echoed reply through real TUN: %v (cliErr=%s srvErr=%s)", err, cliErr.String(), srvErr2.String())
	}
	if !bytes.Equal(recv[:n], wantPayload) {
		t.Fatalf("echoed payload = %q, want %q", recv[:n], wantPayload)
	}

	// Stop cleanly and verify complete cleanup of policy rules, routes, TUN, and journal.
	cliCancel()
	if code := <-cliDone; code != exitOK {
		t.Fatalf("managed real-TUN client exit = %d, stderr=%s", code, cliErr.String())
	}
	runCancel()
	if code := <-srvDone2; code != exitOK {
		t.Fatalf("pipe server exit = %d, stderr=%s", code, srvErr2.String())
	}

	if out, err := exec.Command(linuxIPCommand, "-j", "-4", "rule", "show", "pref", "1062").CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "[]" {
		t.Fatalf("policy rule leaked after managed TUN shutdown: err=%v out=%s", err, out)
	}
	if out, err := exec.Command(linuxIPCommand, "link", "show", "dev", "ovpncli0").CombinedOutput(); err == nil {
		t.Fatalf("client TUN ovpncli0 leaked after shutdown: %s", out)
	}
	if _, err := os.Stat(filepath.Join(jDir, "lease.json")); !os.IsNotExist(err) {
		t.Fatalf("journal lease.json remained after clean shutdown: err=%v", err)
	}
}
