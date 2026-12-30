package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/integrations/tun"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestHelpVersionAndDoctorContract(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"--help"}, nil, &stdout, &stderr, defaultHooks()); code != exitOK {
		t.Fatalf("--help exit = %d, stderr=%s", code, stderr.String())
	}
	for _, cmd := range []string{"version", "doctor", "inspect", "client validate", "client run", "server init", "server validate", "server run"} {
		if !strings.Contains(stdout.String(), cmd) {
			t.Fatalf("--help missing %q:\n%s", cmd, stdout.String())
		}
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"version", "--json"}, nil, &stdout, &stderr, defaultHooks()); code != exitOK {
		t.Fatalf("version --json exit = %d, stderr=%s", code, stderr.String())
	}
	var ver versionInfo
	if err := json.Unmarshal(stdout.Bytes(), &ver); err != nil {
		t.Fatalf("version --json invalid JSON (%s): %v", stdout.String(), err)
	}
	if ver.Version == "" || ver.Target == "" || ver.GoVersion == "" {
		t.Fatalf("incomplete version info: %+v", ver)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr in version --json: %s", stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	// Doctor exit code may be 0 or 1 depending on host privileges/driver, but JSON must be clean and valid.
	_ = run(t.Context(), []string{"doctor", "--json"}, nil, &stdout, &stderr, defaultHooks())
	var doc doctorReport
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("doctor --json invalid JSON (%s): %v", stdout.String(), err)
	}
	if doc.OS == "" || doc.Arch == "" || len(doc.Checks) == 0 || len(doc.RoleSupport) == 0 {
		t.Fatalf("incomplete doctor report: %+v", doc)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr in doctor --json: %s", stderr.String())
	}

	// Unknown command and bad flags exit with exitUsage (2).
	for _, bad := range [][]string{
		{},
		{"unknown-cmd"},
		{"version", "extra"},
		{"version", "--bogus"},
		{"client"},
		{"server"},
		{"inspect"},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := run(t.Context(), bad, nil, &stdout, &stderr, defaultHooks()); code != exitUsage {
			t.Fatalf("run(%v) = %d, want %d", bad, code, exitUsage)
		}
	}
}

func TestServerInitAndValidateContract(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "server.json")

	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"server", "init", "--output", outPath}, nil, &stdout, &stderr, defaultHooks()); code != exitOK {
		t.Fatalf("server init exit = %d, stderr=%s", code, stderr.String())
	}
	// Must refuse to overwrite existing config.
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"server", "init", "--output", outPath}, nil, &stdout, &stderr, defaultHooks()); code != exitRuntime {
		t.Fatalf("second server init exit = %d, want %d", code, exitRuntime)
	}

	// Unknown fields must fail closed with exitConfig (3).
	badJSON := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badJSON, []byte(`{"network":"udp","listen":"127.0.0.1:1194","unknown_secret_field":"nope"}`), 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"server", "validate", "--config", badJSON}, nil, &stdout, &stderr, defaultHooks()); code != exitConfig {
		t.Fatalf("unknown field validate = %d, want %d (stderr=%s)", code, exitConfig, stderr.String())
	}

	// Valid generated PKI server.json passes validation.
	pki := testkit.NewPKI(t)
	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(certPath, pki.Server.Certificate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pki.Server.PrivateKey, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pki.CA, 0600); err != nil {
		t.Fatal(err)
	}
	validCfg := defaultServerTemplate()
	validCfg.Listen = "127.0.0.1:1194"
	validCfg.CertificateFile = certPath
	validCfg.KeyFile = keyPath
	validCfg.ClientCAFile = caPath
	validCfg.RequireClientPurpose = false
	validPath := filepath.Join(dir, "valid-server.json")
	raw, err := json.MarshalIndent(validCfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(validPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"server", "validate", "--config", validPath, "--json"}, nil, &stdout, &stderr, defaultHooks()); code != exitOK {
		t.Fatalf("valid server validate exit = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"valid": true`) {
		t.Fatalf("unexpected validate JSON: %s", stdout.String())
	}

	// Password auth mode must fail closed in standalone CLI.
	validCfg.AuthMode = "password_only"
	pwRaw, _ := json.Marshal(validCfg)
	pwPath := filepath.Join(dir, "pw-server.json")
	_ = os.WriteFile(pwPath, pwRaw, 0600)
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"server", "validate", "--config", pwPath}, nil, &stdout, &stderr, defaultHooks()); code != exitConfig {
		t.Fatalf("password_only validate = %d, want %d", code, exitConfig)
	}
}

func TestInspectAndClientValidateRedaction(t *testing.T) {
	pki := testkit.NewPKI(t)
	dir := t.TempDir()
	profilePath := filepath.Join(dir, "client.ovpn")
	ovpn := fmt.Sprintf(
		"client\ndev tun\nproto udp\nremote %s 1194\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
		testkit.TestServerName, string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
	)
	if err := os.WriteFile(profilePath, []byte(ovpn), 0600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"inspect", "--config", profilePath, "--json"}, nil, &stdout, &stderr, defaultHooks()); code != exitOK {
		t.Fatalf("inspect exit = %d, stderr=%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), testkit.TestServerName) || strings.Contains(stdout.String(), "PRIVATE KEY") {
		t.Fatalf("inspect leaked sensitive content: %s", stdout.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"client", "validate", "--config", profilePath, "--json"}, nil, &stdout, &stderr, defaultHooks()); code != exitOK {
		t.Fatalf("client validate exit = %d, stderr=%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"valid": true`) {
		t.Fatalf("unexpected client validate output: %s", stdout.String())
	}

	// Conflicting capability options fail with exitConfig before reading input.
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"client", "validate", "--config", profilePath, "--server-trust", "common-name"}, nil, &stdout, &stderr, defaultHooks()); code != exitConfig {
		t.Fatalf("missing server-name exit = %d, want %d", code, exitConfig)
	}

	// Unsupported script directive rejected cleanly without exposing argument.
	badPath := filepath.Join(dir, "bad.ovpn")
	_ = os.WriteFile(badPath, []byte(ovpn+"up /secret/path/hook.sh\n"), 0600)
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"inspect", "--config", badPath, "--json"}, nil, &stdout, &stderr, defaultHooks()); code != exitConfig {
		t.Fatalf("bad inspect exit = %d, want %d", code, exitConfig)
	}
	if strings.Contains(stdout.String()+stderr.String(), "/secret/path/hook.sh") {
		t.Fatalf("inspect leaked hook path")
	}
}

func makeIPv4Packet(src, dst netip.Addr, payload []byte) []byte {
	total := 20 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	copy(pkt[20:], payload)
	return pkt
}

func reserveLoopbackPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port
}

func TestStandaloneClientAndServerEndToEndBidirectionalTraffic(t *testing.T) {
	pki := testkit.NewPKI(t)
	dir := t.TempDir()
	port := reserveLoopbackPort(t)

	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	caPath := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(certPath, pki.Server.Certificate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pki.Server.PrivateKey, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pki.CA, 0600); err != nil {
		t.Fatal(err)
	}

	configureFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Network = "udp"
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	srvCfg.CertificateFile = certPath
	srvCfg.KeyFile = keyPath
	srvCfg.ClientCAFile = caPath
	srvCfg.RequireClientPurpose = false
	srvCfg.Gateway = "10.49.0.1/24"
	srvCfg.ConfigureInterface = &configureFalse
	srvCfg.MaxSessions = 4
	srvPath := filepath.Join(dir, "server.json")
	raw, _ := json.Marshal(srvCfg)
	if err := os.WriteFile(srvPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	clientProfile := fmt.Sprintf(
		"client\ndev tun\nproto udp\nremote 127.0.0.1 %d\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
		port, string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
	)
	clientPath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(clientPath, []byte(clientProfile), 0600); err != nil {
		t.Fatal(err)
	}

	serverSide, serverHost := testkit.PacketPipe(16, 2048)
	clientSide, clientHost := testkit.PacketPipe(16, 2048)
	defer serverHost.Close()
	defer clientHost.Close()

	srvHooks := runtimeHooks{
		openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) {
			return serverSide, cfg.Name, nil
		},
	}
	cliHooks := runtimeHooks{
		openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) {
			return clientSide, cfg.Name, nil
		},
	}

	runCtx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- run(runCtx, []string{"server", "run", "--config", srvPath}, nil, &srvOut, &srvErr, srvHooks)
	}()

	// Allow server socket bind before starting client.
	time.Sleep(100 * time.Millisecond)

	var cliOut, cliErr bytes.Buffer
	cliDone := make(chan int, 1)
	go func() {
		cliDone <- run(runCtx, []string{
			"client", "run",
			"--config", clientPath,
			"--mode", "manual",
			"--tun", "ovpncli0",
			"--server-trust", "common-name",
			"--server-name", testkit.TestServerName,
		}, nil, &cliOut, &cliErr, cliHooks)
	}()

	// Server allocates 10.49.0.2 to the first subnet client.
	clientIP := netip.MustParseAddr("10.49.0.2")
	gwIP := netip.MustParseAddr("10.49.0.1")

	c2s := makeIPv4Packet(clientIP, gwIP, []byte("hello-from-cli-client"))
	if err := clientHost.WritePacket(runCtx, c2s); err != nil {
		t.Fatalf("client->server WritePacket: %v (cliErr=%s srvErr=%s)", err, cliErr.String(), srvErr.String())
	}
	buf := make([]byte, 2048)
	n, err := serverHost.ReadPacket(runCtx, buf)
	if err != nil {
		t.Fatalf("server ReadPacket: %v (cliErr=%s srvErr=%s)", err, cliErr.String(), srvErr.String())
	}
	if !bytes.Equal(buf[:n], c2s) {
		t.Fatalf("server received mismatched packet")
	}

	s2c := makeIPv4Packet(gwIP, clientIP, []byte("hello-from-cli-server"))
	if err := serverHost.WritePacket(runCtx, s2c); err != nil {
		t.Fatalf("server->client WritePacket: %v", err)
	}
	n, err = clientHost.ReadPacket(runCtx, buf)
	if err != nil {
		t.Fatalf("client ReadPacket: %v", err)
	}
	if !bytes.Equal(buf[:n], s2c) {
		t.Fatalf("client received mismatched packet")
	}

	cancel()
	if code := <-cliDone; code != exitOK {
		t.Fatalf("client exit = %d, stderr=%s", code, cliErr.String())
	}
	if code := <-srvDone; code != exitOK {
		t.Fatalf("server exit = %d, stderr=%s", code, srvErr.String())
	}
}

func TestClientAndServerRejectInvalidConfigBeforeOpeningTUN(t *testing.T) {
	dir := t.TempDir()
	badOvpn := filepath.Join(dir, "bad.ovpn")
	_ = os.WriteFile(badOvpn, []byte("client\ndev tun\n"), 0600)
	badSrv := filepath.Join(dir, "bad-server.json")
	_ = os.WriteFile(badSrv, []byte(`{"network":"udp","listen":"bad-addr"}`), 0600)

	tunCalled := false
	guard := runtimeHooks{
		openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
			tunCalled = true
			return nil, "", fmt.Errorf("unexpected openTUN call")
		},
	}

	var stdout, stderr bytes.Buffer
	for _, args := range [][]string{
		{"client", "run", "--config", badOvpn},
		{"client", "run", "--config", badOvpn, "--tun", "BAD/NAME"},
		{"client", "run", "--config", badOvpn, "--mtu", "12"},
		{"client", "run", "--config", badOvpn, "--dns-allow", "10.0.0.53"},
		{"server", "run", "--config", badSrv},
	} {
		stdout.Reset()
		stderr.Reset()
		if code := run(t.Context(), args, nil, &stdout, &stderr, guard); code != exitConfig {
			t.Fatalf("run(%v) = %d, want %d (stderr=%s)", args, code, exitConfig, stderr.String())
		}
		if tunCalled {
			t.Fatalf("run(%v) attempted privileged TUN open despite invalid config", args)
		}
	}
}

func TestStandaloneTCPEndToEndTraffic(t *testing.T) {
	pki := testkit.NewPKI(t)
	dir := t.TempDir()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	certPath := filepath.Join(dir, "server.crt")
	keyPath := filepath.Join(dir, "server.key")
	caPath := filepath.Join(dir, "ca.crt")
	_ = os.WriteFile(certPath, pki.Server.Certificate, 0600)
	_ = os.WriteFile(keyPath, pki.Server.PrivateKey, 0600)
	_ = os.WriteFile(caPath, pki.CA, 0600)

	configureFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Network = "tcp"
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	srvCfg.CertificateFile = certPath
	srvCfg.KeyFile = keyPath
	srvCfg.ClientCAFile = caPath
	srvCfg.RequireClientPurpose = false
	srvCfg.Gateway = "10.50.0.1/24"
	srvCfg.ConfigureInterface = &configureFalse
	srvCfg.MaxSessions = 4
	srvPath := filepath.Join(dir, "server-tcp.json")
	raw, _ := json.Marshal(srvCfg)
	_ = os.WriteFile(srvPath, raw, 0600)

	clientProfile := fmt.Sprintf(
		"client\ndev tun\nproto tcp\nremote 127.0.0.1 %d\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
		port, string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
	)
	clientPath := filepath.Join(dir, "client-tcp.ovpn")
	_ = os.WriteFile(clientPath, []byte(clientProfile), 0600)

	serverSide, serverHost := testkit.PacketPipe(16, 2048)
	clientSide, clientHost := testkit.PacketPipe(16, 2048)
	defer serverHost.Close()
	defer clientHost.Close()

	runCtx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	var srvOut, srvErr, cliOut, cliErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- run(runCtx, []string{"server", "run", "--config", srvPath}, nil, &srvOut, &srvErr, runtimeHooks{
			openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) { return serverSide, cfg.Name, nil },
		})
	}()
	time.Sleep(100 * time.Millisecond)

	cliDone := make(chan int, 1)
	go func() {
		cliDone <- run(runCtx, []string{
			"client", "run", "--config", clientPath, "--mode", "manual", "--tun", "ovpntcp0",
			"--server-trust", "common-name", "--server-name", testkit.TestServerName,
		}, nil, &cliOut, &cliErr, runtimeHooks{
			openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) { return clientSide, cfg.Name, nil },
		})
	}()

	clientIP := netip.MustParseAddr("10.50.0.2")
	gwIP := netip.MustParseAddr("10.50.0.1")
	c2s := makeIPv4Packet(clientIP, gwIP, []byte("tcp-payload-client-to-server"))
	if err := clientHost.WritePacket(runCtx, c2s); err != nil {
		t.Fatalf("TCP client->server WritePacket: %v", err)
	}
	buf := make([]byte, 2048)
	n, err := serverHost.ReadPacket(runCtx, buf)
	if err != nil || !bytes.Equal(buf[:n], c2s) {
		t.Fatalf("TCP server ReadPacket = (%d, %v)", n, err)
	}

	cancel()
	if code := <-cliDone; code != exitOK {
		t.Fatalf("TCP client exit = %d, stderr=%s", code, cliErr.String())
	}
	if code := <-srvDone; code != exitOK {
		t.Fatalf("TCP server exit = %d, stderr=%s", code, srvErr.String())
	}
}

func TestCLIDocumentationCoversAllCommandsAndExitCodes(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "CLI.md"))
	if err != nil {
		t.Fatalf("read docs/CLI.md: %v", err)
	}
	doc := string(raw)
	for _, want := range []string{
		"openvpn-go --help",
		"openvpn-go --version",
		"openvpn-go version",
		"openvpn-go doctor",
		"openvpn-go inspect",
		"openvpn-go client validate",
		"openvpn-go client run",
		"openvpn-go server init",
		"openvpn-go server validate",
		"openvpn-go server run",
		"--credentials-file",
		"--wintun-dll",
		"--service",
		"certificate_only",
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("docs/CLI.md missing documented CLI contract item %q", want)
		}
	}
}
