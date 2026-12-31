package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/integrations/hostnet"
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
	requirePurposeFalse := false
	validCfg.Listen = "127.0.0.1:1194"
	validCfg.CertificateFile = certPath
	validCfg.KeyFile = keyPath
	validCfg.ClientCAFile = caPath
	validCfg.RequireClientPurpose = &requirePurposeFalse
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
	requirePurposeFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Network = "udp"
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	srvCfg.CertificateFile = certPath
	srvCfg.KeyFile = keyPath
	srvCfg.ClientCAFile = caPath
	srvCfg.RequireClientPurpose = &requirePurposeFalse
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
	requirePurposeFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Network = "tcp"
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	srvCfg.CertificateFile = certPath
	srvCfg.KeyFile = keyPath
	srvCfg.ClientCAFile = caPath
	srvCfg.RequireClientPurpose = &requirePurposeFalse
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

func writeTestPKI(t *testing.T, dir string) (testkit.PKI, string, string, string) {
	t.Helper()
	pki := testkit.NewPKI(t)
	pkiDir := filepath.Join(dir, "pki")
	if err := os.MkdirAll(pkiDir, 0700); err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(pkiDir, "server.crt")
	keyPath := filepath.Join(pkiDir, "server.key")
	caPath := filepath.Join(pkiDir, "ca.crt")
	if err := os.WriteFile(certPath, pki.Server.Certificate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pki.Server.PrivateKey, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, pki.CA, 0600); err != nil {
		t.Fatal(err)
	}
	return pki, certPath, keyPath, caPath
}

func TestServerConfigClientPurposeDefaultAndRelativePaths(t *testing.T) {
	dir := t.TempDir()
	writeTestPKI(t, dir)

	base := map[string]any{
		"network":          "udp",
		"listen":           "127.0.0.1:1194",
		"certificate_file": "pki/server.crt",
		"key_file":         "pki/server.key",
		"client_ca_file":   "pki/ca.crt",
		"gateway":          "10.49.0.1/24",
	}

	// 1. Omitted require_client_purpose must default to true (and relative PKI paths resolve against config dir).
	omittedPath := filepath.Join(dir, "omitted.json")
	raw, _ := json.Marshal(base)
	if err := os.WriteFile(omittedPath, raw, 0600); err != nil {
		t.Fatal(err)
	}
	parsed, err := loadAndValidateServerConfig(omittedPath)
	if err != nil {
		t.Fatalf("omitted require_client_purpose failed: %v", err)
	}
	if !parsed.ServerConfig.RequireClientPurpose {
		t.Fatalf("omitted require_client_purpose = false, want true")
	}

	// 2. Explicit true => true.
	explicitTrue := filepath.Join(dir, "explicit-true.json")
	base["require_client_purpose"] = true
	raw, _ = json.Marshal(base)
	_ = os.WriteFile(explicitTrue, raw, 0600)
	parsed, err = loadAndValidateServerConfig(explicitTrue)
	if err != nil || !parsed.ServerConfig.RequireClientPurpose {
		t.Fatalf("explicit true = (%v, %v), want true/nil", parsed.ServerConfig.RequireClientPurpose, err)
	}

	// 3. Explicit false => false.
	explicitFalse := filepath.Join(dir, "explicit-false.json")
	base["require_client_purpose"] = false
	raw, _ = json.Marshal(base)
	_ = os.WriteFile(explicitFalse, raw, 0600)
	parsed, err = loadAndValidateServerConfig(explicitFalse)
	if err != nil || parsed.ServerConfig.RequireClientPurpose {
		t.Fatalf("explicit false = (%v, %v), want false/nil", parsed.ServerConfig.RequireClientPurpose, err)
	}

	// 4. Invalid JSON type for require_client_purpose => validation error (exitConfig).
	badType := filepath.Join(dir, "bad-type.json")
	base["require_client_purpose"] = "yes"
	raw, _ = json.Marshal(base)
	_ = os.WriteFile(badType, raw, 0600)
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"server", "validate", "--config", badType}, nil, &stdout, &stderr, defaultHooks()); code != exitConfig {
		t.Fatalf("invalid require_client_purpose exit = %d, want %d (stderr=%s)", code, exitConfig, stderr.String())
	}

	// 5. defaultServerTemplate uses portable relative PKI paths (never hardcoded /etc/openvpn-go).
	tmpl := defaultServerTemplate()
	for _, p := range []string{tmpl.CertificateFile, tmpl.KeyFile, tmpl.ClientCAFile} {
		if strings.HasPrefix(p, "/etc/") || filepath.IsAbs(p) {
			t.Fatalf("defaultServerTemplate path %q must be portable relative path", p)
		}
	}
}

func TestServerConfigSplitDNSValidation(t *testing.T) {
	dir := t.TempDir()
	writeTestPKI(t, dir)

	writeCfg := func(name string, dns any) string {
		t.Helper()
		m := map[string]any{
			"network":          "udp",
			"listen":           "127.0.0.1:1194",
			"certificate_file": "pki/server.crt",
			"key_file":         "pki/server.key",
			"client_ca_file":   "pki/ca.crt",
			"gateway":          "10.49.0.1/24",
			"dns":              dns,
		}
		raw, _ := json.Marshal(m)
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Valid split DNS maps to tunnel.DNSServer.ResolveDomains.
	goodPath := writeCfg("good-dns", map[string]any{
		"servers":         []string{"10.49.0.53"},
		"resolve_domains": []string{"Corp.Test."},
	})
	parsed, err := loadAndValidateServerConfig(goodPath)
	if err != nil {
		t.Fatalf("valid split DNS rejected: %v", err)
	}
	if len(parsed.ServerConfig.DNS.Servers) != 1 ||
		!slices.Equal(parsed.ServerConfig.DNS.Servers[0].ResolveDomains, []string{"corp.test"}) {
		t.Fatalf("unexpected parsed DNS config: %+v", parsed.ServerConfig.DNS)
	}

	// Reject global DNS / missing resolve_domains / invalid domains.
	for name, dns := range map[string]any{
		"servers_without_domains": map[string]any{"servers": []string{"10.49.0.53"}},
		"domains_without_servers": map[string]any{"resolve_domains": []string{"corp.test"}},
		"global_domain":           map[string]any{"domain": "corp.test"},
		"global_search_domains":   map[string]any{"search_domains": []string{"corp.test"}},
		"invalid_domain":          map[string]any{"servers": []string{"10.49.0.53"}, "resolve_domains": []string{"-bad-.test"}},
		"duplicate_domain":        map[string]any{"servers": []string{"10.49.0.53"}, "resolve_domains": []string{"corp.test", "CORP.TEST"}},
		"loopback_dns_server":     map[string]any{"servers": []string{"127.0.0.53"}, "resolve_domains": []string{"corp.test"}},
	} {
		p := writeCfg(name, dns)
		if _, err := loadAndValidateServerConfig(p); err == nil {
			t.Fatalf("case %s should have been rejected", name)
		}
	}
}

type recordingHostBackend struct {
	mu      sync.Mutex
	applied []hostnet.Plan
	cleared []hostnet.Plan
}

func (b *recordingHostBackend) Apply(_ context.Context, plan hostnet.Plan) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.applied = append(b.applied, plan)
	return nil
}

func (b *recordingHostBackend) Clear(_ context.Context, plan hostnet.Plan) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.cleared = append(b.cleared, plan)
	return nil
}

func TestServerToManagedClientSplitDNSEndToEnd(t *testing.T) {
	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)
	port := reserveLoopbackPort(t)

	configureFalse := false
	requirePurposeFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Network = "udp"
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	srvCfg.RequireClientPurpose = &requirePurposeFalse
	srvCfg.Gateway = "10.49.0.1/24"
	srvCfg.ConfigureInterface = &configureFalse
	srvCfg.MaxSessions = 4
	srvCfg.DNS = &ServerDNSFile{
		Servers:        []string{"10.49.0.53"},
		ResolveDomains: []string{"corp.test"},
	}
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
	defer serverHost.Close()

	srvCtx, srvCancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer srvCancel()
	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- run(srvCtx, []string{"server", "run", "--config", srvPath}, nil, &srvOut, &srvErr, runtimeHooks{
			openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) { return serverSide, cfg.Name, nil },
		})
	}()
	time.Sleep(100 * time.Millisecond)

	// 1. Authorized split DNS succeeds, applies gateway route+rule and split DNS, and cleans up on exit.
	cliSide1, cliHost1 := testkit.PacketPipe(16, 2048)
	defer cliHost1.Close()
	rec1 := &recordingHostBackend{}
	jDir1 := filepath.Join(dir, "journal-ok")
	cliCtx1, cliCancel1 := context.WithTimeout(t.Context(), 10*time.Second)
	defer cliCancel1()
	var cliOut1, cliErr1 bytes.Buffer
	cliDone1 := make(chan int, 1)
	go func() {
		cliDone1 <- run(cliCtx1, []string{
			"client", "run",
			"--config", clientPath,
			"--mode", "managed",
			"--tun", "ovpndns0",
			"--journal-dir", jDir1,
			"--dns-allow", "10.49.0.53",
			"--dns-domain", "corp.test",
			"--server-trust", "common-name",
			"--server-name", testkit.TestServerName,
		}, nil, &cliOut1, &cliErr1, runtimeHooks{
			openTUN:        func(cfg tun.Config) (tunnel.PacketConn, string, error) { return cliSide1, cfg.Name, nil },
			newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) { return rec1, nil },
			scopeDir:       func() (string, error) { return filepath.Join(dir, "shared-scopes"), nil },
			setLinkUp:      func(context.Context, string, int, bool, bool) (func(), error) { return func() {}, nil },
		})
	}()

	pkt := makeIPv4Packet(netip.MustParseAddr("10.49.0.2"), netip.MustParseAddr("10.49.0.1"), []byte("dns-managed-ok"))
	if err := cliHost1.WritePacket(cliCtx1, pkt); err != nil {
		t.Fatalf("client WritePacket: %v (cliErr=%s srvErr=%s)", err, cliErr1.String(), srvErr.String())
	}
	buf := make([]byte, 2048)
	n, err := serverHost.ReadPacket(cliCtx1, buf)
	if err != nil || !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("server ReadPacket = (%d, %v)", n, err)
	}
	cliCancel1()
	if code := <-cliDone1; code != exitOK {
		t.Fatalf("authorized managed client exit = %d, stderr=%s", code, cliErr1.String())
	}

	rec1.mu.Lock()
	if len(rec1.applied) != 1 || len(rec1.cleared) != 1 {
		rec1.mu.Unlock()
		t.Fatalf("expected 1 Apply and 1 Clear, got apply=%d clear=%d", len(rec1.applied), len(rec1.cleared))
	}
	plan := rec1.applied[0]
	rec1.mu.Unlock()
	if !slices.Equal(plan.DNSServers, []netip.Addr{netip.MustParseAddr("10.49.0.53")}) ||
		!slices.Equal(plan.DNSDomains, []string{"corp.test"}) {
		t.Fatalf("unexpected split-DNS plan: servers=%v domains=%v", plan.DNSServers, plan.DNSDomains)
	}
	if !slices.Contains(plan.Routes, netip.MustParsePrefix("10.49.0.1/32")) || len(plan.Rules) != 1 {
		t.Fatalf("expected derived gateway route and rule in managed plan, got routes=%v rules=%v", plan.Routes, plan.Rules)
	}

	// 2. Unauthorized split-DNS domain must fail closed with zero hostnet Apply calls.
	cliSide2, cliHost2 := testkit.PacketPipe(16, 2048)
	defer cliHost2.Close()
	rec2 := &recordingHostBackend{}
	jDir2 := filepath.Join(dir, "journal-bad")
	cliCtx2, cliCancel2 := context.WithTimeout(t.Context(), 10*time.Second)
	defer cliCancel2()
	var cliOut2, cliErr2 bytes.Buffer
	code2 := run(cliCtx2, []string{
		"client", "run",
		"--config", clientPath,
		"--mode", "managed",
		"--tun", "ovpndns1",
		"--journal-dir", jDir2,
		"--dns-allow", "10.49.0.53",
		"--dns-domain", "other.test",
		"--server-trust", "common-name",
		"--server-name", testkit.TestServerName,
	}, nil, &cliOut2, &cliErr2, runtimeHooks{
		openTUN:        func(cfg tun.Config) (tunnel.PacketConn, string, error) { return cliSide2, cfg.Name, nil },
		newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) { return rec2, nil },
		scopeDir:       func() (string, error) { return filepath.Join(dir, "shared-scopes"), nil },
		setLinkUp:      func(context.Context, string, int, bool, bool) (func(), error) { return func() {}, nil },
	})
	if code2 == exitOK {
		t.Fatalf("unauthorized split-DNS domain unexpectedly succeeded")
	}
	if strings.Contains(cliOut2.String(), "connected:") {
		t.Fatalf("unauthorized split-DNS reported connected status: %s", cliOut2.String())
	}
	rec2.mu.Lock()
	applied2 := len(rec2.applied)
	rec2.mu.Unlock()
	if applied2 != 0 {
		t.Fatalf("unauthorized split-DNS reached Backend.Apply (%d times)", applied2)
	}

	srvCancel()
	if code := <-srvDone; code != exitOK {
		t.Fatalf("server exit = %d, stderr=%s", code, srvErr.String())
	}
}

func TestDefaultJournalDirIsStableAndPrivate(t *testing.T) {
	first, err := defaultPlatformJournalDir("ovpn0")
	if err != nil {
		t.Fatalf("defaultPlatformJournalDir = %v", err)
	}
	second, err := defaultPlatformJournalDir("ovpn0")
	if err != nil {
		t.Fatalf("second defaultPlatformJournalDir = %v", err)
	}
	if first != second {
		t.Fatalf("default journal dir is not stable across restarts: %q vs %q", first, second)
	}
	if !filepath.IsAbs(first) || !strings.HasSuffix(first, "journal-ovpn0") {
		t.Fatalf("unexpected default journal dir: %q", first)
	}
	tmpClean := filepath.Clean(os.TempDir())
	if strings.HasPrefix(strings.ToLower(filepath.Clean(first)), strings.ToLower(tmpClean+string(os.PathSeparator))) {
		t.Fatalf("default journal dir %q must not live inside shared temp dir %q", first, tmpClean)
	}

	scopeFirst, err := defaultPlatformScopeDir()
	if err != nil {
		t.Fatalf("defaultPlatformScopeDir = %v", err)
	}
	scopeSecond, err := defaultPlatformScopeDir()
	if err != nil {
		t.Fatalf("second defaultPlatformScopeDir = %v", err)
	}
	if scopeFirst != scopeSecond {
		t.Fatalf("default scope dir is not stable across restarts: %q vs %q", scopeFirst, scopeSecond)
	}
	if !filepath.IsAbs(scopeFirst) || filepath.Base(scopeFirst) != "scopes" {
		t.Fatalf("unexpected default scope dir: %q", scopeFirst)
	}
	if strings.HasPrefix(strings.ToLower(filepath.Clean(scopeFirst)), strings.ToLower(tmpClean+string(os.PathSeparator))) {
		t.Fatalf("default scope dir %q must not live inside shared temp dir %q", scopeFirst, tmpClean)
	}
	otherJournal, err := defaultPlatformJournalDir("ovpn9")
	if err != nil {
		t.Fatalf("defaultPlatformJournalDir(ovpn9) = %v", err)
	}
	if filepath.Dir(first) != filepath.Dir(otherJournal) || filepath.Join(filepath.Dir(first), "scopes") != scopeFirst {
		t.Fatalf("scope dir %q does not share stable platform state dir with journals %q / %q", scopeFirst, first, otherJournal)
	}
}

func TestServiceCredentialsAndProfileRootFromEnvAndFlags(t *testing.T) {
	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)

	// Write external CA/cert/key inside authorized profile root + separate credentials file.
	rootDir := filepath.Join(dir, "profile-root")
	if err := os.MkdirAll(rootDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "ca.crt"), pki.CA, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "client.crt"), pki.Client.Certificate, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rootDir, "client.key"), pki.Client.PrivateKey, 0600); err != nil {
		t.Fatal(err)
	}
	credsPath := filepath.Join(dir, "auth.txt")
	const secretUser = "svc-user-sentinel"
	const secretPass = "svc-pass-sentinel-98765"
	if err := os.WriteFile(credsPath, []byte(secretUser+"\n"+secretPass+"\n"), 0600); err != nil {
		t.Fatal(err)
	}

	ovpn := fmt.Sprintf(
		"client\ndev tun\nproto udp\nremote %s 1194\nremote-cert-tls server\nauth-user-pass\nca ca.crt\ncert client.crt\nkey client.key\n",
		testkit.TestServerName,
	)
	profilePath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(profilePath, []byte(ovpn), 0600); err != nil {
		t.Fatal(err)
	}

	// Without credentials/root paths, validation fails closed.
	t.Setenv("OPENVPN_GO_CREDENTIALS_FILE", "")
	t.Setenv("OPENVPN_GO_PROFILE_ROOT", "")
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"client", "validate", "--config", profilePath, "--service"}, nil, &stdout, &stderr, defaultHooks()); code != exitConfig {
		t.Fatalf("missing service credentials/root exit = %d, want %d", code, exitConfig)
	}

	// With path-only env vars (matching systemd EnvironmentFile), validation passes
	// and never leaks secret credential values into stdout or stderr.
	t.Setenv("OPENVPN_GO_CREDENTIALS_FILE", credsPath)
	t.Setenv("OPENVPN_GO_PROFILE_ROOT", rootDir)
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{"client", "validate", "--config", profilePath, "--service", "--json"}, nil, &stdout, &stderr, defaultHooks()); code != exitOK {
		t.Fatalf("env-configured service validate exit = %d, stderr=%s", code, stderr.String())
	}
	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, secretUser) || strings.Contains(combined, secretPass) {
		t.Fatalf("service validation leaked credentials: %s", combined)
	}

	// Explicit --credentials-file and --root flags also work identically (Windows service.ps1 path).
	t.Setenv("OPENVPN_GO_CREDENTIALS_FILE", "")
	t.Setenv("OPENVPN_GO_PROFILE_ROOT", "")
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{
		"client", "validate", "--config", profilePath, "--service",
		"--credentials-file", credsPath, "--root", rootDir,
	}, nil, &stdout, &stderr, defaultHooks()); code != exitOK {
		t.Fatalf("flag-configured service validate exit = %d, stderr=%s", code, stderr.String())
	}

	// Interactive static-challenge profile is rejected in --service mode.
	interactivePath := filepath.Join(dir, "interactive.ovpn")
	_ = os.WriteFile(interactivePath, []byte(ovpn+"static-challenge \"Enter OTP\" 1\n"), 0600)
	stdout.Reset()
	stderr.Reset()
	if code := run(t.Context(), []string{
		"client", "validate", "--config", interactivePath, "--service",
		"--credentials-file", credsPath, "--root", rootDir,
	}, nil, &stdout, &stderr, defaultHooks()); code != exitConfig {
		t.Fatalf("interactive profile in --service mode exit = %d, want %d (stderr=%s)", code, exitConfig, stderr.String())
	}
}

type rotatingResolver struct {
	calls atomic.Int32
	first []netip.Addr
	err   error
}

func (r *rotatingResolver) LookupNetIP(_ context.Context, _, _ string) ([]netip.Addr, error) {
	if r.calls.Add(1) == 1 {
		return r.first, nil
	}
	if r.err != nil {
		return nil, r.err
	}
	return []netip.Addr{netip.MustParseAddr("198.51.100.250")}, nil
}

func TestManagedEndpointExclusionUsesActiveSocketWithoutSecondDNSLookup(t *testing.T) {
	// Verify that client.RunConfigured populates TunnelGeneration.RemoteAddr
	// from the exact active dial attempt, and hostnet uses that exact IP even
	// if subsequent DNS lookups rotate or return an error.
	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)
	port := reserveLoopbackPort(t)

	configureFalse := false
	requirePurposeFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	srvCfg.RequireClientPurpose = &requirePurposeFalse
	srvCfg.Gateway = "10.49.0.1/24"
	srvCfg.ConfigureInterface = &configureFalse
	srvPath := filepath.Join(dir, "server.json")
	raw, _ := json.Marshal(srvCfg)
	if err := os.WriteFile(srvPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	serverSide, serverHost := testkit.PacketPipe(16, 2048)
	defer serverHost.Close()
	cliSide, cliHost := testkit.PacketPipe(16, 2048)
	defer cliHost.Close()

	srvCtx, srvCancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer srvCancel()
	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- run(srvCtx, []string{"server", "run", "--config", srvPath}, nil, &srvOut, &srvErr, runtimeHooks{
			openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) { return serverSide, cfg.Name, nil },
		})
	}()
	time.Sleep(100 * time.Millisecond)

	clientProfile := fmt.Sprintf(
		"client\ndev tun\nproto udp\nremote vpn.rotating.test %d\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
		port, string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
	)
	cliCfgPath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(cliCfgPath, []byte(clientProfile), 0600); err != nil {
		t.Fatal(err)
	}
	pf := profileFlags{serverTrust: "common-name", serverName: testkit.TestServerName}
	cliCfg, _, err := loadClientConfig(cliCfgPath, &pf)
	if err != nil {
		t.Fatal(err)
	}
	resolver := &rotatingResolver{
		first: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		err:   errors.New("dns server unreachable after connect"),
	}
	cliCfg.Resolver = resolver
	c, err := client.New(cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	cliCtx, cliCancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cliCancel()
	if err := c.Connect(cliCtx); err != nil {
		t.Fatalf("Connect with rotatingResolver: %v", err)
	}

	gotGen := make(chan client.TunnelGeneration, 1)
	runDone := make(chan error, 1)
	go func() {
		runDone <- c.RunConfigured(cliCtx, cliSide, func(_ context.Context, gen client.TunnelGeneration) (func(), error) {
			gotGen <- gen
			return func() {}, nil
		})
	}()
	var gotRemote netip.Addr
	select {
	case gen := <-gotGen:
		gotRemote = gen.RemoteAddr
	case <-cliCtx.Done():
		t.Fatal("timed out waiting for TunnelGeneration")
	}
	cliCancel()
	<-runDone
	srvCancel()
	<-srvDone

	if gotRemote != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("TunnelGeneration.RemoteAddr = %v, want 127.0.0.1", gotRemote)
	}
	if calls := resolver.calls.Load(); calls != 1 {
		t.Fatalf("DNS resolver called %d times, want exactly 1 (no second lookup)", calls)
	}
}

func TestServerInterfaceCrashRecoveryPartialApplyAndCleanupFailure(t *testing.T) {
	dir := t.TempDir()
	_, _, _, _ = writeTestPKI(t, dir)
	port := reserveLoopbackPort(t)

	configureTrue := true
	requirePurposeFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	srvCfg.RequireClientPurpose = &requirePurposeFalse
	srvCfg.Gateway = "10.71.0.1/24"
	srvCfg.TunName = "ovpnsrvrec0"
	srvCfg.ConfigureInterface = &configureTrue
	srvPath := filepath.Join(dir, "server.json")
	raw, _ := json.Marshal(srvCfg)
	if err := os.WriteFile(srvPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	jDir := filepath.Join(dir, "srv-journal")
	// Simulate a previous crashed server run that left 10.71.0.1/24 on the
	// adapter and a durable lease.json in the journal directory.
	if err := hostnet.EnsureJournalDir(jDir); err != nil {
		t.Fatal(err)
	}
	staleJournal, err := hostnet.OpenJournal(jDir)
	if err != nil {
		t.Fatal(err)
	}
	stalePlan := hostnet.Plan{
		Link:      "ovpnsrvrec0",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.71.0.1/24")},
	}
	if err := staleJournal.Save(stalePlan); err != nil {
		staleJournal.Close()
		t.Fatal(err)
	}
	_ = staleJournal.Close()

	// Simulated adapter state initially holds the stale gateway address so an
	// unrecovered Apply would fail with "address already exists".
	var mu sync.Mutex
	presentAddrs := map[string]bool{"10.71.0.1/24": true}
	var events []string
	applied := make(chan struct{}, 1)

	hooks := runtimeHooks{
		scopeDir: func() (string, error) { return filepath.Join(dir, "srv-scopes"), nil },
		openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) {
			s, _ := testkit.PacketPipe(8, 2048)
			return s, cfg.Name, nil
		},
		applyServerInterface: func(_ context.Context, plan hostnet.Plan, _ int) error {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, "apply")
			for _, a := range plan.Addresses {
				if presentAddrs[a.String()] {
					return fmt.Errorf("duplicate address %s already exists", a)
				}
				presentAddrs[a.String()] = true
			}
			select {
			case applied <- struct{}{}:
			default:
			}
			return nil
		},
		clearServerInterface: func(_ context.Context, plan hostnet.Plan) error {
			mu.Lock()
			defer mu.Unlock()
			events = append(events, "clear")
			for _, a := range plan.Addresses {
				delete(presentAddrs, a.String())
			}
			return nil
		},
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"server", "run", "--config", srvPath, "--journal-dir", jDir}, nil, &stdout, &stderr, hooks)
	}()

	select {
	case <-applied:
	case code := <-done:
		t.Fatalf("server exited prematurely with %d: stderr=%s", code, stderr.String())
	case <-ctx.Done():
		t.Fatal("timed out waiting for server startup after crash recovery")
	}
	cancel()
	if code := <-done; code != exitOK {
		t.Fatalf("recovered server exit = %d, stderr=%s", code, stderr.String())
	}
	mu.Lock()
	gotEvents := slices.Clone(events)
	remaining := len(presentAddrs)
	mu.Unlock()
	if !slices.Equal(gotEvents, []string{"clear", "apply", "clear"}) || remaining != 0 {
		t.Fatalf("recovery lifecycle events = %v (remaining=%d), want [clear apply clear] remaining=0", gotEvents, remaining)
	}
	if _, err := os.Stat(filepath.Join(jDir, "lease.json")); !os.IsNotExist(err) {
		t.Fatalf("server lease.json remained after clean shutdown: err=%v", err)
	}

	// Partial Apply failure triggers rollback and clears journal; cleanup failure retains journal.
	jPartial := filepath.Join(dir, "srv-journal-partial")
	if err := hostnet.EnsureJournalDir(jPartial); err != nil {
		t.Fatal(err)
	}
	jp, err := hostnet.OpenJournal(jPartial)
	if err != nil {
		t.Fatal(err)
	}
	defer jp.Close()
	clearCalls := 0
	if _, err := configureServerInterfaceWithJournal(
		t.Context(), jp, stalePlan, 1500,
		nil,
		func(context.Context, hostnet.Plan, int) error { return errors.New("partial apply error") },
		func(context.Context, hostnet.Plan) error { clearCalls++; return nil },
	); err == nil || clearCalls != 1 {
		t.Fatalf("partial Apply = (%v, clearCalls=%d), want error and 1 clear", err, clearCalls)
	}
	if pending, err := jp.Load(); err != nil || pending != nil {
		t.Fatalf("journal not deleted after successful rollback: pending=%+v err=%v", pending, err)
	}

	if _, err := configureServerInterfaceWithJournal(
		t.Context(), jp, stalePlan, 1500,
		nil,
		func(context.Context, hostnet.Plan, int) error { return errors.New("apply failed") },
		func(context.Context, hostnet.Plan) error { return errors.New("cleanup failed") },
	); err == nil {
		t.Fatal("expected error on apply+cleanup failure")
	}
	if pending, err := jp.Load(); err != nil || pending == nil {
		t.Fatalf("journal lost despite cleanup failure: pending=%+v err=%v", pending, err)
	}
}

func TestClientManagedScopeConflictAndLinuxServiceTableRequirement(t *testing.T) {
	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)
	ovpn := fmt.Sprintf(
		"client\ndev tun\nproto udp\nremote 127.0.0.1 1194\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
		string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
	)
	profilePath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(profilePath, []byte(ovpn), 0600); err != nil {
		t.Fatal(err)
	}

	// Pre-acquire table 1055 in the shared scope dir (completely independent of
	// --journal-dir's parent); managed client run must fail closed BEFORE
	// opening any TUN device or touching host configuration.
	sharedScopeDir := filepath.Join(dir, "platform-state", "scopes")
	jDir := filepath.Join(dir, "custom-parent-a", "journal-ovpn1")
	lock, err := hostnet.ReserveScope(sharedScopeDir, 1055, 1055)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()

	tunOpened := false
	backendCreated := false
	var stdout, stderr bytes.Buffer
	code := run(t.Context(), []string{
		"client", "run", "--config", profilePath,
		"--mode", "managed", "--table", "1055", "--journal-dir", jDir,
	}, nil, &stdout, &stderr, runtimeHooks{
		scopeDir: func() (string, error) { return sharedScopeDir, nil },
		openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
			tunOpened = true
			return nil, "", errors.New("should not open TUN on scope conflict")
		},
		newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) {
			backendCreated = true
			return nil, errors.New("should not create backend on scope conflict")
		},
	})
	if code != exitRuntime || tunOpened || backendCreated || !strings.Contains(stderr.String(), "already in use") {
		t.Fatalf("scope conflict = (code=%d tunOpened=%t backendCreated=%t stderr=%q), want exitRuntime before TUN open",
			code, tunOpened, backendCreated, stderr.String())
	}

	// Table > 30000 without explicit --rule-priority fails config validation before TUN open.
	stdout.Reset()
	stderr.Reset()
	code = run(t.Context(), []string{
		"client", "run", "--config", profilePath,
		"--mode", "managed", "--table", "40000", "--journal-dir", jDir,
	}, nil, &stdout, &stderr, runtimeHooks{
		scopeDir: func() (string, error) { return sharedScopeDir, nil },
		openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
			tunOpened = true
			return nil, "", errors.New("should not open TUN")
		},
	})
	if code != exitConfig || tunOpened {
		t.Fatalf("table > 30000 without --rule-priority = (code=%d tunOpened=%t), want exitConfig", code, tunOpened)
	}

	// On Linux, managed --service mode without explicit --table or OPENVPN_GO_ROUTE_TABLE
	// fails config validation so separate systemd @.service instances cannot share 1050.
	if runtime.GOOS == "linux" {
		t.Setenv("OPENVPN_GO_ROUTE_TABLE", "")
		stdout.Reset()
		stderr.Reset()
		code = run(t.Context(), []string{
			"client", "run", "--config", profilePath,
			"--mode", "managed", "--service", "--journal-dir", jDir,
		}, nil, &stdout, &stderr, runtimeHooks{
			scopeDir: func() (string, error) { return sharedScopeDir, nil },
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("should not open TUN")
			},
		})
		if code != exitConfig || tunOpened {
			t.Fatalf("Linux --service without explicit table = (code=%d tunOpened=%t stderr=%q), want exitConfig", code, tunOpened, stderr.String())
		}
	}
}

func TestClientScopeReservationIndependentOfJournalPaths(t *testing.T) {
	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)
	ovpn := fmt.Sprintf(
		"client\ndev tun\nproto udp\nremote 127.0.0.1 1194\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
		string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
	)
	profilePath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(profilePath, []byte(ovpn), 0600); err != nil {
		t.Fatal(err)
	}

	runMatrix := func(t *testing.T, scopeHook func() (string, error)) {
		t.Helper()
		jParentSame1 := filepath.Join(dir, "same-parent", "journal-1")
		jParentSame2 := filepath.Join(dir, "same-parent", "journal-2")
		jParentDiffA := filepath.Join(dir, "parent-alpha", "nested", "journal-a")
		jParentDiffB := filepath.Join(dir, "parent-beta", "other", "journal-b")
		jParentDiffC := filepath.Join(dir, "parent-gamma", "journal-c")

		// Start client 1 holding table 1070 / priority 1070; pause inside openTUN
		// so its live process-exclusive OS scope lock stays held while concurrent
		// CLI invocations run with various --journal-dir parents and table/priority pairs.
		firstEntered := make(chan struct{})
		releaseFirst := make(chan struct{})
		var releaseOnce sync.Once
		stopFirst := func() {
			releaseOnce.Do(func() {
				close(releaseFirst)
			})
		}
		firstDone := make(chan int, 1)
		var firstOut, firstErr bytes.Buffer
		go func() {
			firstDone <- run(t.Context(), []string{
				"client", "run", "--config", profilePath,
				"--mode", "managed", "--tun", "ovpn1",
				"--table", "1070", "--journal-dir", jParentSame1,
			}, nil, &firstOut, &firstErr, runtimeHooks{
				scopeDir: scopeHook,
				openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
					close(firstEntered)
					<-releaseFirst
					return nil, "", errors.New("stop first client")
				},
			})
		}()
		t.Cleanup(func() {
			stopFirst()
			select {
			case <-firstDone:
			default:
			}
		})
		<-firstEntered

		assertConflict := func(name string, extraArgs []string, jDir string) {
			t.Helper()
			t.Run(name, func(t *testing.T) {
				tunOpened := false
				backendCreated := false
				linkUpCalled := false
				var stdout, stderr bytes.Buffer
				args := append([]string{
					"client", "run", "--config", profilePath,
					"--mode", "managed", "--tun", "ovpn2",
					"--journal-dir", jDir,
				}, extraArgs...)
				code := run(t.Context(), args, nil, &stdout, &stderr, runtimeHooks{
					scopeDir: scopeHook,
					openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
						tunOpened = true
						return nil, "", errors.New("unexpected openTUN")
					},
					newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) {
						backendCreated = true
						return nil, errors.New("unexpected backend")
					},
					setLinkUp: func(context.Context, string, int, bool, bool) (func(), error) {
						linkUpCalled = true
						return nil, errors.New("unexpected setLinkUp")
					},
				})
				if code != exitRuntime {
					t.Fatalf("code = %d, want %d (stderr=%q)", code, exitRuntime, stderr.String())
				}
				if tunOpened || backendCreated || linkUpCalled {
					t.Fatalf("failed reservation created partial host setup: tun=%t backend=%t linkUp=%t", tunOpened, backendCreated, linkUpCalled)
				}
				if strings.Contains(stdout.String(), "connected:") {
					t.Fatalf("failed reservation reported connected: %q", stdout.String())
				}
				if _, err := os.Stat(jDir); !os.IsNotExist(err) {
					t.Fatalf("failed reservation unexpectedly created journal dir %q", jDir)
				}
			})
		}

		// Same table & priority with different journal dirs under the SAME parent.
		assertConflict("same_parent_same_table_same_priority", []string{"--table", "1070"}, jParentSame2)

		// Same table & priority with different journal dirs under DIFFERENT parents.
		assertConflict("different_parent_same_table_same_priority", []string{"--table", "1070"}, jParentDiffA)

		// Different table (>30000) with SAME explicit priority under DIFFERENT parent.
		assertConflict("different_parent_different_table_same_explicit_priority", []string{"--table", "40070", "--rule-priority", "1070"}, jParentDiffB)

		// On Linux, different table AND different priority succeed concurrently
		// (dedicated per-table RPDB isolation). On Windows, different --table
		// values MUST NOT bypass the shared host-level managed reservation.
		if runtime.GOOS == "windows" {
			assertConflict("windows_different_table_and_priority_still_conflicts", []string{"--table", "1071", "--rule-priority", "1071"}, jParentDiffC)
		} else {
			t.Run("different_parent_different_table_and_priority_succeeds", func(t *testing.T) {
				secondEntered := make(chan struct{})
				var stdout, stderr bytes.Buffer
				code := run(t.Context(), []string{
					"client", "run", "--config", profilePath,
					"--mode", "managed", "--tun", "ovpn3",
					"--table", "1071", "--rule-priority", "1071",
					"--journal-dir", jParentDiffC,
				}, nil, &stdout, &stderr, runtimeHooks{
					scopeDir: scopeHook,
					openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
						close(secondEntered)
						return nil, "", errors.New("stop second client after reservation")
					},
				})
				select {
				case <-secondEntered:
				default:
					t.Fatalf("distinct table/priority did not acquire scope lock (code=%d stderr=%q)", code, stderr.String())
				}
			})
		}

		// Releasing the first client's scope lock permits clean reacquisition of table 1070 / priority 1070.
		stopFirst()
		<-firstDone

		t.Run("reacquire_after_first_release_succeeds", func(t *testing.T) {
			reacquired := false
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), []string{
				"client", "run", "--config", profilePath,
				"--mode", "managed", "--tun", "ovpn4",
				"--table", "1070", "--journal-dir", jParentDiffA,
			}, nil, &stdout, &stderr, runtimeHooks{
				scopeDir: scopeHook,
				openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
					reacquired = true
					return nil, "", errors.New("stop after reacquisition")
				},
			})
			if !reacquired {
				t.Fatalf("failed to reacquire scope lock after release (code=%d stderr=%q)", code, stderr.String())
			}
		})
	}

	t.Run("shared_platform_scope_dir", func(t *testing.T) {
		shared := filepath.Join(t.TempDir(), "global-state", "scopes")
		runMatrix(t, func() (string, error) { return shared, nil })
	})

	// On non-root Linux, also exercise the literal default (hooks.scopeDir == nil)
	// path via XDG_STATE_HOME to verify CLI default path selection end-to-end.
	if runtime.GOOS == "linux" && os.Geteuid() != 0 {
		t.Run("linux_default_cli_scope_path_selection", func(t *testing.T) {
			xdg := filepath.Join(t.TempDir(), "xdg-state")
			t.Setenv("XDG_STATE_HOME", xdg)
			runMatrix(t, nil)
			if _, err := os.Stat(filepath.Join(xdg, "openvpn-go", "scopes", "table-1070.lock")); err != nil {
				t.Fatalf("expected default scope lock file under XDG_STATE_HOME: %v", err)
			}
		})
	}

	// Unopenable / insecure shared scope directory must fail closed before TUN open.
	t.Run("unopenable_shared_scope_dir_fails_closed", func(t *testing.T) {
		blockerFile := filepath.Join(t.TempDir(), "not-a-dir")
		if err := os.WriteFile(blockerFile, []byte("x"), 0600); err != nil {
			t.Fatal(err)
		}
		tunOpened := false
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{
			"client", "run", "--config", profilePath,
			"--mode", "managed", "--table", "1075",
			"--journal-dir", filepath.Join(dir, "clean-j"),
		}, nil, &stdout, &stderr, runtimeHooks{
			scopeDir: func() (string, error) { return filepath.Join(blockerFile, "scopes"), nil },
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("unexpected openTUN")
			},
		})
		if code != exitRuntime || tunOpened {
			t.Fatalf("unopenable scope dir = (code=%d tunOpened=%t stderr=%q), want exitRuntime before TUN open", code, tunOpened, stderr.String())
		}
	})
}

func TestManagedClientDoesNotReportConnectedWhenLinkSetupFails(t *testing.T) {
	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)
	port := reserveLoopbackPort(t)

	configureFalse := false
	requirePurposeFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Network = "udp"
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
	srvCfg.RequireClientPurpose = &requirePurposeFalse
	srvCfg.Gateway = "10.49.0.1/24"
	srvCfg.GatewayIPv6 = "fd00:49::1/64"
	srvCfg.ConfigureInterface = &configureFalse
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
	defer serverHost.Close()
	srvCtx, srvCancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer srvCancel()
	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)
	go func() {
		srvDone <- run(srvCtx, []string{"server", "run", "--config", srvPath}, nil, &srvOut, &srvErr, runtimeHooks{
			openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) { return serverSide, cfg.Name, nil },
		})
	}()
	time.Sleep(100 * time.Millisecond)

	cliSide, cliHost := testkit.PacketPipe(16, 2048)
	defer cliHost.Close()
	rec := &recordingHostBackend{}
	jDir := filepath.Join(dir, "journal-mtu-fail")
	var gotV4, gotV6 bool
	var cliOut, cliErr bytes.Buffer
	code := run(t.Context(), []string{
		"client", "run",
		"--config", clientPath,
		"--mode", "managed",
		"--tun", "ovpnmtu0",
		"--journal-dir", jDir,
		"--server-trust", "common-name",
		"--server-name", testkit.TestServerName,
	}, nil, &cliOut, &cliErr, runtimeHooks{
		openTUN:        func(cfg tun.Config) (tunnel.PacketConn, string, error) { return cliSide, cfg.Name, nil },
		newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) { return rec, nil },
		scopeDir:       func() (string, error) { return filepath.Join(dir, "scopes"), nil },
		setLinkUp: func(_ context.Context, _ string, _ int, ipv4, ipv6 bool) (func(), error) {
			gotV4, gotV6 = ipv4, ipv6
			return nil, errors.New("simulated IPv6 MTU failure")
		},
	})
	srvCancel()
	<-srvDone

	if code != exitRuntime {
		t.Fatalf("client exit = %d, want %d (stderr=%q)", code, exitRuntime, cliErr.String())
	}
	if !gotV4 || !gotV6 {
		t.Fatalf("setLinkUp received families ipv4=%t ipv6=%t, want true/true", gotV4, gotV6)
	}
	if strings.Contains(cliOut.String(), "connected:") {
		t.Fatalf("client reported connected status despite MTU setup failure: %q", cliOut.String())
	}
	if !strings.Contains(cliErr.String(), "simulated IPv6 MTU failure") {
		t.Fatalf("stderr missing MTU failure diagnostic: %q", cliErr.String())
	}
	if _, err := os.Stat(filepath.Join(jDir, "lease.json")); !os.IsNotExist(err) {
		t.Fatalf("journal lease.json remained after MTU failure: err=%v", err)
	}
	rec.mu.Lock()
	applied, cleared := len(rec.applied), len(rec.cleared)
	rec.mu.Unlock()
	if runtime.GOOS == "windows" {
		if applied != 1 || cleared != 1 {
			t.Fatalf("Windows rollback mismatch after MTU failure: applied=%d cleared=%d, want 1/1", applied, cleared)
		}
	} else if applied != 0 || cleared != 0 {
		t.Fatalf("non-Windows hostnet mutated despite link-up failure: applied=%d cleared=%d", applied, cleared)
	}
}
