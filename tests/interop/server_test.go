//go:build linux

package interop_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	openserver "github.com/hamedsanaei/openvpn-go/server"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func nativeServerConfig(t *testing.T, pki testkit.PKI) openserver.Config {
	t.Helper()
	cert, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(pki.CA)
	if block == nil {
		t.Fatal("invalid test CA")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return openserver.Config{
		Certificate: cert, ClientCAs: pool,
		Gateway: netip.MustParsePrefix("10.49.0.1/24"), ClientIP: netip.MustParseAddr("10.49.0.2"),
	}
}

func TestNativeServerOpenVPN(t *testing.T) {
	binary := interopPeer(t)
	version := os.Getenv("OPENVPN_INTEROP_VERSION")
	if version == "" {
		version = "2.6.23"
	}
	t.Logf("reference client %s", version)
	pki := testkit.NewPKI(t)
	cases := 0
	for _, network := range []string{"udp", "tcp"} {
		for _, tlsVersion := range []string{"1.2", "1.3"} {
			for _, cipher := range []string{"AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"} {
				cases++
				device := fmt.Sprintf("tungo%02d", cases)
				t.Run(network+"/TLS"+tlsVersion+"/"+cipher, func(t *testing.T) {
					testNativeServerCase(t, binary, pki, network, tlsVersion, cipher, device)
				})
			}
		}
	}
}

func nativeClientProfile(trust, identity testkit.PKI, network string, port uint16, device, tlsVersion, cipher string) string {
	proto := "tcp4-client"
	if network == "udp" {
		proto = "udp4"
	}
	profile := fmt.Sprintf("client\ndev %s\nproto %s\nremote 127.0.0.1 %d\n"+
		"remote-cert-tls server\nverify-x509-name %s name\n"+
		"tls-version-min %s\ntls-version-max %s\ndata-ciphers %s\nauth SHA1\nnobind\n",
		device, proto, port, testkit.TestServerName, tlsVersion, tlsVersion, cipher)
	return profile + profileSection("ca", trust.CA) +
		profileSection("cert", identity.Client.Certificate) +
		profileSection("key", identity.Client.PrivateKey)
}

func testNativeServerCase(t *testing.T, peer string, pki testkit.PKI, network, tlsVersion, cipher, device string) {
	t.Helper()
	testNativeServerCaseWithConfig(t, peer, pki, network, tlsVersion, cipher, device, nil, false)
}

func testNativeServerCaseWithConfig(t *testing.T, peer string, pki testkit.PKI, network, tlsVersion, cipher, device string,
	edit func(*openserver.Config), rekey bool,
) {
	t.Helper()
	cfg := nativeServerConfig(t, pki)
	if edit != nil {
		edit(&cfg)
	}
	port, serverApp := startNativeTestServer(t, network, cfg)

	profile := nativeClientProfile(pki, pki, network, port, device, tlsVersion, cipher)
	if rekey {
		// The official client keeps its default long timer so the server's
		// configured interval initiates the in-session soft reset.
		profile += "reneg-sec 3600\n"
	}
	file := filepath.Join(t.TempDir(), "native-client.ovpn")
	if err := os.WriteFile(file, []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	log, err := os.CreateTemp(t.TempDir(), "native-client-log-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	cmd := exec.CommandContext(ctx, peer, "--config", file,
		"--disable-dco", "--ifconfig-noexec", "--route-noexec", "--verb", "4")
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			_ = cmd.Wait()
		})
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			raw, _ := os.ReadFile(log.Name())
			t.Logf("reference client diagnostics:\n%s", raw)
		}
		_ = exec.Command("ip", "link", "del", "dev", device).Run()
	})

	deadline := time.Now().Add(8 * time.Second)
	for {
		raw, err := os.ReadFile(log.Name())
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("Initialization Sequence Completed")) {
			break
		}
		if bytes.Contains(raw, []byte("Exiting due to fatal error")) {
			t.Fatalf("reference client failed before forwarding:\n%s", raw)
		}
		if time.Now().After(deadline) {
			t.Fatalf("reference client did not connect:\n%s", raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
	configureLink(t, device, "10.49.0.2/24")

	roundTrip := func(tag string) {
		t.Helper()
		clientSocket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.49.0.2"), Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		defer clientSocket.Close()
		payload := []byte("official client to Go server " + network + " TLS" + tlsVersion + " " + cipher + " " + tag)
		const destinationPort = 26617
		if _, err := clientSocket.WriteToUDP(payload, &net.UDPAddr{
			IP: net.ParseIP("10.49.0.1"), Port: destinationPort,
		}); err != nil {
			t.Fatal(err)
		}
		readCtx, readCancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer readCancel()
		buffer := make([]byte, 2048)
		n, err := serverApp.ReadPacket(readCtx, buffer)
		if err != nil {
			t.Fatalf("Go server tunnel read: %v", err)
		}
		if n < 28 || buffer[0]>>4 != 4 || buffer[9] != 17 ||
			!bytes.Equal(buffer[12:16], net.IPv4(10, 49, 0, 2).To4()) ||
			!bytes.Equal(buffer[16:20], net.IPv4(10, 49, 0, 1).To4()) ||
			binary.BigEndian.Uint16(buffer[22:24]) != destinationPort ||
			!bytes.Equal(buffer[28:n], payload) {
			t.Fatalf("unexpected client tunnel packet: %x", buffer[:n])
		}
		clientPort := binary.BigEndian.Uint16(buffer[20:22])
		response := append([]byte("Go server response: "), payload...)
		reply := ipv4UDP([]byte{10, 49, 0, 1}, []byte{10, 49, 0, 2}, destinationPort, clientPort, response)
		if err := serverApp.WritePacket(readCtx, reply); err != nil {
			t.Fatal(err)
		}
		if err := clientSocket.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		n, _, err = clientSocket.ReadFromUDP(buffer)
		if err != nil {
			t.Fatalf("reference client UDP response: %v", err)
		}
		if !bytes.Equal(buffer[:n], response) {
			t.Fatalf("reference client payload = %q", buffer[:n])
		}
	}
	roundTrip("initial")
	if rekey {
		rekeyDeadline := time.Now().Add(10 * time.Second)
		rekeyed := false
		for time.Now().Before(rekeyDeadline) {
			raw, err := os.ReadFile(log.Name())
			if err != nil {
				t.Fatal(err)
			}
			dataKeyPromotions := max(
				bytes.Count(raw, []byte("Data Channel: cipher")),
				min(bytes.Count(raw, []byte("Outgoing Data Channel:")), bytes.Count(raw, []byte("Incoming Data Channel:"))),
			)
			if dataKeyPromotions >= 2 {
				if initCount := bytes.Count(raw, []byte("Initialization Sequence Completed")); initCount != 1 {
					t.Fatalf("rekey reconnected instead of soft-resetting (Initialization Sequence Completed=%d):\n%s", initCount, raw)
				}
				if bytes.Contains(raw, []byte("SIGUSR1")) || bytes.Contains(raw, []byte("Restart pause")) {
					t.Fatalf("rekey triggered client restart instead of in-session key promotion:\n%s", raw)
				}
				rekeyed = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !rekeyed {
			raw, _ := os.ReadFile(log.Name())
			t.Fatalf("reference client did not complete in-session AES-192 rekey:\n%s", raw)
		}
		roundTrip("after rekey")
	}
	stop()
}

func awaitTLSRejection(logPath string, exited <-chan struct{}, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		// Sample completion before reading so an observed exit guarantees the
		// subsequent read includes the child's final log output.
		processExited := false
		select {
		case <-exited:
			processExited = true
		default:
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			return false, err
		}
		if bytes.Contains(raw, []byte("Initialization Sequence Completed")) {
			return false, errors.New("untrusted client connected")
		}
		if nativeStartupFailure(raw) {
			return false, errors.New("unrelated startup, configuration or TUN error")
		}
		reachedHandshake := bytes.Contains(raw, []byte("VERIFY OK: depth=0"))
		// A rejected client sees either the server's TLS alert or an immediate
		// transport reset after its server certificate was verified. Unrelated
		// startup/configuration/TUN errors never reach depth-0 verification.
		rejected := reachedHandshake && (bytes.Contains(raw, []byte("Received fatal SSL alert")) ||
			bytes.Contains(raw, []byte("TLS Error")) || bytes.Contains(raw, []byte("Connection reset")))
		if rejected {
			return true, nil
		}
		if processExited {
			if !reachedHandshake {
				return false, errors.New("client exited before the TLS handshake")
			}
			return false, errors.New("client exited without a TLS rejection")
		}
		if time.Now().After(deadline) {
			return false, errors.New("client did not fail promptly")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAwaitTLSRejectionHandlesPreExitedChild(t *testing.T) {
	file := filepath.Join(t.TempDir(), "client.log")
	if err := os.WriteFile(file, []byte("VERIFY OK: depth=0\nReceived fatal SSL alert: unknown CA\n"), 0600); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	close(exited)
	rejected, err := awaitTLSRejection(file, exited, time.Second)
	if err != nil || !rejected {
		t.Fatalf("pre-exited rejection = %t, %v", rejected, err)
	}
	badFile := filepath.Join(t.TempDir(), "bad.log")
	if err := os.WriteFile(badFile, []byte("Options error: --dev is invalid\n"), 0600); err != nil {
		t.Fatal(err)
	}
	badExit := make(chan struct{})
	close(badExit)
	if rejected, err := awaitTLSRejection(badFile, badExit, time.Second); err == nil || rejected {
		t.Fatalf("unrelated startup error accepted as TLS rejection: %t, %v", rejected, err)
	}
	connectedFile := filepath.Join(t.TempDir(), "connected.log")
	if err := os.WriteFile(connectedFile, []byte("Initialization Sequence Completed\n"), 0600); err != nil {
		t.Fatal(err)
	}
	connectedExit := make(chan struct{})
	close(connectedExit)
	if rejected, err := awaitTLSRejection(connectedFile, connectedExit, time.Second); err == nil || rejected {
		t.Fatalf("unexpected successful connection accepted: %t, %v", rejected, err)
	}
}

func TestNativeServerOpenVPNRejectsUntrustedClient(t *testing.T) {
	peer := interopPeer(t)
	version := os.Getenv("OPENVPN_INTEROP_VERSION")
	if version == "" {
		version = "2.6.23"
	}
	t.Logf("reference client %s", version)
	pki := testkit.NewPKI(t)
	other := testkit.NewPKI(t)
	for i, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			cfg := nativeServerConfig(t, pki)
			var server *openserver.Server
			var port uint16
			if network == "tcp" {
				listener, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = uint16(listener.Addr().(*net.TCPAddr).Port)
				server, err = openserver.NewTCP(cfg, listener)
				if err != nil {
					_ = listener.Close()
					t.Fatal(err)
				}
			} else {
				socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = uint16(socket.LocalAddr().(*net.UDPAddr).Port)
				server, err = openserver.NewUDP(cfg, socket)
				if err != nil {
					_ = socket.Close()
					t.Fatal(err)
				}
			}
			serverDevice, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
			ctx, cancel := context.WithCancel(t.Context())
			var serverErr error
			finished := make(chan struct{})
			go func() {
				serverErr = server.Start(ctx, serverDevice)
				close(finished)
			}()
			t.Cleanup(func() {
				cancel()
				select {
				case <-finished:
					if serverErr == nil {
						t.Errorf("untrusted-client server Start returned nil during cleanup")
					}
					if closeErr := server.Close(); closeErr != nil {
						t.Errorf("untrusted-client server Close: %v", closeErr)
					}
				case <-time.After(5 * time.Second):
					t.Errorf("untrusted-client server did not stop")
				}
				_ = serverDevice.Close()
				_ = serverApp.Close()
			})
			device := fmt.Sprintf("tunbad%02d", i)
			profile := nativeClientProfile(pki, other, network, port, device, "1.3", "AES-256-GCM")
			file := filepath.Join(t.TempDir(), "untrusted-client.ovpn")
			if err := os.WriteFile(file, []byte(profile), 0600); err != nil {
				t.Fatal(err)
			}
			log, err := os.CreateTemp(t.TempDir(), "untrusted-client-log-")
			if err != nil {
				t.Fatal(err)
			}
			defer log.Close()
			clientCtx, clientCancel := context.WithTimeout(ctx, 6*time.Second)
			cmd := exec.CommandContext(clientCtx, peer, "--config", file,
				"--disable-dco", "--ifconfig-noexec", "--route-noexec",
				"--connect-retry-max", "1", "--connect-retry", "1", "1", "--verb", "4")
			cmd.Stdout, cmd.Stderr = log, log
			if err := cmd.Start(); err != nil {
				clientCancel()
				t.Fatal(err)
			}
			exited := make(chan struct{})
			go func() {
				_ = cmd.Wait()
				close(exited)
			}()
			var reapOnce sync.Once
			reap := func() {
				reapOnce.Do(func() {
					clientCancel()
					select {
					case <-exited:
					case <-time.After(2 * time.Second):
						_ = cmd.Process.Kill()
						select {
						case <-exited:
						case <-time.After(2 * time.Second):
						}
					}
				})
			}
			t.Cleanup(func() {
				reap()
				if t.Failed() {
					raw, _ := os.ReadFile(log.Name())
					t.Logf("untrusted-client diagnostics:\n%s", raw)
				}
				_ = exec.Command("ip", "link", "del", "dev", device).Run()
			})
			rejected, err := awaitTLSRejection(log.Name(), exited, 6*time.Second)
			if err != nil || !rejected {
				raw, _ := os.ReadFile(log.Name())
				t.Fatalf("untrusted client rejection = %t, %v\n%s", rejected, err, raw)
			}
			reap()
			select {
			case <-exited:
			default:
				t.Fatal("untrusted client process was not reaped")
			}
			select {
			case <-finished:
				t.Fatalf("server terminated while rejecting untrusted client: %v", serverErr)
			default:
			}
			cancel()
			select {
			case <-finished:
				if !errors.Is(serverErr, context.Canceled) {
					t.Fatalf("server shutdown = %v", serverErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server did not cancel")
			}
		})
	}
}

func nativeAuthProfile(trust, identity testkit.PKI, network string, port uint16, device, tlsVersion, cipher, userPassFile string, certificate bool) string {
	proto := "tcp4-client"
	if network == "udp" {
		proto = "udp4"
	}
	profile := fmt.Sprintf("client\ndev %s\nproto %s\nremote 127.0.0.1 %d\n"+
		"remote-cert-tls server\nverify-x509-name %s name\n"+
		"tls-version-min %s\ntls-version-max %s\ndata-ciphers %s\nauth SHA1\nnobind\n",
		device, proto, port, testkit.TestServerName, tlsVersion, tlsVersion, cipher)
	if userPassFile != "" {
		profile += "auth-user-pass " + userPassFile + "\n"
	}
	profile += profileSection("ca", trust.CA)
	if certificate {
		profile += profileSection("cert", identity.Client.Certificate) + profileSection("key", identity.Client.PrivateKey)
	}
	return profile
}

type nativeClientProcess struct {
	cmd      *exec.Cmd
	log      *os.File
	logPath  string
	cancel   context.CancelFunc
	exited   chan struct{}
	stopOnce sync.Once
}

func launchNativeClientProcess(t *testing.T, peer, profile, device string, extraArgs ...string) *nativeClientProcess {
	t.Helper()
	return launchNativeClientProcessWithExec(t, peer, profile, device, true, extraArgs...)
}

func launchNativeClientProcessWithExec(t *testing.T, peer, profile, device string, noExec bool, extraArgs ...string) *nativeClientProcess {
	t.Helper()
	dir := t.TempDir()
	file := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(file, []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	log, err := os.CreateTemp(dir, "client-log-")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	args := []string{"--config", file, "--disable-dco", "--verb", "4"}
	if noExec {
		args = append(args, "--ifconfig-noexec", "--route-noexec")
	}
	args = append(args, extraArgs...)
	cmd := exec.CommandContext(ctx, peer, args...)
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		cancel()
		_ = log.Close()
		t.Fatal(err)
	}
	process := &nativeClientProcess{
		cmd: cmd, log: log, logPath: log.Name(), cancel: cancel,
		exited: make(chan struct{}),
	}
	go func() {
		_ = cmd.Wait()
		close(process.exited)
	}()
	t.Cleanup(func() {
		process.stop(t)
		if err := process.log.Close(); err != nil {
			t.Errorf("close native client log: %v", err)
		}
		if t.Failed() {
			if raw, err := os.ReadFile(process.logPath); err == nil {
				t.Logf("native client diagnostics:\n%s", raw)
			} else {
				t.Logf("read native client diagnostics: %v", err)
			}
		}
		_ = exec.Command("ip", "link", "del", "dev", device).Run()
	})
	return process
}

func (p *nativeClientProcess) stop(t *testing.T) {
	t.Helper()
	p.stopOnce.Do(func() {
		p.cancel()
		select {
		case <-p.exited:
			return
		case <-time.After(2 * time.Second):
		}
		if err := p.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			t.Errorf("kill native client: %v", err)
		}
		select {
		case <-p.exited:
		case <-time.After(2 * time.Second):
			t.Errorf("native client did not terminate after kill")
		}
	})
}

func nativeStartupFailure(raw []byte) bool {
	for _, marker := range []string{"Options error", "Cannot open TUN", "TUN/TAP device", "TUNSETIFF"} {
		if bytes.Contains(raw, []byte(marker)) {
			return true
		}
	}
	return false
}

func awaitAuthRejection(logPath string, exited <-chan struct{}, timeout time.Duration) (bool, error) {
	deadline := time.Now().Add(timeout)
	for {
		processExited := false
		select {
		case <-exited:
			processExited = true
		default:
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			return false, err
		}
		if bytes.Contains(raw, []byte("Initialization Sequence Completed")) {
			return false, errors.New("client initialized successfully")
		}
		if nativeStartupFailure(raw) {
			return false, errors.New("unrelated startup, configuration or TUN error")
		}
		reachedHandshake := bytes.Contains(raw, []byte("VERIFY OK: depth=0"))
		receivedAuthFailed := reachedHandshake &&
			bytes.Contains(raw, []byte("Received control message: AUTH_FAILED"))
		if receivedAuthFailed {
			return true, nil
		}
		if processExited {
			if !reachedHandshake {
				return false, errors.New("client exited before TLS handshake verification")
			}
			return false, errors.New("client exited without an AUTH_FAILED control message")
		}
		if time.Now().After(deadline) {
			return false, errors.New("authentication rejection not observed before timeout")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func launchNativeAuthClient(t *testing.T, peer, profile, device string) func() {
	t.Helper()
	process := launchNativeClientProcess(t, peer, profile, device)
	deadline := time.Now().Add(8 * time.Second)
	for {
		raw, err := os.ReadFile(process.logPath)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("Initialization Sequence Completed")) {
			return func() { process.stop(t) }
		}
		if bytes.Contains(raw, []byte("AUTH_FAILED")) ||
			bytes.Contains(raw, []byte("Exiting due to fatal error")) ||
			bytes.Contains(raw, []byte("TLS Error")) {
			t.Fatalf("native auth client failed to connect:\n%s", raw)
		}
		if time.Now().After(deadline) {
			t.Fatalf("native auth client did not connect:\n%s", raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func nativeAuthPayload(t *testing.T, device, payload string, serverApp transport.PacketConn) {
	t.Helper()
	configureLink(t, device, "10.49.0.2/24")
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.49.0.2"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	const destinationPort = 26618
	if _, err := socket.WriteToUDP([]byte(payload), &net.UDPAddr{IP: net.ParseIP("10.49.0.1"), Port: destinationPort}); err != nil {
		t.Fatal(err)
	}
	readCtx, readCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer readCancel()
	buffer := make([]byte, 2048)
	n, err := serverApp.ReadPacket(readCtx, buffer)
	if err != nil || n < 28 || !bytes.Equal(buffer[28:n], []byte(payload)) {
		t.Fatalf("native auth tunnel read = %d %v", n, err)
	}
	port := binary.BigEndian.Uint16(buffer[20:22])
	reply := ipv4UDP([]byte{10, 49, 0, 1}, []byte{10, 49, 0, 2}, destinationPort, port, []byte("reply:"+payload))
	if err := serverApp.WritePacket(readCtx, reply); err != nil {
		t.Fatal(err)
	}
	if err := socket.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err = socket.ReadFromUDP(buffer)
	if err != nil || string(buffer[:n]) != "reply:"+payload {
		t.Fatalf("native auth client response = %q %v", buffer[:n], err)
	}
}

func TestNativeServerOpenVPNAuth(t *testing.T) {
	peer := interopPeer(t)
	version := os.Getenv("OPENVPN_INTEROP_VERSION")
	if version == "" {
		version = "2.6.23"
	}
	t.Logf("reference client %s", version)
	pki := testkit.NewPKI(t)
	verify := func(ctx context.Context, request openserver.AuthRequest) (string, error) {
		if request.Username != "alice" || string(request.Password) != "synthetic-password" {
			return "", errors.New("denied")
		}
		return "official-account", nil
	}
	cases := []struct {
		name        string
		mode        openserver.AuthMode
		certificate bool
	}{
		{"cert_password", openserver.CertificateAndPassword, true},
		{"optional_cert_password", openserver.OptionalCertificateAndPassword, true},
		{"optional_password_no_cert", openserver.OptionalCertificateAndPassword, false},
		{"password_only", openserver.PasswordOnly, false},
	}
	caseNum := 0
	for _, network := range []string{"tcp", "udp"} {
		for _, tlsVersion := range []string{"1.2", "1.3"} {
			for _, tc := range cases {
				caseNum++
				t.Run(network+"/TLS"+tlsVersion+"/"+tc.name, func(t *testing.T) {
					cfg := nativeServerConfig(t, pki)
					cfg.AuthMode = tc.mode
					cfg.Authenticate = verify
					if cfg.AuthMode == openserver.PasswordOnly {
						cfg.ClientCAs = nil
					}
					port, serverApp := startNativeTestServer(t, network, cfg)
					dir := t.TempDir()
					userPass := filepath.Join(dir, "userpass")
					if err := os.WriteFile(userPass, []byte("alice\nsynthetic-password\n"), 0600); err != nil {
						t.Fatal(err)
					}
					device := fmt.Sprintf("tunauth%02d", caseNum)
					profile := nativeAuthProfile(pki, pki, network, port, device, tlsVersion, "AES-256-GCM", userPass, tc.certificate)
					stop := launchNativeAuthClient(t, peer, profile, device)
					nativeAuthPayload(t, device, "auth-"+tc.name, serverApp)
					stop()
				})
			}
		}
	}

	for _, network := range []string{"tcp", "udp"} {
		for _, tc := range []struct {
			name      string
			mode      openserver.AuthMode
			password  string
			cert      bool
			wantAuth  bool
			configure func(*openserver.Config)
		}{
			{"wrong_password", openserver.PasswordOnly, "wrong-synthetic", false, true, nil},
			{"cert_password_missing_cert", openserver.CertificateAndPassword, "synthetic-password", false, false, nil},
			{"optional_policy_missing_cert", openserver.OptionalCertificateAndPassword, "synthetic-password", false, false, func(c *openserver.Config) {
				c.ClientFingerprints = []string{testkit.Fingerprint(pki.Client)}
			}},
		} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				cfg := nativeServerConfig(t, pki)
				cfg.AuthMode = tc.mode
				cfg.Authenticate = verify
				if cfg.AuthMode == openserver.PasswordOnly {
					cfg.ClientCAs = nil
				}
				if tc.configure != nil {
					tc.configure(&cfg)
				}
				port, _ := startNativeTestServer(t, network, cfg)
				dir := t.TempDir()
				userPass := filepath.Join(dir, "userpass")
				if err := os.WriteFile(userPass, []byte("alice\n"+tc.password+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
				device := "tunfail" + map[string]string{"tcp": "0", "udp": "1"}[network] + tc.name[:1]
				if len(device) > 15 {
					device = device[:15]
				}
				profile := nativeAuthProfile(pki, pki, network, port, device, "1.3", "AES-256-GCM", userPass, tc.cert)
				expectNativeAuthFailure(t, peer, profile, device, tc.wantAuth)
			})
		}
	}
}

func startNativeTestServer(t *testing.T, network string, cfg openserver.Config) (uint16, transport.PacketConn) {
	t.Helper()
	_, port, serverApp := startNativeTestServerFull(t, network, cfg)
	return port, serverApp
}

func startNativeTestServerFull(t *testing.T, network string, cfg openserver.Config) (*openserver.Server, uint16, transport.PacketConn) {
	t.Helper()
	srv, port, app, _ := startNativeTestServerAt(t, network, "127.0.0.1:0", cfg, nil)
	return srv, port, app
}

func startNativeTestServerAt(t *testing.T, network, address string, cfg openserver.Config, configureUDP func(*net.UDPConn) error) (*openserver.Server, uint16, transport.PacketConn, func() error) {
	t.Helper()
	var server *openserver.Server
	var port uint16
	var err error
	if network == "tcp" {
		listener, listenErr := net.Listen("tcp4", address)
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		port = uint16(listener.Addr().(*net.TCPAddr).Port)
		server, err = openserver.NewTCP(cfg, listener)
		if err != nil {
			_ = listener.Close()
			t.Fatal(err)
		}
	} else {
		socket, listenErr := net.ListenPacket("udp4", address)
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		port = uint16(socket.LocalAddr().(*net.UDPAddr).Port)
		if configureUDP != nil {
			if err := configureUDP(socket.(*net.UDPConn)); err != nil {
				_ = socket.Close()
				t.Fatal(err)
			}
		}
		server, err = openserver.NewUDP(cfg, socket)
		if err != nil {
			_ = socket.Close()
			t.Fatal(err)
		}
	}
	serverDevice, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	ctx, cancel := context.WithCancel(t.Context())
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Start(ctx, serverDevice) }()
	wait := sync.OnceValue(func() error {
		select {
		case err := <-serverDone:
			return err
		case <-time.After(5 * time.Second):
			return errors.New("native server Start did not finish during cleanup")
		}
	})
	t.Cleanup(func() {
		cancel()
		if err := wait(); !errors.Is(err, context.Canceled) && !errors.Is(err, openserver.ErrClosed) {
			t.Errorf("unexpected native server termination: %v", err)
		} else if closeErr := server.Close(); closeErr != nil {
			t.Errorf("native server Close: %v", closeErr)
		}
		_ = serverDevice.Close()
		_ = serverApp.Close()
	})
	return server, port, serverApp, wait
}

func expectNativeAuthFailure(t *testing.T, peer, profile, device string, wantAuth bool) {
	t.Helper()
	process := launchNativeClientProcess(t, peer, profile, device,
		"--connect-retry-max", "1", "--connect-retry", "1", "1")
	var rejected bool
	var err error
	if wantAuth {
		rejected, err = awaitAuthRejection(process.logPath, process.exited, 6*time.Second)
	} else {
		rejected, err = awaitTLSRejection(process.logPath, process.exited, 6*time.Second)
	}
	process.stop(t)
	if err != nil || !rejected {
		raw, readErr := os.ReadFile(process.logPath)
		if readErr != nil {
			t.Fatalf("rejection=%t err=%v read log=%v", rejected, err, readErr)
		}
		t.Fatalf("rejection=%t err=%v\n%s", rejected, err, raw)
	}
}

func TestNativeServerOpenVPNClientPolicyDenial(t *testing.T) {
	peer := interopPeer(t)
	if version := os.Getenv("OPENVPN_INTEROP_VERSION"); version != "" {
		t.Logf("reference client %s", version)
	}
	pki := testkit.NewPKI(t)
	other := testkit.NewPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		for _, tc := range []struct {
			name string
			edit func(*openserver.Config)
		}{
			{"pin_mismatch", func(c *openserver.Config) { c.ClientFingerprints = []string{testkit.Fingerprint(other.Client)} }},
			{"revoked_client", func(c *openserver.Config) {
				c.ClientCRL = pki.RevocationList(t, time.Now(), 3)
			}},
		} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				cfg := nativeServerConfig(t, pki)
				tc.edit(&cfg)
				port, _ := startNativeTestServer(t, network, cfg)
				device := "tunpolicy"
				profile := nativeClientProfile(pki, pki, network, port, device, "1.3", "AES-256-GCM")
				process := launchNativeClientProcess(t, peer, profile, device,
					"--connect-retry-max", "1", "--connect-retry", "1", "1")
				rejected, err := awaitTLSRejection(process.logPath, process.exited, 6*time.Second)
				process.stop(t)
				if err != nil || !rejected {
					raw, readErr := os.ReadFile(process.logPath)
					if readErr != nil {
						t.Fatalf("policy rejection=%t err=%v read log=%v", rejected, err, readErr)
					}
					t.Fatalf("policy rejection=%t err=%v\n%s", rejected, err, raw)
				}
			})
		}
	}
}

func TestNativeRejectionClassifiers(t *testing.T) {
	writeLog := func(content string) (string, <-chan struct{}) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "client.log")
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		close(exited)
		return path, exited
	}
	for _, tc := range []struct {
		name     string
		content  string
		wantTLS  bool
		wantAuth bool
	}{
		{"tls_rejection", "VERIFY OK: depth=0\nReceived fatal SSL alert: unknown CA\n", true, false},
		{"auth_failed", "VERIFY OK: depth=0\nAUTH: Received control message: AUTH_FAILED\n", false, true},
		{"startup_error", "Options error: --dev is invalid\n", false, false},
		{"tun_error", "VERIFY OK: depth=0\nERROR: Cannot open TUN/TAP dev\n", false, false},
		{"connected", "Initialization Sequence Completed\n", false, false},
		{"exited_without_evidence", "VERIFY OK: depth=0\n", false, false},
		{"auth_failure_without_message", "VERIFY OK: depth=0\nSIGUSR1[soft,auth-failure]\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, exited := writeLog(tc.content)
			gotTLS, errTLS := awaitTLSRejection(path, exited, 50*time.Millisecond)
			if tc.wantTLS && !(gotTLS && errTLS == nil) || !tc.wantTLS && (gotTLS || errTLS == nil) {
				t.Fatalf("awaitTLSRejection = %t, %v", gotTLS, errTLS)
			}
			gotAuth, errAuth := awaitAuthRejection(path, exited, 50*time.Millisecond)
			if tc.wantAuth && !(gotAuth && errAuth == nil) || !tc.wantAuth && (gotAuth || errAuth == nil) {
				t.Fatalf("awaitAuthRejection = %t, %v", gotAuth, errAuth)
			}
		})
	}
	t.Run("missing_log", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.log")
		exited := make(chan struct{})
		close(exited)
		if got, err := awaitTLSRejection(path, exited, 50*time.Millisecond); got || err == nil {
			t.Fatalf("TLS missing log = %t, %v", got, err)
		}
		if got, err := awaitAuthRejection(path, exited, 50*time.Millisecond); got || err == nil {
			t.Fatalf("auth missing log = %t, %v", got, err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "partial.log")
		if err := os.WriteFile(path, []byte("VERIFY OK: depth=0\n"), 0600); err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		if got, err := awaitTLSRejection(path, exited, 30*time.Millisecond); got || err == nil {
			t.Fatalf("TLS timeout = %t, %v", got, err)
		}
		if got, err := awaitAuthRejection(path, exited, 30*time.Millisecond); got || err == nil {
			t.Fatalf("auth timeout = %t, %v", got, err)
		}
	})
}

func generateInteropControlKeys(t *testing.T, peer string) (staticKey, serverV2, clientV2 []byte) {
	t.Helper()
	dir := t.TempDir()
	for _, args := range [][]string{
		{"--genkey", "secret", "shared.key"},
		{"--genkey", "tls-crypt-v2-server", "server-v2.key"},
		{"--tls-crypt-v2", "server-v2.key", "--genkey", "tls-crypt-v2-client", "client-v2.key", "b3BlbnZwbi1zZXJ2ZXI="},
	} {
		cmd := exec.CommandContext(t.Context(), peer, args...)
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("generate interop control key %v: %v\n%s", args, err, out)
		}
	}
	var err error
	if staticKey, err = os.ReadFile(filepath.Join(dir, "shared.key")); err != nil {
		t.Fatal(err)
	}
	if serverV2, err = os.ReadFile(filepath.Join(dir, "server-v2.key")); err != nil {
		t.Fatal(err)
	}
	if clientV2, err = os.ReadFile(filepath.Join(dir, "client-v2.key")); err != nil {
		t.Fatal(err)
	}
	// Sanity-check the generated keys parse cleanly via internal/control too.
	if sp, err := control.NewServerProtection(control.TLSCryptV2, control.Bidirectional, "", serverV2); err != nil {
		t.Fatalf("NewServerProtection(TLSCryptV2) = %v", err)
	} else {
		sp.Clear()
	}
	return staticKey, serverV2, clientV2
}

func nativeProtectedProfile(pki testkit.PKI, identity testkit.Identity, network string, port uint16, device, mode string, staticKey, clientV2 []byte, extraLines string) string {
	proto := "tcp4-client"
	if network == "udp" {
		proto = "udp4"
	}
	profile := fmt.Sprintf("client\ndev %s\nproto %s\nremote 127.0.0.1 %d\n"+
		"remote-cert-tls server\nverify-x509-name %s name\n"+
		"tls-version-min 1.3\ntls-version-max 1.3\ndata-ciphers AES-256-GCM\nnobind\n",
		device, proto, port, testkit.TestServerName)
	if mode == "tls-auth" {
		profile += "auth SHA256\nkey-direction 1\n" + profileSection("tls-auth", staticKey)
	} else {
		profile += "auth SHA1\n"
	}
	if mode == "tls-crypt" {
		profile += profileSection("tls-crypt", staticKey)
	}
	if mode == "tls-crypt-v2" {
		profile += profileSection("tls-crypt-v2", clientV2)
	}
	if extraLines != "" {
		profile += extraLines + "\n"
	}
	return profile + profileSection("ca", pki.CA) +
		profileSection("cert", identity.Certificate) +
		profileSection("key", identity.PrivateKey)
}

func TestNativeServerOpenVPNProtectionAndCookies(t *testing.T) {
	peer := interopPeer(t)
	pki := testkit.NewPKI(t)
	staticKey, serverV2, clientV2 := generateInteropControlKeys(t, peer)

	modes := []struct {
		name       string
		profileMod string
		ctrl       openserver.ControlProtection
		cookie     openserver.CookiePolicy
	}{
		{"plain_force_cookie", "plain", openserver.ControlProtection{}, openserver.CookieForced},
		{"tls_auth", "tls-auth", openserver.ControlProtection{
			Mode: openserver.ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: openserver.KeyDirection0,
		}, openserver.CookieForced},
		{"tls_crypt", "tls-crypt", openserver.ControlProtection{
			Mode: openserver.ControlTLSCrypt, Key: staticKey,
		}, openserver.CookieForced},
		{"tls_crypt_v2_noncookie", "tls-crypt-v2", openserver.ControlProtection{
			Mode: openserver.ControlTLSCryptV2, Key: serverV2,
		}, openserver.CookieDisabled},
		{"tls_crypt_v2_force_cookie", "tls-crypt-v2", openserver.ControlProtection{
			Mode: openserver.ControlTLSCryptV2, Key: serverV2,
		}, openserver.CookieForced},
	}

	idx := 0
	for _, network := range []string{"udp", "tcp"} {
		for _, tc := range modes {
			idx++
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				cfg := nativeServerConfig(t, pki)
				cfg.Control = tc.ctrl
				cfg.CookiePolicy = tc.cookie
				port, serverApp := startNativeTestServer(t, network, cfg)
				device := fmt.Sprintf("tunpr%02d", idx)
				profile := nativeProtectedProfile(pki, pki.Client, network, port, device, tc.profileMod, staticKey, clientV2, "")
				stop := launchNativeAuthClient(t, peer, profile, device)
				nativeAuthPayload(t, device, "prot-"+network+"-"+tc.name, serverApp)
				stop()
			})
		}
	}
}

type parsedPushAssignment struct {
	topology string
	ip4      netip.Addr
	mask4    string
	peer4    netip.Addr
	gw4      netip.Addr
	ip6      netip.Prefix
	gw6      netip.Addr
	peerID   uint32
	hasPeer  bool
	cipher   string
}

func waitNativeConnected(t *testing.T, proc *nativeClientProcess, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		raw, err := os.ReadFile(proc.logPath)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("Initialization Sequence Completed")) {
			return raw
		}
		if bytes.Contains(raw, []byte("AUTH_FAILED")) ||
			bytes.Contains(raw, []byte("Exiting due to fatal error")) ||
			bytes.Contains(raw, []byte("TLS Error")) {
			t.Fatalf("native client failed to connect:\n%s", raw)
		}
		if time.Now().After(deadline) {
			t.Fatalf("native client did not connect:\n%s", raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func parseNativePushReply(t *testing.T, raw []byte) parsedPushAssignment {
	t.Helper()
	const marker = "PUSH_REPLY,"
	idx := bytes.Index(raw, []byte(marker))
	if idx < 0 {
		t.Fatalf("PUSH_REPLY not found in client log:\n%s", raw)
	}
	rest := string(raw[idx+len(marker):])
	if end := strings.IndexAny(rest, "'\r\n"); end >= 0 {
		rest = rest[:end]
	}
	var out parsedPushAssignment
	for _, entry := range strings.Split(rest, ",") {
		fields := strings.Fields(entry)
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "topology":
			if len(fields) >= 2 {
				out.topology = fields[1]
			}
		case "route-gateway":
			if len(fields) >= 2 {
				if addr, err := netip.ParseAddr(fields[1]); err == nil {
					out.gw4 = addr
				}
			}
		case "ifconfig":
			if len(fields) >= 3 {
				if addr, err := netip.ParseAddr(fields[1]); err == nil {
					out.ip4 = addr
				}
				out.mask4 = fields[2]
				if peer, err := netip.ParseAddr(fields[2]); err == nil {
					out.peer4 = peer
				}
			}
		case "ifconfig-ipv6":
			if len(fields) >= 3 {
				if pfx, err := netip.ParsePrefix(fields[1]); err == nil {
					out.ip6 = pfx
				}
				if gw, err := netip.ParseAddr(fields[2]); err == nil {
					out.gw6 = gw
				}
			}
		case "peer-id":
			if len(fields) >= 2 {
				if id, err := strconv.ParseUint(fields[1], 10, 32); err == nil {
					out.peerID = uint32(id)
					out.hasPeer = true
				}
			}
		case "cipher":
			if len(fields) >= 2 {
				out.cipher = fields[1]
			}
		}
	}
	return out
}

func configureLinkFromPush(t *testing.T, device string, push parsedPushAssignment) {
	t.Helper()
	if push.ip4.IsValid() {
		switch push.topology {
		case "net30":
			configureLink(t, device, push.ip4.String()+"/30")
		case "p2p":
			if !push.peer4.IsValid() {
				t.Fatalf("p2p push missing peer address: %+v", push)
			}
			configureLink(t, device, push.ip4.String(), "peer", push.peer4.String()+"/32")
		default:
			bits := 24
			if maskIP := net.ParseIP(push.mask4).To4(); maskIP != nil {
				ones, _ := net.IPMask(maskIP).Size()
				if ones > 0 {
					bits = ones
				}
			}
			configureLink(t, device, fmt.Sprintf("%s/%d", push.ip4, bits))
		}
	}
	if push.ip6.IsValid() {
		configureLink(t, device, push.ip6.String(), "nodad")
	}
}

func checkBoundUDP4(t *testing.T, dev string, clientIP, serverIP netip.Addr, serverApp transport.PacketConn, tag string) {
	t.Helper()
	lc := net.ListenConfig{
		Control: func(network, address string, rawConn syscall.RawConn) error {
			var sockErr error
			if err := rawConn.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(t.Context(), "udp4", net.JoinHostPort(clientIP.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	sock := pc.(*net.UDPConn)
	defer sock.Close()
	const dstPort = 26621
	if _, err := sock.WriteToUDP([]byte(tag), &net.UDPAddr{IP: serverIP.AsSlice(), Port: dstPort}); err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer rCancel()
	buf := make([]byte, 2048)
	var srcPort uint16
	for {
		n, err := serverApp.ReadPacket(rCtx, buf)
		if err != nil {
			t.Fatalf("server IPv4 read for %s = %v", tag, err)
		}
		if n < 28 || buf[0]>>4 != 4 || buf[9] != 17 ||
			binary.BigEndian.Uint16(buf[22:24]) != dstPort ||
			!bytes.Equal(buf[12:16], clientIP.AsSlice()) {
			continue
		}
		if !bytes.Equal(buf[28:n], []byte(tag)) {
			t.Fatalf("server IPv4 payload for %s = %q", tag, buf[28:n])
		}
		srcPort = binary.BigEndian.Uint16(buf[20:22])
		break
	}
	reply := ipv4UDP(serverIP.AsSlice(), clientIP.AsSlice(), dstPort, srcPort, []byte("ok4:"+tag))
	if err := serverApp.WritePacket(rCtx, reply); err != nil {
		t.Fatal(err)
	}
	if err := sock.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err := sock.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "ok4:"+tag {
		t.Fatalf("client %s IPv4 reply = %q %v", tag, buf[:n], err)
	}
}

func checkBoundUDP6(t *testing.T, dev string, clientIP, serverIP netip.Addr, serverApp transport.PacketConn, tag string) {
	t.Helper()
	lc := net.ListenConfig{
		Control: func(network, address string, rawConn syscall.RawConn) error {
			var sockErr error
			if err := rawConn.Control(func(fd uintptr) {
				sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, dev)
			}); err != nil {
				return err
			}
			return sockErr
		},
	}
	pc, err := lc.ListenPacket(t.Context(), "udp6", net.JoinHostPort(clientIP.String(), "0"))
	if err != nil {
		t.Fatal(err)
	}
	sock := pc.(*net.UDPConn)
	defer sock.Close()
	const dstPort = 26623
	if _, err := sock.WriteToUDP([]byte(tag), &net.UDPAddr{IP: serverIP.AsSlice(), Port: dstPort}); err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer rCancel()
	buf := make([]byte, 2048)
	var srcPort uint16
	for {
		n, err := serverApp.ReadPacket(rCtx, buf)
		if err != nil {
			t.Fatalf("server IPv6 read for %s = %v", tag, err)
		}
		// Skip kernel-emitted ICMPv6/RS packets on the freshly brought-up TUN.
		if n < 48 || buf[0]>>4 != 6 || buf[6] != 17 ||
			binary.BigEndian.Uint16(buf[42:44]) != dstPort ||
			!bytes.Equal(buf[8:24], clientIP.AsSlice()) {
			continue
		}
		if !bytes.Equal(buf[48:n], []byte(tag)) {
			t.Fatalf("server IPv6 payload for %s = %q", tag, buf[48:n])
		}
		srcPort = binary.BigEndian.Uint16(buf[40:42])
		break
	}
	reply := ipv6UDP(serverIP.AsSlice(), clientIP.AsSlice(), dstPort, srcPort, []byte("ok6:"+tag))
	if err := serverApp.WritePacket(rCtx, reply); err != nil {
		t.Fatal(err)
	}
	if err := sock.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	n, _, err := sock.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "ok6:"+tag {
		t.Fatalf("client %s IPv6 reply = %q %v", tag, buf[:n], err)
	}
}

func TestNativeServerOpenVPNPushConfiguration(t *testing.T) {
	peer := interopPeer(t)
	pki := testkit.NewPKI(t)

	t.Run("typed_routes_dns_redirect", func(t *testing.T) {
		cfg := nativeServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
		cfg.Routes = []tunnel.Route{
			{Destination: netip.MustParsePrefix("10.20.0.0/16"), Metric: 11, HasMetric: true},
			{Destination: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("10.49.0.1"), Metric: 5, HasMetric: true},
			{Destination: netip.MustParsePrefix("fd55::/48"), Gateway: netip.MustParseAddr("fd00:49::1"), Metric: 7, HasMetric: true},
			{Destination: netip.MustParsePrefix("fd66::/48"), Metric: 13, HasMetric: true},
		}
		cfg.DNS = tunnel.DNSConfig{
			Domain:        "example.test",
			SearchDomains: []string{"corp.example"},
			Servers: []tunnel.DNSServer{{
				Addresses: []netip.AddrPort{
					netip.MustParseAddrPort("1.1.1.1:53"),
					netip.MustParseAddrPort("[2606:4700:4700::1111]:53"),
				},
			}},
		}
		cfg.RedirectIPv4, cfg.RedirectIPv6 = true, true
		port, serverApp := startNativeTestServer(t, "tcp", cfg)
		device := "tunpush1"
		profile := nativeProtectedProfile(pki, pki.Client, "tcp", port, device, "plain", nil, nil, "")
		proc := launchNativeClientProcess(t, peer, profile, device)
		raw := waitNativeConnected(t, proc, 8*time.Second)
		push := parseNativePushReply(t, raw)
		if push.topology != "subnet" || !push.ip4.IsValid() || !push.ip6.IsValid() || !push.hasPeer ||
			push.cipher != "AES-256-GCM" || push.gw4 != netip.MustParseAddr("10.49.0.1") ||
			push.gw6 != netip.MustParseAddr("fd00:49::1") {
			t.Fatalf("unexpected typed push assignment: %+v", push)
		}
		for _, want := range []string{
			"route 10.20.0.0 255.255.0.0 vpn_gateway 11",
			"route 192.0.2.0 255.255.255.0 10.49.0.1 5",
			"route-ipv6 fd55::/48 fd00:49::1 7",
			"route-ipv6 fd66::/48 fd00:49::1 13",
			"dhcp-option DNS 1.1.1.1",
			"dhcp-option DNS6 2606:4700:4700::1111",
			"dhcp-option DOMAIN example.test",
			"dhcp-option DOMAIN-SEARCH corp.example",
			"redirect-gateway def1 ipv6",
		} {
			if !bytes.Contains(raw, []byte(want)) {
				t.Fatalf("official client output missing pushed directive %q:\n%s", want, raw)
			}
		}
		if bytes.Contains(raw, []byte("route-ipv6 fd66::/48 vpn_gateway")) {
			t.Fatalf("official client received invalid IPv6 vpn_gateway token:\n%s", raw)
		}
		assertNoRouteDiagnostics(t, raw)
		configureLinkFromPush(t, device, push)
		checkBoundUDP4(t, device, push.ip4, push.gw4, serverApp, "typed-v4")
		checkBoundUDP6(t, device, push.ip6.Addr(), push.gw6, serverApp, "typed-v6")
		proc.stop(t)
	})

	t.Run("ipv6_implicit_gateway_metric_applied", func(t *testing.T) {
		cfg := nativeServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
		cfg.Routes = []tunnel.Route{
			{Destination: netip.MustParsePrefix("fd68::/48"), Metric: 17, HasMetric: true},
		}
		port, serverApp := startNativeTestServer(t, "tcp", cfg)
		device := "tunpush6"
		profile := nativeProtectedProfile(pki, pki.Client, "tcp", port, device, "plain", nil, nil, "")
		proc := launchNativeClientProcessWithExec(t, peer, profile, device, false)
		raw := waitNativeConnected(t, proc, 8*time.Second)
		push := parseNativePushReply(t, raw)
		if !push.ip6.IsValid() || push.gw6 != netip.MustParseAddr("fd00:49::1") {
			t.Fatalf("unexpected IPv6 implicit-route assignment: %+v", push)
		}
		if !bytes.Contains(raw, []byte("route-ipv6 fd68::/48 fd00:49::1 17")) ||
			bytes.Contains(raw, []byte("route-ipv6 fd68::/48 vpn_gateway")) {
			t.Fatalf("official client did not receive numeric implicit IPv6 gateway/metric:\n%s", raw)
		}
		assertNoRouteDiagnostics(t, raw)
		if !bytes.Contains(raw, []byte("add_route_ipv6(fd68::/48 -> fd00:49::1 metric 17) dev "+device)) {
			t.Fatalf("official client did not initialize implicit IPv6 route with numeric gateway/metric:\n%s", raw)
		}
		routeOut, err := exec.CommandContext(t.Context(), "ip", "-6", "route", "show", "dev", device).CombinedOutput()
		if err != nil {
			t.Fatalf("inspect isolated applied IPv6 route: %v: %s", err, routeOut)
		}
		routeLine := ""
		for _, line := range strings.Split(string(routeOut), "\n") {
			if strings.Contains(line, "fd68::/48") {
				routeLine = line
				break
			}
		}
		// OpenVPN intentionally omits a via gateway when installing a route on
		// a Linux TUN device; the initialized gateway above and applied route
		// metric below are both verified inside the isolated namespace.
		if routeLine == "" || !strings.Contains(routeLine, "metric 17") ||
			strings.Contains(routeLine, "unreachable") || strings.Contains(routeLine, "blackhole") {
			t.Fatalf("applied isolated IPv6 route = %q; full output:\n%s", routeLine, routeOut)
		}
		checkBoundUDP6(t, device, push.ip6.Addr(), push.gw6, serverApp, "implicit-v6-route")
		proc.stop(t)
	})

	t.Run("modern_dns_and_continuation", func(t *testing.T) {
		cfg := nativeServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
		for i := 0; i < 48; i++ {
			cfg.Routes = append(cfg.Routes, tunnel.Route{
				Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 20, byte(i), 0}), 24),
				Gateway:     netip.MustParseAddr("10.49.0.1"),
			})
		}
		for i := 0; i < 24; i++ {
			var raw [16]byte
			raw[0], raw[1], raw[7] = 0xfd, 0x55, byte(i+1)
			cfg.Routes = append(cfg.Routes, tunnel.Route{
				Destination: netip.PrefixFrom(netip.AddrFrom16(raw), 64),
				Gateway:     netip.MustParseAddr("fd00:49::1"),
			})
		}
		cfg.Routes = append(cfg.Routes, tunnel.Route{
			Destination: netip.MustParsePrefix("fd69::/48"), Metric: 19, HasMetric: true,
		})
		cfg.DNS = tunnel.DNSConfig{
			Domain:        "example.test",
			SearchDomains: []string{"corp.example"},
			Servers: []tunnel.DNSServer{
				{
					Index:          1,
					Addresses:      []netip.AddrPort{netip.MustParseAddrPort("10.49.0.53:853")},
					Transport:      tunnel.DNSDoT,
					DNSSEC:         tunnel.DNSSECRequired,
					ServerName:     "dot.example",
					ResolveDomains: []string{"corp.example"},
				},
				{
					Index:      3,
					Addresses:  []netip.AddrPort{netip.MustParseAddrPort("9.9.9.9:443")},
					Transport:  tunnel.DNSDoH,
					DNSSEC:     tunnel.DNSSECOptional,
					ServerName: "doh.example",
				},
			},
		}
		port, serverApp := startNativeTestServer(t, "tcp", cfg)
		device := "tunpush2"
		profile := nativeProtectedProfile(pki, pki.Client, "tcp", port, device, "plain", nil, nil, "")
		proc := launchNativeClientProcess(t, peer, profile, device)
		raw := waitNativeConnected(t, proc, 10*time.Second)
		push := parseNativePushReply(t, raw)
		if push.topology != "subnet" || !push.ip4.IsValid() || !push.ip6.IsValid() || !push.hasPeer {
			t.Fatalf("unexpected continued push assignment: %+v", push)
		}
		for _, want := range []string{
			"push-continuation 2", "push-continuation 1",
			"dns server 1 address 10.49.0.53:853",
			"dns server 1 transport DoT",
			"dns server 1 dnssec yes",
			"dns server 1 sni dot.example",
			"dns server 1 resolve-domains corp.example",
			"dns server 3 address 9.9.9.9:443",
			"dns server 3 transport DoH",
			"dns server 3 dnssec optional",
			"dns server 3 sni doh.example",
			"dns search-domains corp.example",
			"route 10.20.0.0 255.255.255.0 10.49.0.1",
			"route-ipv6 fd55:0:0:1::/64 fd00:49::1",
			"route-ipv6 fd69::/48 fd00:49::1 19",
		} {
			if !bytes.Contains(raw, []byte(want)) {
				t.Fatalf("official client output missing continued directive %q:\n%s", want, raw)
			}
		}
		if bytes.Contains(raw, []byte("route-ipv6 fd69::/48 vpn_gateway")) {
			t.Fatalf("official client received invalid continued IPv6 vpn_gateway token:\n%s", raw)
		}
		assertNoRouteDiagnostics(t, raw)
		configureLinkFromPush(t, device, push)
		checkBoundUDP4(t, device, push.ip4, push.gw4, serverApp, "continued-v4")
		checkBoundUDP6(t, device, push.ip6.Addr(), push.gw6, serverApp, "continued-v6")
		proc.stop(t)
	})
}

func assertNoRouteDiagnostics(t *testing.T, raw []byte) {
	t.Helper()
	for _, marker := range []string{
		"ROUTE6: cannot parse gateway spec",
		"route metric for network",
		"failed to parse/resolve route",
	} {
		if bytes.Contains(raw, []byte(marker)) {
			t.Fatalf("official client logged route diagnostic %q:\n%s", marker, raw)
		}
	}
}

func waitNativeSessions(t *testing.T, server *openserver.Server, description string, predicate func([]openserver.SessionSnapshot) bool) []openserver.SessionSnapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		sessions := server.Sessions()
		if predicate(sessions) {
			return sessions
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; sessions=%+v stats=%+v", description, sessions, server.Stats())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitNativeSessionSnapshot(t *testing.T, server *openserver.Server, description string, predicate func(openserver.SessionSnapshot) bool) openserver.SessionSnapshot {
	t.Helper()
	var found openserver.SessionSnapshot
	waitNativeSessions(t, server, description, func(sessions []openserver.SessionSnapshot) bool {
		for _, snapshot := range sessions {
			if predicate(snapshot) {
				found = snapshot
				return true
			}
		}
		return false
	})
	return found
}

func waitNativeFinalSnapshot(t *testing.T, finals <-chan openserver.SessionSnapshot, id uint64) openserver.SessionSnapshot {
	t.Helper()
	select {
	case snapshot := <-finals:
		if snapshot.ID != id {
			t.Fatalf("final snapshot for session %d arrived while waiting for %d", snapshot.ID, id)
		}
		return snapshot
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for final snapshot of session %d", id)
		return openserver.SessionSnapshot{}
	}
}

func TestNativeServerOpenVPNAccountingAndDisconnect(t *testing.T) {
	peer := interopPeer(t)
	pki := testkit.NewPKI(t)

	for index, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			finalSnapshots := make(chan openserver.SessionSnapshot, 8)
			cfg := nativeServerConfig(t, pki)
			cfg.Gateway = netip.MustParsePrefix("10.49.0.1/29")
			cfg.ClientIP = netip.Addr{}
			cfg.AuthMode = openserver.CertificateAndPassword
			cfg.DuplicatePolicy = openserver.DuplicateAllow
			cfg.MaxSessions = 4
			cfg.PingInterval = time.Second
			cfg.PingTimeout = 2 * time.Second
			cfg.RekeyInterval = -1
			cfg.Authenticate = func(ctx context.Context, req openserver.AuthRequest) (string, error) {
				if err := ctx.Err(); err != nil {
					return "", err
				}
				if string(req.Password) != "secret" {
					return "", errors.New("denied")
				}
				switch req.Username {
				case "alice", "bob":
					return "acct:" + req.Username, nil
				default:
					return "", errors.New("denied")
				}
			}
			cfg.OnSessionClosed = func(snapshot openserver.SessionSnapshot) {
				finalSnapshots <- snapshot
			}
			server, port, serverApp := startNativeTestServerFull(t, network, cfg)

			dir := t.TempDir()
			aliceCreds := filepath.Join(dir, "alice.txt")
			if err := os.WriteFile(aliceCreds, []byte("alice\nsecret\n"), 0600); err != nil {
				t.Fatal(err)
			}
			bobCreds := filepath.Join(dir, "bob.txt")
			if err := os.WriteFile(bobCreds, []byte("bob\nsecret\n"), 0600); err != nil {
				t.Fatal(err)
			}
			profile := func(device, creds string) string {
				return nativeAuthProfile(pki, pki, network, port, device, "1.3", "AES-256-GCM", creds, true) +
					"auth-nocache\nreneg-sec 3600\n"
			}
			devA1 := fmt.Sprintf("tunac%02d1", index)
			devA2 := fmt.Sprintf("tunac%02d2", index)
			devBob := fmt.Sprintf("tunac%02d3", index)
			procA1 := launchNativeClientProcess(t, peer, profile(devA1, aliceCreds), devA1,
				"--connect-retry-max", "1", "--connect-retry", "1", "1")
			procA2 := launchNativeClientProcess(t, peer, profile(devA2, aliceCreds), devA2,
				"--connect-retry-max", "1", "--connect-retry", "1", "1")
			procBob := launchNativeClientProcess(t, peer, profile(devBob, bobCreds), devBob,
				"--connect-retry-max", "1", "--connect-retry", "1", "1")
			pushA1 := parseNativePushReply(t, waitNativeConnected(t, procA1, 8*time.Second))
			pushA2 := parseNativePushReply(t, waitNativeConnected(t, procA2, 8*time.Second))
			pushBob := parseNativePushReply(t, waitNativeConnected(t, procBob, 8*time.Second))
			if !pushA1.hasPeer || !pushA2.hasPeer || !pushBob.hasPeer ||
				!pushA1.ip4.IsValid() || !pushA2.ip4.IsValid() || !pushBob.ip4.IsValid() {
				t.Fatalf("incomplete accounting push: a1=%+v a2=%+v bob=%+v", pushA1, pushA2, pushBob)
			}
			configureLinkFromPush(t, devA1, pushA1)
			configureLinkFromPush(t, devA2, pushA2)
			configureLinkFromPush(t, devBob, pushBob)

			sessions := waitNativeSessions(t, server, "three online accounting sessions", func(sessions []openserver.SessionSnapshot) bool {
				if len(sessions) != 3 {
					return false
				}
				for _, snapshot := range sessions {
					if !snapshot.Online {
						return false
					}
				}
				return true
			})
			var a1, a2, bob openserver.SessionSnapshot
			found := map[uint32]bool{}
			for _, snapshot := range sessions {
				if !snapshot.Online || snapshot.Network != network || snapshot.ConnectedAt.IsZero() ||
					!snapshot.EndedAt.IsZero() || snapshot.TerminalReason != "" ||
					snapshot.RXPackets != 0 || snapshot.RXBytes != 0 ||
					snapshot.TXPackets != 0 || snapshot.TXBytes != 0 ||
					snapshot.OutboundQueueDrops != 0 || snapshot.EarlyRekeyDrops != 0 ||
					snapshot.ForwardingWriteDrops != 0 || snapshot.ShutdownQueueDrops != 0 {
					t.Fatalf("initial official accounting snapshot = %+v", snapshot)
				}
				if found[snapshot.PeerID] || snapshot.ID == 0 || !snapshot.IPv4.IsValid() {
					t.Fatalf("invalid/duplicate official accounting identity: %+v", sessions)
				}
				found[snapshot.PeerID] = true
				switch snapshot.PeerID {
				case pushA1.peerID:
					a1 = snapshot
				case pushA2.peerID:
					a2 = snapshot
				case pushBob.peerID:
					bob = snapshot
				}
			}
			if a1.ID == 0 || a2.ID == 0 || bob.ID == 0 ||
				a1.ID == a2.ID || a1.ID == bob.ID || a2.ID == bob.ID ||
				a1.UserID != "acct:alice" || a2.UserID != "acct:alice" || bob.UserID != "acct:bob" ||
				a1.IPv4 == a2.IPv4 || a1.IPv4 == bob.IPv4 || a2.IPv4 == bob.IPv4 ||
				a1.IPv4 != pushA1.ip4 || a2.IPv4 != pushA2.ip4 || bob.IPv4 != pushBob.ip4 {
				t.Fatalf("official session identity mismatch: a1=%+v a2=%+v bob=%+v", a1, a2, bob)
			}

			const tagA1 = "acct-a1"
			checkBoundUDP4(t, devA1, pushA1.ip4, pushA1.gw4, serverApp, tagA1)
			a1Live := waitNativeSessionSnapshot(t, server, "official alice1 accounting", func(snapshot openserver.SessionSnapshot) bool {
				return snapshot.ID == a1.ID && snapshot.RXPackets == 1 &&
					snapshot.RXBytes == uint64(28+len(tagA1)) &&
					snapshot.TXPackets == 1 && snapshot.TXBytes == uint64(28+len("ok4:"+tagA1))
			})
			assertUnchanged := func(want openserver.SessionSnapshot) {
				t.Helper()
				got := waitNativeSessionSnapshot(t, server, "unrelated online session", func(s openserver.SessionSnapshot) bool {
					return s.ID == want.ID && s.Online
				})
				// Linux can send ICMPv6 router solicitations on each newly
				// configured TUN. These IPv4-only sessions reject them as
				// unowned sources. Only that drop counter may increase.
				if got.SourceOwnershipDrops < want.SourceOwnershipDrops {
					t.Fatalf("source ownership drops decreased: before=%+v after=%+v", want, got)
				}
				want.SourceOwnershipDrops = got.SourceOwnershipDrops
				if got != want {
					t.Fatalf("unrelated session changed: before=%+v after=%+v", want, got)
				}
			}
			assertUnchanged(a2)
			assertUnchanged(bob)
			if !server.DisconnectSession(a1.ID) || server.DisconnectSession(a1.ID) {
				t.Fatal("targeted DisconnectSession acceptance was not exactly once")
			}
			a1Final := waitNativeFinalSnapshot(t, finalSnapshots, a1.ID)
			if a1Final.Online || a1Final.EndedAt.IsZero() || a1Final.TerminalReason != "disconnected" ||
				a1Final.UserID != "acct:alice" || a1Final.PeerID != pushA1.peerID ||
				a1Final.IPv4 != a1Live.IPv4 || !a1Final.ConnectedAt.Equal(a1Live.ConnectedAt) ||
				a1Final.RXPackets != a1Live.RXPackets || a1Final.RXBytes != a1Live.RXBytes ||
				a1Final.TXPackets != a1Live.TXPackets || a1Final.TXBytes != a1Live.TXBytes ||
				a1Final.InvalidPayloadDrops < a1Live.InvalidPayloadDrops ||
				a1Final.SourceOwnershipDrops < a1Live.SourceOwnershipDrops ||
				a1Final.AuthenticationDrops < a1Live.AuthenticationDrops ||
				a1Final.OutboundQueueDrops < a1Live.OutboundQueueDrops ||
				a1Final.EarlyRekeyDrops < a1Live.EarlyRekeyDrops ||
				a1Final.ForwardingWriteDrops < a1Live.ForwardingWriteDrops ||
				a1Final.ShutdownQueueDrops < a1Live.ShutdownQueueDrops {
				t.Fatalf("official alice1 final snapshot = %+v (live=%+v)", a1Final, a1Live)
			}
			procA1.stop(t)
			waitNativeSessions(t, server, "alice1 session removal", func(sessions []openserver.SessionSnapshot) bool {
				return len(sessions) == 2
			})
			assertUnchanged(a2)
			assertUnchanged(bob)

			const tagA2 = "acct-a2-after-a1"
			checkBoundUDP4(t, devA2, pushA2.ip4, pushA2.gw4, serverApp, tagA2)
			a2Live := waitNativeSessionSnapshot(t, server, "official alice2 accounting", func(snapshot openserver.SessionSnapshot) bool {
				return snapshot.ID == a2.ID && snapshot.Online && snapshot.RXPackets == 1 &&
					snapshot.RXBytes == uint64(28+len(tagA2)) &&
					snapshot.TXPackets == 1 && snapshot.TXBytes == uint64(28+len("ok4:"+tagA2))
			})
			const tagBob1 = "acct-bob-after-a1"
			checkBoundUDP4(t, devBob, pushBob.ip4, pushBob.gw4, serverApp, tagBob1)
			bobLive := waitNativeSessionSnapshot(t, server, "official bob accounting after alice1 disconnect", func(snapshot openserver.SessionSnapshot) bool {
				return snapshot.ID == bob.ID && snapshot.Online && snapshot.RXPackets == 1 &&
					snapshot.RXBytes == uint64(28+len(tagBob1)) &&
					snapshot.TXPackets == 1 && snapshot.TXBytes == uint64(28+len("ok4:"+tagBob1))
			})

			if got := server.DisconnectUser(""); got != 0 {
				t.Fatalf("DisconnectUser(empty) = %d, want 0", got)
			}
			if got := server.DisconnectUser("acct:alice"); got != 1 {
				t.Fatalf("DisconnectUser(acct:alice) = %d, want 1", got)
			}
			if got := server.DisconnectUser("acct:alice"); got != 0 {
				t.Fatalf("repeated DisconnectUser(acct:alice) = %d, want 0", got)
			}
			a2Final := waitNativeFinalSnapshot(t, finalSnapshots, a2.ID)
			if a2Final.Online || a2Final.EndedAt.IsZero() || a2Final.TerminalReason != "disconnected" ||
				a2Final.UserID != "acct:alice" || a2Final.PeerID != pushA2.peerID ||
				a2Final.RXPackets != a2Live.RXPackets || a2Final.RXBytes != a2Live.RXBytes ||
				a2Final.TXPackets != a2Live.TXPackets || a2Final.TXBytes != a2Live.TXBytes ||
				a2Final.InvalidPayloadDrops < a2Live.InvalidPayloadDrops ||
				a2Final.SourceOwnershipDrops < a2Live.SourceOwnershipDrops ||
				a2Final.AuthenticationDrops < a2Live.AuthenticationDrops {
				t.Fatalf("official alice2 final snapshot = %+v (live=%+v)", a2Final, a2Live)
			}
			procA2.stop(t)
			waitNativeSessions(t, server, "alice2 session removal", func(sessions []openserver.SessionSnapshot) bool {
				return len(sessions) == 1
			})
			assertUnchanged(bobLive)

			const tagBob2 = "acct-bob-after-user-disconnect"
			checkBoundUDP4(t, devBob, pushBob.ip4, pushBob.gw4, serverApp, tagBob2)
			bobSecond := waitNativeSessionSnapshot(t, server, "official bob accounting after alice user disconnect", func(snapshot openserver.SessionSnapshot) bool {
				return snapshot.ID == bob.ID && snapshot.Online && snapshot.RXPackets == 2 &&
					snapshot.RXBytes == uint64(28+len(tagBob1)+28+len(tagBob2)) &&
					snapshot.TXPackets == 2 &&
					snapshot.TXBytes == uint64(28+len("ok4:"+tagBob1)+28+len("ok4:"+tagBob2))
			})
			if bobSecond.UserID != "acct:bob" || bobSecond.PeerID != pushBob.peerID ||
				bobSecond.ID != bob.ID || bobSecond.IPv4 != bobLive.IPv4 {
				t.Fatalf("bob identity changed across alice revocation: before=%+v after=%+v", bobLive, bobSecond)
			}
			if !server.DisconnectSession(bob.ID) {
				t.Fatal("bob DisconnectSession rejected")
			}
			bobFinal := waitNativeFinalSnapshot(t, finalSnapshots, bob.ID)
			if bobFinal.Online || bobFinal.EndedAt.IsZero() || bobFinal.TerminalReason != "disconnected" ||
				bobFinal.UserID != "acct:bob" || bobFinal.PeerID != pushBob.peerID ||
				bobFinal.RXPackets != bobSecond.RXPackets || bobFinal.RXBytes != bobSecond.RXBytes ||
				bobFinal.TXPackets != bobSecond.TXPackets || bobFinal.TXBytes != bobSecond.TXBytes ||
				bobFinal.InvalidPayloadDrops < bobSecond.InvalidPayloadDrops ||
				bobFinal.SourceOwnershipDrops < bobSecond.SourceOwnershipDrops ||
				bobFinal.AuthenticationDrops < bobSecond.AuthenticationDrops {
				t.Fatalf("official bob final snapshot = %+v (live=%+v)", bobFinal, bobSecond)
			}
			procBob.stop(t)
			waitNativeSessions(t, server, "all official accounting sessions removed", func(sessions []openserver.SessionSnapshot) bool {
				return len(sessions) == 0
			})
			select {
			case extra := <-finalSnapshots:
				t.Fatalf("duplicate final snapshot after official accounting test: %+v", extra)
			default:
			}
			if stats := server.Stats(); stats.SessionCallbackFailures != 0 {
				t.Fatalf("official accounting callback failures = %d", stats.SessionCallbackFailures)
			}
		})
	}
}

func TestNativeServerOpenVPNMultiClientPoolAndRekey(t *testing.T) {
	peer := interopPeer(t)
	pki := testkit.NewPKI(t)
	secondLeaf := pki.IssueClient(t, 91, nil)
	thirdLeaf := pki.IssueClient(t, 92, nil)
	staticKey, _, _ := generateInteropControlKeys(t, peer)

	t.Run("multi_client_dynamic_pool_dual_stack_and_reuse", func(t *testing.T) {
		cfg := nativeServerConfig(t, pki)
		cfg.Gateway = netip.MustParsePrefix("10.49.0.1/29")
		cfg.ClientIP = netip.Addr{}
		cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
		cfg.Topology = tunnel.TopologySubnet
		cfg.MaxSessions = 2
		cfg.PingInterval = time.Second
		cfg.PingTimeout = 2 * time.Second
		port, serverApp := startNativeTestServer(t, "tcp", cfg)

		dev1, dev2, dev3 := "tunmc01", "tunmc02", "tunmc03"
		p1 := nativeProtectedProfile(pki, pki.Client, "tcp", port, dev1, "plain", nil, nil, "")
		p2 := nativeProtectedProfile(pki, secondLeaf, "tcp", port, dev2, "plain", nil, nil, "")
		proc1 := launchNativeClientProcess(t, peer, p1, dev1)
		proc2 := launchNativeClientProcess(t, peer, p2, dev2)

		push1 := parseNativePushReply(t, waitNativeConnected(t, proc1, 8*time.Second))
		push2 := parseNativePushReply(t, waitNativeConnected(t, proc2, 8*time.Second))
		if push1.topology != "subnet" || push2.topology != "subnet" ||
			!push1.ip4.IsValid() || !push2.ip4.IsValid() || push1.ip4 == push2.ip4 ||
			!push1.ip6.IsValid() || !push2.ip6.IsValid() || push1.ip6.Addr() == push2.ip6.Addr() ||
			!push1.hasPeer || !push2.hasPeer || push1.peerID == push2.peerID {
			t.Fatalf("dual-stack push verification failed: push1=%+v push2=%+v", push1, push2)
		}
		configureLinkFromPush(t, dev1, push1)
		configureLinkFromPush(t, dev2, push2)

		checkBoundUDP4(t, dev1, push1.ip4, push1.gw4, serverApp, "mc1-v4")
		checkBoundUDP6(t, dev1, push1.ip6.Addr(), push1.gw6, serverApp, "mc1-v6")
		checkBoundUDP4(t, dev2, push2.ip4, push2.gw4, serverApp, "mc2-v4")
		checkBoundUDP6(t, dev2, push2.ip6.Addr(), push2.gw6, serverApp, "mc2-v6")

		// Disconnect client 1; client 2 stays healthy on both IPv4 and IPv6,
		// and client 3 safely reuses client 1's released IPv4/IPv6 lease.
		proc1.stop(t)
		checkBoundUDP4(t, dev2, push2.ip4, push2.gw4, serverApp, "mc2-v4-after-1")
		checkBoundUDP6(t, dev2, push2.ip6.Addr(), push2.gw6, serverApp, "mc2-v6-after-1")

		p3 := nativeProtectedProfile(pki, thirdLeaf, "tcp", port, dev3, "plain", nil, nil, "")
		proc3 := launchNativeClientProcess(t, peer, p3, dev3)
		push3 := parseNativePushReply(t, waitNativeConnected(t, proc3, 8*time.Second))
		if push3.ip4 != push1.ip4 || push3.ip6.Addr() != push1.ip6.Addr() {
			t.Fatalf("disconnected lease was not reused: push3=%+v want ip4=%v ip6=%v", push3, push1.ip4, push1.ip6.Addr())
		}
		configureLinkFromPush(t, dev3, push3)
		checkBoundUDP4(t, dev3, push3.ip4, push3.gw4, serverApp, "mc3-v4-reused")
		checkBoundUDP6(t, dev3, push3.ip6.Addr(), push3.gw6, serverApp, "mc3-v6-reused")
		proc3.stop(t)
		proc2.stop(t)
	})

	t.Run("ipv6_only_dynamic_pool", func(t *testing.T) {
		cfg := nativeServerConfig(t, pki)
		cfg.Gateway = netip.Prefix{}
		cfg.ClientIP = netip.Addr{}
		cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
		cfg.Topology = tunnel.TopologySubnet
		port, serverApp := startNativeTestServer(t, "udp", cfg)

		dev := "tunv6only"
		profile := nativeProtectedProfile(pki, pki.Client, "udp", port, dev, "plain", nil, nil, "")
		proc := launchNativeClientProcess(t, peer, profile, dev)
		push := parseNativePushReply(t, waitNativeConnected(t, proc, 8*time.Second))
		if push.ip4.IsValid() || !push.ip6.IsValid() || push.gw6 != netip.MustParseAddr("fd00:49::1") {
			t.Fatalf("unexpected IPv6-only push: %+v", push)
		}
		configureLinkFromPush(t, dev, push)
		checkBoundUDP6(t, dev, push.ip6.Addr(), push.gw6, serverApp, "ipv6-only-payload")
		proc.stop(t)
	})

	for _, tc := range []struct {
		name     string
		topology tunnel.Topology
		wantTopo string
		dev      string
	}{
		{"topology_net30", tunnel.TopologyNet30, "net30", "tunnet30"},
		{"topology_p2p", tunnel.TopologyP2P, "p2p", "tunp2p"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := nativeServerConfig(t, pki)
			cfg.ClientIP = netip.Addr{}
			cfg.Topology = tc.topology
			port, serverApp := startNativeTestServer(t, "udp", cfg)

			profile := nativeProtectedProfile(pki, pki.Client, "udp", port, tc.dev, "plain", nil, nil, "")
			proc := launchNativeClientProcess(t, peer, profile, tc.dev)
			push := parseNativePushReply(t, waitNativeConnected(t, proc, 8*time.Second))
			if push.topology != tc.wantTopo || !push.ip4.IsValid() || !push.peer4.IsValid() || !push.gw4.IsValid() {
				t.Fatalf("unexpected %s push: %+v", tc.name, push)
			}
			configureLinkFromPush(t, tc.dev, push)
			checkBoundUDP4(t, tc.dev, push.ip4, push.gw4, serverApp, "topo-"+tc.name)
			proc.stop(t)
		})
	}

	t.Run("official_client_rekey", func(t *testing.T) {
		cases := []struct {
			name          string
			network       string
			mode          string
			ctrl          openserver.ControlProtection
			cookie        openserver.CookiePolicy
			rekeyInterval time.Duration
			clientExtra   string
		}{
			{
				name:          "udp_peer_initiated",
				network:       "udp",
				mode:          "plain",
				rekeyInterval: -1,
				clientExtra:   "reneg-sec 2",
			},
			{
				name:          "tcp_peer_initiated",
				network:       "tcp",
				mode:          "plain",
				rekeyInterval: -1,
				clientExtra:   "reneg-sec 2",
			},
			{
				name:          "udp_server_initiated_tls_crypt",
				network:       "udp",
				mode:          "tls-crypt",
				ctrl:          openserver.ControlProtection{Mode: openserver.ControlTLSCrypt, Key: staticKey},
				cookie:        openserver.CookieForced,
				rekeyInterval: 2 * time.Second,
				clientExtra:   "reneg-sec 3600",
			},
		}
		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := nativeServerConfig(t, pki)
				cfg.Control = tc.ctrl
				cfg.CookiePolicy = tc.cookie
				cfg.RekeyInterval = tc.rekeyInterval
				finals := make(chan openserver.SessionSnapshot, 2)
				cfg.OnSessionClosed = func(s openserver.SessionSnapshot) { finals <- s }
				server, port, serverApp := startNativeTestServerFull(t, tc.network, cfg)
				device := fmt.Sprintf("tunrk%02d", i)
				profile := nativeProtectedProfile(pki, pki.Client, tc.network, port, device, tc.mode, staticKey, nil, tc.clientExtra)
				proc := launchNativeClientProcess(t, peer, profile, device)
				initialLog := waitNativeConnected(t, proc, 8*time.Second)
				push := parseNativePushReply(t, initialLog)
				if !push.ip4.IsValid() || !push.gw4.IsValid() || !push.hasPeer {
					t.Fatalf("incomplete push for rekey: %+v", push)
				}
				configureLinkFromPush(t, device, push)
				before, after := "before-rekey-"+tc.name, "after-rekey-"+tc.name
				checkBoundUDP4(t, device, push.ip4, push.gw4, serverApp, before)
				initial := waitNativeSessionSnapshot(t, server, "before rekey", func(s openserver.SessionSnapshot) bool {
					return s.Online && s.PeerID == push.peerID && s.IPv4 == push.ip4 &&
						s.RXPackets == 1 && s.RXBytes == uint64(28+len(before)) &&
						s.TXPackets == 1 && s.TXBytes == uint64(28+len("ok4:"+before))
				})

				// Require actual second data-channel cipher installation on the
				// SAME session (strictly 1 Initialization Sequence Completed and
				// zero reconnect/SIGUSR1 markers).
				rekeyDeadline := time.Now().Add(10 * time.Second)
				rekeyed := false
				for time.Now().Before(rekeyDeadline) {
					raw, err := os.ReadFile(proc.logPath)
					if err != nil {
						t.Fatal(err)
					}
					dataKeyPromotions := max(
						bytes.Count(raw, []byte("Data Channel: cipher")),
						min(bytes.Count(raw, []byte("Outgoing Data Channel:")), bytes.Count(raw, []byte("Incoming Data Channel:"))),
					)
					if dataKeyPromotions >= 2 {
						if initCount := bytes.Count(raw, []byte("Initialization Sequence Completed")); initCount != 1 {
							t.Fatalf("rekey reconnected instead of soft-resetting (Initialization Sequence Completed=%d):\n%s", initCount, raw)
						}
						if bytes.Contains(raw, []byte("SIGUSR1")) || bytes.Contains(raw, []byte("Restart pause")) {
							t.Fatalf("rekey triggered client restart instead of in-session key promotion:\n%s", raw)
						}
						rekeyed = true
						break
					}
					time.Sleep(50 * time.Millisecond)
				}
				if !rekeyed {
					raw, _ := os.ReadFile(proc.logPath)
					t.Fatalf("official client did not complete in-session data-channel rekey:\n%s", raw)
				}
				checkBoundUDP4(t, device, push.ip4, push.gw4, serverApp, after)
				live := waitNativeSessionSnapshot(t, server, "after rekey", func(s openserver.SessionSnapshot) bool {
					return s.Online && s.ID == initial.ID && s.PeerID == initial.PeerID &&
						s.UserID == initial.UserID && s.ConnectedAt.Equal(initial.ConnectedAt) && s.IPv4 == initial.IPv4 &&
						s.RXPackets == 2 && s.RXBytes == initial.RXBytes+uint64(28+len(after)) &&
						s.TXPackets == 2 && s.TXBytes == initial.TXBytes+uint64(28+len("ok4:"+after))
				})
				if !server.DisconnectSession(live.ID) || server.DisconnectSession(live.ID) {
					t.Fatal("expected exactly one accepted disconnect after rekey")
				}
				final := waitNativeFinalSnapshot(t, finals, live.ID)
				if final.Online || final.EndedAt.IsZero() || final.TerminalReason != "disconnected" ||
					final.UserID != live.UserID || final.PeerID != live.PeerID || final.IPv4 != live.IPv4 ||
					final.RXPackets != live.RXPackets || final.RXBytes != live.RXBytes ||
					final.TXPackets != live.TXPackets || final.TXBytes != live.TXBytes {
					t.Fatalf("rekey disconnect accounting: live=%+v final=%+v", live, final)
				}
				proc.stop(t)
				waitNativeSessions(t, server, "rekey session removal", func(s []openserver.SessionSnapshot) bool {
					return len(s) == 0
				})
			})
		}
	})

	t.Run("official_client_rekey_identity_mismatch", func(t *testing.T) {
		cfg := nativeServerConfig(t, pki)
		cfg.AuthMode = openserver.CertificateAndPassword
		cfg.RekeyInterval = 2 * time.Second
		var authCalls atomic.Int32
		cfg.Authenticate = func(ctx context.Context, req openserver.AuthRequest) (string, error) {
			if req.Username != "alice" || string(req.Password) != "secret" {
				return "", errors.New("denied")
			}
			if authCalls.Add(1) == 1 {
				return "acct-orig", nil
			}
			return "acct-changed", nil
		}
		port, serverApp := startNativeTestServer(t, "tcp", cfg)
		creds := filepath.Join(t.TempDir(), "rekey-creds.txt")
		if err := os.WriteFile(creds, []byte("alice\nsecret\n"), 0600); err != nil {
			t.Fatal(err)
		}
		device := "tunrkmis"
		profile := nativeAuthProfile(pki, pki, "tcp", port, device, "1.3", "AES-256-GCM", creds, true) +
			"auth-nocache\nreneg-sec 3600\n"
		proc := launchNativeClientProcess(t, peer, profile, device, "--connect-retry-max", "1")
		push := parseNativePushReply(t, waitNativeConnected(t, proc, 8*time.Second))
		configureLinkFromPush(t, device, push)
		checkBoundUDP4(t, device, push.ip4, push.gw4, serverApp, "before-rekey-mismatch")

		deadline := time.Now().Add(8 * time.Second)
		gotAuthFailed := false
		for time.Now().Before(deadline) {
			raw, err := os.ReadFile(proc.logPath)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(raw, []byte("AUTH: Received control message: AUTH_FAILED")) {
				gotAuthFailed = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !gotAuthFailed {
			raw, _ := os.ReadFile(proc.logPath)
			t.Fatalf("rekey identity mismatch did not deliver AUTH_FAILED:\n%s", raw)
		}
		// OpenVPN must tear down the session promptly after AUTH_FAILED on rekey
		// (server-side zero key promotion is also verified in Go package tests).
		select {
		case <-proc.exited:
		case <-time.After(3 * time.Second):
			raw, _ := os.ReadFile(proc.logPath)
			t.Fatalf("rekey identity mismatch client did not exit after AUTH_FAILED:\n%s", raw)
		}
		proc.stop(t)
	})
}
