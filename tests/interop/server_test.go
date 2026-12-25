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
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	openserver "github.com/hamedsanaei/openvpn-go/server"
	"github.com/hamedsanaei/openvpn-go/transport"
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
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { server.Close() })
	serverDevice, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() { serverDevice.Close() })
	t.Cleanup(func() { serverApp.Close() })
	serverCtx, serverCancel := context.WithCancel(t.Context())
	defer serverCancel()
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Start(serverCtx, serverDevice) }()

	profile := nativeClientProfile(pki, pki, network, port, device, tlsVersion, cipher)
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
	clientSocket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("10.49.0.2"), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer clientSocket.Close()
	payload := []byte("official client to Go server " + network + " TLS" + tlsVersion + " " + cipher)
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
	stop()
	serverCancel()
	select {
	case err := <-serverDone:
		if err == nil {
			t.Fatal("Go server returned nil after shutdown")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Go server did not shut down")
	}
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
					t.Fatal(err)
				}
			}
			t.Cleanup(func() { server.Close() })
			serverDevice, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
			t.Cleanup(func() { serverDevice.Close() })
			t.Cleanup(func() { serverApp.Close() })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			serverDone := make(chan error, 1)
			go func() { serverDone <- server.Start(ctx, serverDevice) }()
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
			case err := <-serverDone:
				t.Fatalf("server terminated while rejecting untrusted client: %v", err)
			default:
			}
			cancel()
			select {
			case err := <-serverDone:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("server shutdown = %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server did not cancel")
			}
		})
	}
}
