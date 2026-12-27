package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func testPKI(t *testing.T) testkit.PKI { return testkit.NewPKI(t) }

func testServerConfig(t *testing.T, pki testkit.PKI) Config {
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
	return Config{
		Certificate: cert, ClientCAs: pool,
		Gateway:  netip.MustParsePrefix("10.49.0.1/24"),
		ClientIP: netip.MustParseAddr("10.49.0.2"),
	}
}

func testClientConfig(pki testkit.PKI, network string, port uint16) client.Config {
	return client.Config{
		Endpoints: []client.Endpoint{{
			Host: "127.0.0.1", Network: network + "4", Port: port, ServerName: testkit.TestServerName,
		}},
		TLS: &client.TLSConfig{
			CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey,
		},
		HandshakeTimeout:  5 * time.Second,
		DisableTimedRekey: true,
		Retry:             client.RetryPolicy{DisableReconnect: true},
	}
}

func ipv4Packet(source, destination string, payload []byte) []byte {
	packet := make([]byte, 20+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	packet[8] = 64
	copy(packet[12:16], netip.MustParseAddr(source).AsSlice())
	copy(packet[16:20], netip.MustParseAddr(destination).AsSlice())
	copy(packet[20:], payload)
	return packet
}

func TestBasicTCPAndUDPForwarding(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		for _, tlsVersion := range []string{"1.2", "1.3"} {
			for _, cipher := range []string{"AES-256-GCM", "AES-128-GCM", "AES-192-GCM", "CHACHA20-POLY1305"} {
				t.Run(network+"/TLS"+tlsVersion+"/"+cipher, func(t *testing.T) {
					testBasicForwarding(t, network, tlsVersion, cipher)
				})
			}
		}
	}
}

func testBasicForwarding(t *testing.T, network, tlsVersion, cipher string) {
	t.Helper()
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	if cipher == "AES-192-GCM" {
		cfg.DataCiphers = []string{cipher}
	}
	var server *Server
	var port uint16
	if network == "tcp" {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = uint16(listener.Addr().(*net.TCPAddr).Port)
		server, err = NewTCP(cfg, listener)
		if err != nil {
			t.Fatal(err)
		}
	} else {
		socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port = uint16(socket.LocalAddr().(*net.UDPAddr).Port)
		server, err = NewUDP(cfg, socket)
		if err != nil {
			t.Fatal(err)
		}
	}
	defer server.Close()
	serverDevice, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	defer serverDevice.Close()
	defer serverApp.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Start(ctx, serverDevice) }()

	clientCfg := testClientConfig(pki, network, port)
	clientCfg.DataCiphers = []string{cipher}
	if tlsVersion == "1.2" {
		clientCfg.TLS.MinVersion, clientCfg.TLS.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	} else {
		clientCfg.TLS.MinVersion, clientCfg.TLS.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
	}
	c, err := client.New(clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	info, ok := c.ControlInfo()
	wantVersion := uint16(tls.VersionTLS12)
	if tlsVersion == "1.3" {
		wantVersion = tls.VersionTLS13
	}
	if !ok || info.DataCipher != cipher || info.TLSVersion != wantVersion {
		t.Fatalf("negotiation = %+v", info)
	}
	clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	defer clientDevice.Close()
	defer clientApp.Close()
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(runCtx, clientDevice) }()

	outbound := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("client-to-server"))
	if err := clientApp.WritePacket(t.Context(), outbound); err != nil {
		t.Fatal(err)
	}
	readCtx, readCancel := context.WithTimeout(t.Context(), 3*time.Second)
	buf := make([]byte, 2048)
	n, err := serverApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[20:n]) != "client-to-server" {
		t.Fatalf("server app read = %d %q %v", n, buf[:max(n, 0)], err)
	}

	inbound := ipv4Packet("10.49.0.1", "10.49.0.2", []byte("server-to-client"))
	if err := serverApp.WritePacket(t.Context(), inbound); err != nil {
		t.Fatal(err)
	}
	readCtx, readCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = clientApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[20:n]) != "server-to-client" {
		t.Fatalf("client app read = %d %q %v", n, buf[:max(n, 0)], err)
	}
	cancel()
	if err := <-serverDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("server cancellation = %v", err)
	}
	_ = runDone
}
