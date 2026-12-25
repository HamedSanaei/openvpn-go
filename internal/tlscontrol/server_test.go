package tlscontrol

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestServerTLSConfigValidation(t *testing.T) {
	pki := testkit.NewPKI(t)
	cert, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	// Use an unrelated CA to ensure server trust is explicit client trust only.
	other := testkit.NewPKI(t)
	block, _ := pem.Decode(other.CA)
	if block == nil {
		t.Fatal("invalid test CA")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(ca)
	if cfg, err := ServerTLSConfig(cert, roots); err != nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert ||
		cfg.MinVersion != tls.VersionTLS12 || cfg.MaxVersion != tls.VersionTLS13 || !cfg.SessionTicketsDisabled {
		t.Fatalf("valid server TLS config = %+v, %v", cfg, err)
	}
	if _, err := ServerTLSConfig(tls.Certificate{}, roots); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	if _, err := ServerTLSConfig(cert, nil); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	if _, err := ServerTLSConfig(cert, x509.NewCertPool()); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mismatch := cert
	mismatch.PrivateKey = key
	if _, err := ServerTLSConfig(mismatch, roots); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	bad := cert
	bad.Certificate = append([][]byte{{1, 2}}, cert.Certificate...)
	if _, err := ServerTLSConfig(bad, roots); !errors.Is(err, ErrConfig) {
		t.Fatal(err)
	}
	// Closing over an empty trust pool is fine only after a certificate exists.
	goodRoots := x509.NewCertPool()
	goodBlock, _ := pem.Decode(pki.CA)
	if goodBlock == nil {
		t.Fatal("invalid test CA")
	}
	goodCA, err := x509.ParseCertificate(goodBlock.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	goodRoots.AddCert(goodCA)
	if _, err := ServerTLSConfig(cert, goodRoots); err != nil {
		t.Fatal(err)
	}
}

func TestServerKeyMethodSelectionAndBounds(t *testing.T) {
	good := []byte("IV_VER=2.6.23\nIV_PROTO=10\nIV_CIPHERS=AES-128-GCM:CHACHA20-POLY1305:AES-256-GCM\n")
	cipher, err := selectServerCipher(good)
	if err != nil || cipher != crypt.AES256GCM {
		t.Fatalf("selection = %q, %v", cipher, err)
	}
	for _, tc := range []struct {
		name string
		info string
	}{
		{"missing_proto", "IV_CIPHERS=AES-256-GCM"},
		{"missing_ciphers", "IV_PROTO=10"},
		{"duplicate_proto", "IV_PROTO=10\nIV_PROTO=10\nIV_CIPHERS=AES-256-GCM"},
		{"duplicate_ciphers", "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM\nIV_CIPHERS=AES-256-GCM"},
		{"no_data_v2", "IV_PROTO=8\nIV_CIPHERS=AES-256-GCM"},
		{"no_exporter", "IV_PROTO=2\nIV_CIPHERS=AES-256-GCM"},
		{"empty_intersection", "IV_PROTO=10\nIV_CIPHERS=AES-256-CBC"},
		{"empty_entry", "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM:"},
		{"bad_line", "IV_PROTO=10\nbroken\nIV_CIPHERS=AES-256-GCM"},
		{"bad_proto", "IV_PROTO=-1\nIV_CIPHERS=AES-256-GCM"},
		{"nul", "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM\x00"},
	} {
		if _, err := selectServerCipher([]byte(tc.info)); !errors.Is(err, ErrNegotiation) {
			t.Fatalf("%s accepted: %v", tc.name, err)
		}
	}

	opts := ServerOptions{
		Network: "tcp", TunnelMTU: 1500, PeerID: 0, PingInterval: 10 * time.Second, PingTimeout: 60 * time.Second,
		Gateway: netip.MustParseAddr("10.49.0.1"), ClientIP: netip.MustParseAddr("10.49.0.2"),
		Prefix: netip.MustParsePrefix("10.49.0.1/24"),
	}
	reply, err := buildServerPushReply(opts, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	message := bytes.TrimSuffix(reply, []byte{0})
	var push pushState
	push.allowed, _ = crypt.DataCiphers(nil)
	complete, err := push.add(message)
	if err != nil || !complete || push.Cipher != crypt.AES256GCM || push.Derivation != crypt.TLSExporter ||
		push.PeerID != 0 || push.PingInterval != 10*time.Second || push.PingTimeout != 60*time.Second ||
		push.Tunnel.Topology != "subnet" || push.Tunnel.IPv4.Addr() != opts.ClientIP ||
		push.Tunnel.GatewayIPv4 != opts.Gateway || push.Tunnel.MTU != 1500 {
		t.Fatalf("push reply not accepted by client parser: %+v, %v", push, err)
	}
}

func TestServerKeyMethodFieldEncoding(t *testing.T) {
	opts := ServerOptions{Network: "udp", TunnelMTU: 1500}
	var buf bytes.Buffer
	if err := writeServerKeyMethod(&buf, opts, crypt.AES256GCM); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(bytes.NewReader(buf.Bytes()))
	if err := readPeerKeyMethod(t.Context(), reader, "", nil); err != nil {
		t.Fatalf("client parser rejected server key method: %v", err)
	}
	if remaining, _ := reader.Peek(1); len(remaining) != 0 {
		t.Fatalf("key method left %d bytes", len(remaining))
	}
	// Client request has the 48-byte premaster plus two randoms, while the
	// server reply has only the two randoms.
	request := make([]byte, serverKeyHeaderSize)
	request[4] = keyMethod
	for _, value := range []string{"V4,dev-type tun,key-method 2", "", "", "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM\n"} {
		if value == "" {
			request = binary.BigEndian.AppendUint16(request, 0)
			continue
		}
		request = binary.BigEndian.AppendUint16(request, uint16(len(value)+1))
		request = append(request, value...)
		request = append(request, 0)
	}
	selected, err := readServerKeyMethod(t.Context(), bufio.NewReader(bytes.NewReader(request)))
	if err != nil || selected != crypt.AES256GCM {
		t.Fatalf("server read request = %q, %v", selected, err)
	}
	for _, malformed := range [][]byte{
		request[:len(request)-1],
		append(bytes.Clone(request[:serverKeyHeaderSize]), 0xff, 0xff),
		append(bytes.Clone(request[:serverKeyHeaderSize]), 0, 2, 0),
	} {
		if _, err := readServerKeyMethod(t.Context(), bufio.NewReader(bytes.NewReader(malformed))); err == nil {
			t.Fatal("malformed key method request was accepted")
		}
	}
}

func TestServerTLSConfigSnapshotsCallerCertificateBytes(t *testing.T) {
	pki := testkit.NewPKI(t)
	cert, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	block, _ := pem.Decode(pki.CA)
	if block == nil {
		t.Fatal("invalid test CA")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(ca)
	cfg, err := ServerTLSConfig(cert, roots)
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(cert.Certificate[0])
	cert.Certificate[0][0] ^= 0xff
	if !bytes.Equal(cfg.Certificates[0].Certificate[0], original) ||
		!bytes.Equal(cfg.Certificates[0].Leaf.Raw, original) {
		t.Fatal("server TLS configuration retained caller-backed certificate bytes")
	}
}
