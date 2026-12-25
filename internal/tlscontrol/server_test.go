package tlscontrol

import (
	"bufio"
	"bytes"
	"context"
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

func serverKeyRequestFrame(t *testing.T, fields []string) []byte {
	t.Helper()
	frame := make([]byte, serverKeyHeaderSize)
	frame[4] = keyMethod
	for _, value := range fields {
		if value == "" {
			frame = binary.BigEndian.AppendUint16(frame, 0)
			continue
		}
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(value)+1))
		frame = append(frame, value...)
		frame = append(frame, 0)
	}
	return frame
}

func TestServerKeyMethodCredentialsAndBounds(t *testing.T) {
	options := "V4,dev-type tun,key-method 2"
	peer := "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM\n"
	valid := serverKeyRequestFrame(t, []string{options, "alice", "secret-pass", peer})
	request, err := readServerKeyRequest(t.Context(), bufio.NewReader(bytes.NewReader(valid)))
	if err != nil || request.cipher != crypt.AES256GCM || request.username != "alice" ||
		string(request.password) != "secret-pass" {
		t.Fatalf("credentials parse = %+v, %v", request, err)
	}
	password := request.password
	request.clear()
	if len(password) == 0 || password[0] != 0 {
		t.Fatal("password buffer was not cleared")
	}
	absent := serverKeyRequestFrame(t, []string{options, "", "", peer})
	request, err = readServerKeyRequest(t.Context(), bufio.NewReader(bytes.NewReader(absent)))
	if err != nil || request.username != "" || len(request.password) != 0 {
		t.Fatalf("absent credentials parse = %+v, %v", request, err)
	}
	// Embedded NUL, missing terminator, invalid UTF-8 and oversized fields fail.
	embedded := serverKeyRequestFrame(t, []string{options, "al", "x", peer})
	embedded[len(embedded)-len(peer)-len("x")-1-4] = 0
	for _, malformed := range [][]byte{
		embedded,
		valid[:len(valid)-1],
		serverKeyRequestFrame(t, []string{options, "inv\xff", "pass", peer}),
		serverKeyRequestFrame(t, []string{options, string(bytes.Repeat([]byte{'a'}, maxKeyString)), "pass", peer}),
	} {
		if _, err := readServerKeyRequest(t.Context(), bufio.NewReader(bytes.NewReader(malformed))); err == nil {
			t.Fatal("malformed credentials accepted")
		}
	}
}

func TestServerAuthenticatorCancellationRedactionAndPanic(t *testing.T) {
	request := ServerAuthRequest{Username: "alice", Password: []byte("secret-pass")}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var canceledCalls int
	if _, err := callServerAuthenticator(ctx, func(context.Context, ServerAuthRequest) (string, error) {
		canceledCalls++
		return "late-user", nil
	}, request); !errors.Is(err, context.Canceled) || canceledCalls != 0 {
		t.Fatalf("canceled callback result = %v calls=%d", err, canceledCalls)
	}
	if _, err := callServerAuthenticator(t.Context(), func(context.Context, ServerAuthRequest) (string, error) {
		return "", context.Canceled
	}, request); !errors.Is(err, context.Canceled) {
		t.Fatalf("explicit canceled result = %v", err)
	}
	if _, err := callServerAuthenticator(t.Context(), func(context.Context, ServerAuthRequest) (string, error) {
		return "", context.DeadlineExceeded
	}, request); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("explicit deadline result = %v", err)
	}
	for _, tc := range []struct {
		mode ServerAuthMode
		req  serverKeyRequest
		want error
	}{
		{ServerPasswordOnly, serverKeyRequest{}, ErrAuth},
		{ServerPasswordOnly, serverKeyRequest{username: "alice"}, ErrAuth},
		{ServerCertAndPassword, serverKeyRequest{username: "alice"}, ErrAuth},
		{ServerCertOnly, serverKeyRequest{username: "alice"}, ErrNegotiation},
		{ServerCertOnly, serverKeyRequest{password: []byte("x")}, ErrNegotiation},
	} {
		calls := 0
		opts := ServerOptions{AuthMode: tc.mode, Authenticate: func(context.Context, ServerAuthRequest) (string, error) {
			calls++
			return "id", nil
		}}
		if _, err := authorizeServerRequest(t.Context(), nil, opts, tc.req); !errors.Is(err, tc.want) || calls != 0 {
			t.Fatalf("mode=%d request=%+v error=%v calls=%d", tc.mode, tc.req, err, calls)
		}
	}
	if _, err := callServerAuthenticator(t.Context(), func(context.Context, ServerAuthRequest) (string, error) {
		return "", errors.New("backend secret detail")
	}, request); !errors.Is(err, ErrAuth) {
		t.Fatalf("callback error = %v", err)
	}
	if _, err := callServerAuthenticator(t.Context(), func(context.Context, ServerAuthRequest) (string, error) {
		panic("synthetic panic secret")
	}, request); !errors.Is(err, ErrAuth) {
		t.Fatalf("callback panic = %v", err)
	}
	for _, id := range []string{"", "   ", "bad\nid", string(bytes.Repeat([]byte{'a'}, 129))} {
		if validUserID(id) {
			t.Fatalf("invalid user ID accepted: %q", id)
		}
	}
}

func TestServerTLSConfigKeyUsagePurposeAndOptionalPolicy(t *testing.T) {
	pki := testkit.NewPKI(t)
	root := parseTestCertificate(t, pki.CA)
	missingKU := pki.IssueClient(t, 20, func(c *x509.Certificate) { c.KeyUsage = 0 })
	keyEncOnly := pki.IssueClient(t, 21, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment })
	missingEKU := pki.IssueClient(t, 22, func(c *x509.Certificate) { c.ExtKeyUsage = nil })
	roots := x509.NewCertPool()
	roots.AddCert(root)
	cert, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	stateFor := func(identity testkit.Identity) tls.ConnectionState {
		leaf := parseTestCertificate(t, identity.Certificate)
		return tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{leaf},
			VerifiedChains:   [][]*x509.Certificate{{leaf, root}},
		}
	}
	defaultCfg, err := NewServerTLSConfig(ServerTLSConfigParams{
		Certificate: cert, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	strictCfg, err := NewServerTLSConfig(ServerTLSConfigParams{
		Certificate: cert, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		RequireClientPurpose: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		cfg      *tls.Config
		identity testkit.Identity
		wantErr  bool
	}{
		{"default_missing_ku_compatible", defaultCfg, missingKU, false},
		{"default_key_encipherment_only_rejected", defaultCfg, keyEncOnly, true},
		{"default_missing_eku_compatible", defaultCfg, missingEKU, false},
		{"default_explicit_client_ok", defaultCfg, pki.Client, false},
		{"strict_missing_ku_rejected", strictCfg, missingKU, true},
		{"strict_missing_eku_rejected", strictCfg, missingEKU, true},
		{"strict_explicit_client_ok", strictCfg, pki.Client, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.VerifyConnection(stateFor(tc.identity))
			if (err != nil) != tc.wantErr {
				t.Fatalf("VerifyConnection = %v, want error %t", err, tc.wantErr)
			}
		})
	}
	optional, err := NewServerTLSConfig(ServerTLSConfigParams{
		Certificate: cert, ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := optional.VerifyConnection(tls.ConnectionState{}); err != nil {
		t.Fatalf("optional absent certificate rejected without extra policy: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*ServerTLSConfigParams)
	}{
		{"optional_absent_pin_rejected", func(p *ServerTLSConfigParams) { p.ClientFingerprints = []string{testkit.Fingerprint(pki.Client)} }},
		{"optional_absent_crl_rejected", func(p *ServerTLSConfigParams) {
			p.ClientCRL = pki.RevocationList(t, time.Now(), 22)
		}},
		{"optional_absent_purpose_rejected", func(p *ServerTLSConfigParams) { p.RequireClientPurpose = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := ServerTLSConfigParams{Certificate: cert, ClientCAs: roots, ClientAuth: tls.VerifyClientCertIfGiven}
			tc.edit(&params)
			cfg, err := NewServerTLSConfig(params)
			if err != nil {
				t.Fatal(err)
			}
			if err := cfg.VerifyConnection(tls.ConnectionState{}); !errors.Is(err, ErrCertificate) {
				t.Fatalf("absent cert with extra policy = %v, want ErrCertificate", err)
			}
		})
	}
}

func TestServerTLSConfigSnapshotsPolicyInputs(t *testing.T) {
	pki := testkit.NewPKI(t)
	root := parseTestCertificate(t, pki.CA)
	roots := x509.NewCertPool()
	roots.AddCert(root)
	cert, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	state := func(identity testkit.Identity) tls.ConnectionState {
		leaf := parseTestCertificate(t, identity.Certificate)
		return tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{leaf},
			VerifiedChains:   [][]*x509.Certificate{{leaf, root}},
		}
	}
	otherLeaf := pki.IssueClient(t, 8, nil)

	// Pin snapshot is enforced independently of CRL/roots.
	pins := []string{testkit.Fingerprint(pki.Client)}
	pinCfg, err := NewServerTLSConfig(ServerTLSConfigParams{
		Certificate: cert, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientFingerprints: pins,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pinCfg.VerifyConnection(state(pki.Client)); err != nil {
		t.Fatalf("original allowed pin rejected: %v", err)
	}
	if err := pinCfg.VerifyConnection(state(otherLeaf)); !errors.Is(err, ErrCertificate) {
		t.Fatalf("original pin did not reject other leaf: %v", err)
	}
	pins[0] = "00:00"
	if err := pinCfg.VerifyConnection(state(pki.Client)); err != nil {
		t.Fatalf("mutated pin array affected snapshot: %v", err)
	}

	// CRL snapshot is enforced independently of pins.
	revoked := pki.IssueClient(t, 7, nil)
	crl := pki.RevocationList(t, time.Now(), 7)
	crlCfg, err := NewServerTLSConfig(ServerTLSConfigParams{
		Certificate: cert, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCRL: crl,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := crlCfg.VerifyConnection(state(pki.Client)); err != nil {
		t.Fatalf("non-revoked leaf rejected by CRL: %v", err)
	}
	if err := crlCfg.VerifyConnection(state(revoked)); !errors.Is(err, ErrCertificate) {
		t.Fatalf("revoked leaf was not rejected: %v", err)
	}
	for i := range crl {
		crl[i] = 0
	}
	if err := crlCfg.VerifyConnection(state(revoked)); !errors.Is(err, ErrCertificate) {
		t.Fatalf("mutated CRL bytes affected snapshot: %v", err)
	}
	if err := crlCfg.VerifyConnection(state(pki.Client)); err != nil {
		t.Fatalf("mutated CRL rejected allowed leaf: %v", err)
	}

	// The client root pool is cloned at construction.
	rootCfg, err := NewServerTLSConfig(ServerTLSConfigParams{
		Certificate: cert, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert,
	})
	if err != nil {
		t.Fatal(err)
	}
	other := testkit.NewPKI(t)
	roots.AddCert(parseTestCertificate(t, other.CA))
	otherClient := parseTestCertificate(t, other.Client.Certificate)
	if _, err := otherClient.Verify(x509.VerifyOptions{
		Roots: rootCfg.ClientCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err == nil {
		t.Fatal("caller root pool mutation affected cloned ServerTLSConfig trust")
	}
}

func parseTestCertificate(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
