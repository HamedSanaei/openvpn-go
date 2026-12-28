package tlscontrol

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestVerifiedTLSIdentityAndValidity(t *testing.T) {
	pki := testkit.NewPKI(t)
	identity, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		host string
		now  time.Time
		fail bool
	}{
		{"dns", testkit.TestServerName, time.Now(), false},
		{"ip", "127.0.0.1", time.Now(), false},
		{"wrong_dns", "other.example.test", time.Now(), true},
		{"expired", testkit.TestServerName, time.Now().Add(2 * time.Hour), true},
		{"not_yet_valid", testkit.TestServerName, time.Now().Add(-2 * time.Hour), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config, err := ClientConfig(pki.CA, pki.Client.Certificate, pki.Client.PrivateKey, false, false)
			if err != nil {
				t.Fatal(err)
			}
			config.ServerName = tc.host
			config.Time = func() time.Time { return tc.now }
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			var dialer net.Dialer
			local, err := dialer.DialContext(ctx, "tcp4", listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			peer, err := listener.Accept()
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			server := tls.Server(peer, &tls.Config{Certificates: []tls.Certificate{identity}, MaxVersion: tls.VersionTLS12})
			done := make(chan error, 1)
			go func() { done <- server.HandshakeContext(ctx) }()
			err = tls.Client(local, config).HandshakeContext(ctx)
			serverError := <-done
			if tc.fail {
				var verify *tls.CertificateVerificationError
				if !errors.As(err, &verify) {
					t.Fatalf("TLS handshake error = %v; want certificate failure", err)
				}
			} else if err != nil || serverError != nil {
				t.Fatalf("TLS handshake failed: client %v, server %v", err, serverError)
			}
		})
	}
}

func TestRejectIncompleteTLSConfiguration(t *testing.T) {
	pki := testkit.NewPKI(t)
	other := testkit.NewPKI(t)
	for _, tc := range []struct {
		root, cert, key []byte
	}{
		{nil, pki.Client.Certificate, pki.Client.PrivateKey},
		{[]byte("bad CA input"), pki.Client.Certificate, pki.Client.PrivateKey},
		{pki.CA, pki.Client.Certificate, nil},
		{pki.CA, pki.Client.Certificate, other.Client.PrivateKey},
	} {
		if _, err := ClientConfig(tc.root, tc.cert, tc.key, false, false); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid configuration error = %v", err)
		}
	}
}

func TestPushRequiresCompleteAndAllowedNegotiation(t *testing.T) {
	for _, tc := range []struct {
		name string
		push string
		want error
	}{
		{"complete", "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-GCM", nil},
		{"no_exporter", "PUSH_REPLY,peer-id 13,cipher AES-256-GCM", ErrNegotiation},
		{"no_peer", "PUSH_REPLY,key-derivation tls-ekm,cipher AES-256-GCM", ErrNegotiation},
		{"reserved_peer", "PUSH_REPLY,peer-id 16777215,key-derivation tls-ekm,cipher AES-256-GCM", ErrNegotiation},
		{"legacy_cipher", "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-CBC", ErrNegotiation},
		{"duplicate_cipher", "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-GCM,cipher AES-256-GCM", ErrNegotiation},
		{"compression", "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-GCM,compress lz4", ErrNegotiation},
		{"script", "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-GCM,up test-command", ErrNegotiation},
		{"invalid_continuation", "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-GCM,push-continuation 1", ErrNegotiation},
		{"auth_failed", "AUTH_FAILED,synthetic secret", ErrAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pushState{allowed: []string{"AES-256-GCM"}}
			complete, err := p.add([]byte(tc.push))
			if !errors.Is(err, tc.want) || complete != (tc.want == nil) {
				t.Fatalf("push completion = %v, %v; want %v", complete, err, tc.want)
			}
		})
	}

	p := pushState{allowed: []string{"AES-256-GCM"}}
	if done, err := p.add([]byte("PUSH_REPLY,ifconfig 10.0.0.2 255.255.255.0,peer-id 13,push-continuation 2")); done || err != nil {
		t.Fatalf("initial push continuation = %v, %v", done, err)
	}
	if done, err := p.add([]byte("PUSH_REPLY,protocol-flags tls-ekm,cipher AES-256-GCM,push-continuation 1")); !done || err != nil || p.PeerID != 13 {
		t.Fatalf("final push continuation = %v, %v, id %d", done, err, p.PeerID)
	}
}

func TestAuthenticatedTransportHints(t *testing.T) {
	const base = "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-GCM,"
	for _, tc := range []struct {
		value string
		want  error
	}{
		{"explicit-exit-notify,socket-flags TCP_NODELAY,sndbuf 524288,rcvbuf 524288", nil},
		{"explicit-exit-notify 2,sndbuf 0", nil},
		{"explicit-exit-notify 256", ErrNegotiation},
		{"explicit-exit-notify -1", ErrNegotiation},
		{"socket-flags TCP_NODELAY OTHER", ErrNegotiation},
		{"sndbuf -1", ErrNegotiation},
		{"rcvbuf 2147483648", ErrNegotiation},
		{"rcvbuf", ErrNegotiation},
	} {
		t.Run(tc.value, func(t *testing.T) {
			p := pushState{allowed: []string{"AES-256-GCM"}, allowExit: true}
			ok, err := p.add([]byte(base + tc.value))
			if ok != (tc.want == nil) || !errors.Is(err, tc.want) || p.ExitNotify {
				t.Fatalf("push completion = %v, %v, exit notification = %v", ok, err, p.ExitNotify)
			}
		})
	}
}
func TestLegacyLZOStubPush(t *testing.T) {
	const base = "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-GCM,"
	for _, tc := range []struct {
		name, options     string
		enabled, accepted bool
	}{
		{"disabled", "comp-lzo no", false, false},
		{"uncompressed", "comp-lzo no", true, true},
		{"compressed", "comp-lzo yes", true, false},
		{"adaptive", "comp-lzo adaptive", true, false},
		{"lz4", "compress lz4", true, false},
		{"duplicate", "comp-lzo no,comp-lzo no", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pushState{allowed: []string{"AES-256-GCM"}}
			if tc.enabled {
				p.framing = LZOStub
			}
			ok, err := p.add([]byte(base + tc.options))
			if ok != tc.accepted || (err == nil) != tc.accepted {
				t.Fatalf("unexpected compression framing result: %t, %v", ok, err)
			}
		})
	}
}

func TestStubFramingPushRequiresExactLocalOptIn(t *testing.T) {
	const base = "PUSH_REPLY,peer-id 13,key-derivation tls-ekm,cipher AES-256-GCM,"
	for _, mode := range []Framing{"", LZOStub, Stub, StubV2} {
		for _, directive := range []string{
			"comp-lzo no", "compress stub", "compress stub-v2", "compress", "compress lzo",
			"compress lz4", "compress lz4-v2", "compress migrate", "allow-compression asym",
			"compress stub,compress stub", "compress stub-v2,compress stub-v2", "compress stub-v2,comp-lzo no",
			"compress stub extra", "fragment 1300",
		} {
			p := pushState{allowed: []string{"AES-256-GCM"}, framing: mode}
			want := mode == LZOStub && directive == "comp-lzo no" ||
				mode == Stub && directive == "compress stub" || mode == StubV2 && directive == "compress stub-v2"
			ok, err := p.add([]byte(base + directive))
			if ok != want || (err == nil) != want {
				t.Fatalf("mode %q, push %q accepted=%v, err=%v", mode, directive, ok, err)
			}
		}
	}
}

func TestKeyMethodAdvertisesConfiguredLegacyFraming(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		opts                  Options
		wantLZO, wantFragment bool
	}{
		{"default", Options{}, false, false},
		{"stub-only", Options{Framing: LZOStub}, true, false},
		{"fragmentation", Options{Framing: LZOStub, AdvertiseFragment: true}, true, true},
		{"fragment-only", Options{AdvertiseFragment: true}, false, true},
		{"swap", Options{Framing: Stub}, true, false},
		{"stub-v2", Options{Framing: StubV2}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wire bytes.Buffer
			if err := writeKeyMethodOptions(&wire, "udp", "", []string{"AES-256-GCM"}, Credentials{}, tc.opts, nil); err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(wire.Bytes()[117:], []byte("IV_LZO=")) || bytes.Contains(wire.Bytes()[117:], []byte("IV_LZ4")) {
				t.Fatal("advertised a compression algorithm")
			}
			written := wire.Bytes()[5+48+32+32:]
			n := int(binary.BigEndian.Uint16(written))
			options := strings.Split(string(written[2:2+n-1]), ",")
			var advertisesLZO, advertisesFragment bool
			for _, option := range options {
				advertisesLZO = advertisesLZO || option == "comp-lzo"
				advertisesFragment = advertisesFragment || option == "fragment"
			}
			if advertisesLZO != tc.wantLZO || advertisesFragment != tc.wantFragment {
				t.Fatalf("advertised framing = %t, %t; want %t, %t", advertisesLZO, advertisesFragment, tc.wantLZO, tc.wantFragment)
			}
		})
	}
}

func TestKeyMethodAdvertisesConsistentTunnelMTU(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		for _, tc := range []struct {
			configured int
			want       int
		}{
			{0, 1500},
			{1376, 1376},
			{1400, 1400},
			{2000, 2000},
		} {
			var wire bytes.Buffer
			if err := writeKeyMethodOptions(&wire, network, "", []string{"AES-256-GCM"}, Credentials{},
				Options{TunnelMTU: tc.configured}, nil); err != nil {
				t.Fatal(err)
			}
			raw := wire.Bytes()
			const fields = 5 + 48 + 32 + 32
			length := int(binary.BigEndian.Uint16(raw[fields : fields+2]))
			options := string(raw[fields+2 : fields+2+length-1])
			if !strings.Contains(options, "tun-mtu "+strconv.Itoa(tc.want)+",") ||
				!strings.Contains(options, "link-mtu "+strconv.Itoa(tc.want+55)+",") {
				t.Fatalf("%s configured %d advertised %q", network, tc.configured, options)
			}
		}
	}
}

func TestPeerInfoCapabilities(t *testing.T) {
	for _, tc := range []struct {
		opts Options
		want string
	}{
		{Options{}, "10"},
		{Options{AdvertiseDNS: true}, "2122"},
		{Options{AdvertiseDNS: true, PushPolicy: tunnel.PushPolicy{DNS: tunnel.PushReject}}, "10"},
		{Options{AdvertiseDNS: true, PushPolicy: tunnel.PushPolicy{DNS: tunnel.PushIgnore}}, "10"},
		{Options{AdvertiseDNS: true, PushPolicy: tunnel.PushPolicy{RouteNoPull: true}}, "10"},
		{Options{AdvertiseDNS: true, FixedAEAD: "AES-256-GCM"}, "2"},
		{Options{Interaction: Interaction{AllowPassivePending: true}, ExitNotify: true}, "154"},
	} {
		var wire bytes.Buffer
		if err := writeKeyMethodOptions(&wire, "udp", "", []string{"AES-256-GCM"}, Credentials{}, tc.opts, nil); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(wire.Bytes(), []byte("IV_PROTO="+tc.want+"\n")) {
			t.Fatalf("expected IV_PROTO=%s", tc.want)
		}
	}
}
