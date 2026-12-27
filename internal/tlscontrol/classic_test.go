package tlscontrol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestKeyMethodOptionsCipherKeysizeAndPeerCapabilities(t *testing.T) {
	for _, tc := range []struct {
		cipher string
		bits   string
	}{
		{crypt.AES128GCM, "128"},
		{crypt.AES192GCM, "192"},
		{crypt.AES256GCM, "256"},
		{crypt.ChaCha20Poly1305, "256"},
	} {
		t.Run("keysize/"+tc.cipher, func(t *testing.T) {
			modes := []bool{false, true}
			if tc.cipher == crypt.ChaCha20Poly1305 {
				modes = []bool{false}
			}
			for _, classic := range modes {
				var wire bytes.Buffer
				var material crypt.ClassicMaterial
				opts := Options{ClassicKM2: classic}
				var target *crypt.ClassicMaterial
				if classic {
					target = &material
				}
				if err := writeKeyMethodOptions(&wire, "udp", "", []string{tc.cipher}, Credentials{Username: "u"}, opts, target); err != nil {
					t.Fatal(err)
				}
				raw := wire.Bytes()
				fields := keyMethodOutputFields(t, raw)
				options := fields[0]
				if !strings.Contains(options, ",cipher "+tc.cipher+",") ||
					!strings.Contains(options, ",keysize "+tc.bits+",") {
					t.Fatalf("classic=%t options = %q; want cipher %s and keysize %s", classic, options, tc.cipher, tc.bits)
				}
				if fields[1] != "u" || fields[2] != "" {
					t.Fatalf("credential fields = %q", fields[1:3])
				}
				if classic {
					if !bytes.Equal(material.Premaster[:], raw[5:53]) ||
						!bytes.Equal(material.ClientRandom1[:], raw[53:85]) ||
						!bytes.Equal(material.ClientRandom2[:], raw[85:117]) {
						t.Fatal("classic material did not capture the transmitted key-method entropy")
					}
				}
			}
		})
	}

	for _, tc := range []struct {
		name         string
		opts         Options
		ciphers      []string
		wantPeer     string
		noPeer       string
		optionCipher string
		optionBits   string
	}{
		{"modern-default", Options{}, []string{crypt.AES256GCM, crypt.AES128GCM},
			"IV_PROTO=10\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n", "IV_NCP=2", crypt.AES256GCM, "256"},
		{"modern-dns", Options{AdvertiseDNS: true, PushPolicy: tunnel.PushPolicy{DNS: tunnel.PushAccept}},
			[]string{crypt.AES256GCM, crypt.AES128GCM},
			"IV_PROTO=2122\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n", "IV_NCP=2", crypt.AES256GCM, "256"},
		{"modern-fixed-aead", Options{FixedAEAD: crypt.AES128GCM},
			[]string{crypt.AES128GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-128-GCM\n", "IV_NCP=2", crypt.AES128GCM, "128"},
		{"modern-fixed-data-v1", Options{FixedAEAD: crypt.AES256GCM, FixedDataV1: true},
			[]string{crypt.AES256GCM},
			"IV_PROTO=0\nIV_CIPHERS=AES-256-GCM\n", "IV_NCP=2", crypt.AES256GCM, "256"},
		{"classic-default", Options{ClassicKM2: true}, []string{crypt.AES256GCM, crypt.AES128GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\nIV_NCP=2\n", "", crypt.AES256GCM, "256"},
		{"classic-reversed", Options{ClassicKM2: true}, []string{crypt.AES128GCM, crypt.AES256GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-128-GCM:AES-256-GCM\nIV_NCP=2\n", "", crypt.AES128GCM, "128"},
		{"classic-aes192-with-both", Options{ClassicKM2: true}, []string{crypt.AES192GCM, crypt.AES256GCM, crypt.AES128GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-192-GCM:AES-256-GCM:AES-128-GCM\nIV_NCP=2\n", "", crypt.AES192GCM, "192"},
		{"classic-aes192-without-128", Options{ClassicKM2: true}, []string{crypt.AES192GCM, crypt.AES256GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-192-GCM:AES-256-GCM\n", "IV_NCP=2", crypt.AES192GCM, "192"},
		{"classic-aes192-only", Options{ClassicKM2: true}, []string{crypt.AES192GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-192-GCM\n", "IV_NCP=2", crypt.AES192GCM, "192"},
		{"classic-fallback-not-first", Options{ClassicKM2: true, DataCipherFallback: crypt.AES256GCM},
			[]string{crypt.AES192GCM, crypt.AES256GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-192-GCM:AES-256-GCM\n", "IV_NCP=2", crypt.AES256GCM, "256"},
		{"classic-fallback-not-first-aes192", Options{ClassicKM2: true, DataCipherFallback: crypt.AES192GCM},
			[]string{crypt.AES256GCM, crypt.AES192GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-256-GCM:AES-192-GCM\n", "IV_NCP=2", crypt.AES192GCM, "192"},
		{"classic-fallback-aes128-with-both-aes256-aes128", Options{ClassicKM2: true, DataCipherFallback: crypt.AES128GCM},
			[]string{crypt.AES256GCM, crypt.AES128GCM},
			"IV_PROTO=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\nIV_NCP=2\n", "", crypt.AES128GCM, "128"},
		{"classic-dns-and-exit", Options{ClassicKM2: true, AdvertiseDNS: true,
			PushPolicy: tunnel.PushPolicy{DNS: tunnel.PushAccept}, ExitNotify: true, Interaction: Interaction{AllowPassivePending: true}},
			[]string{crypt.AES256GCM, crypt.AES128GCM},
			"IV_PROTO=146\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\nIV_NCP=2\n", "tls-ekm", crypt.AES256GCM, "256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := slices.Clone(tc.ciphers)
			var wire bytes.Buffer
			if err := writeKeyMethodOptions(&wire, "tcp", "", tc.ciphers, Credentials{}, tc.opts, nil); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(tc.ciphers, original) {
				t.Fatalf("caller cipher offer was mutated: got %v; want %v", tc.ciphers, original)
			}
			fields := keyMethodOutputFields(t, wire.Bytes())
			options, peer := fields[0], fields[3]
			if !strings.Contains(options, ",cipher "+tc.optionCipher+",") ||
				!strings.Contains(options, ",keysize "+tc.optionBits+",") {
				t.Fatalf("options = %q; want cipher %s and keysize %s", options, tc.optionCipher, tc.optionBits)
			}
			if !strings.HasSuffix(peer, tc.wantPeer) {
				t.Fatalf("peer info = %q; want suffix %q", peer, tc.wantPeer)
			}
			if tc.noPeer != "" && strings.Contains(peer, tc.noPeer) {
				t.Fatalf("peer info = %q unexpectedly contains %q", peer, tc.noPeer)
			}
			if tc.opts.ClassicKM2 && strings.Contains(options, "comp-lzo") {
				t.Fatalf("classic options unexpectedly advertise compression: %q", options)
			}
		})
	}

	for _, ciphers := range [][]string{nil, {}, {"AES-256-CBC"}, {"AES-192-GCM "}} {
		var wire bytes.Buffer
		if err := writeKeyMethodOptions(&wire, "udp", "", ciphers, Credentials{}, Options{ClassicKM2: true}, nil); !errors.Is(err, ErrNegotiation) {
			t.Fatalf("writeKeyMethodOptions(%v) = %v; want ErrNegotiation", ciphers, err)
		}
	}
}

func TestValidateClientClassicOptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
		ok   bool
	}{
		{"modern", Options{Ciphers: []string{crypt.AES192GCM}}, true},
		{"modern-fixed", Options{Ciphers: []string{crypt.AES256GCM}, FixedAEAD: crypt.AES256GCM}, true},
		{"classic-default-offer", Options{Ciphers: []string{crypt.AES256GCM, crypt.AES128GCM}, ClassicKM2: true}, true},
		{"classic-aes192", Options{Ciphers: []string{crypt.AES192GCM, crypt.AES256GCM, crypt.AES128GCM}, ClassicKM2: true}, true},
		{"classic-fallback-in-offer", Options{Ciphers: []string{crypt.AES256GCM, crypt.AES192GCM}, ClassicKM2: true, DataCipherFallback: crypt.AES192GCM}, true},
		{"classic-fixed", Options{Ciphers: []string{crypt.AES256GCM}, ClassicKM2: true, FixedAEAD: crypt.AES256GCM}, false},
		{"classic-fixed-v1", Options{Ciphers: []string{crypt.AES256GCM}, ClassicKM2: true, FixedAEAD: crypt.AES256GCM, FixedDataV1: true}, false},
		{"classic-fixed-v1-without-aead", Options{Ciphers: []string{crypt.AES256GCM}, ClassicKM2: true, FixedDataV1: true}, false},
		{"classic-no-offer", Options{ClassicKM2: true}, false},
		{"classic-chacha-only", Options{Ciphers: []string{crypt.ChaCha20Poly1305}, ClassicKM2: true}, false},
		{"classic-chacha-mixed", Options{Ciphers: []string{crypt.AES256GCM, crypt.ChaCha20Poly1305}, ClassicKM2: true}, false},
		{"classic-lzo-stub", Options{Ciphers: []string{crypt.AES256GCM}, ClassicKM2: true, AllowLZOStub: true}, false},
		{"classic-fragment", Options{Ciphers: []string{crypt.AES256GCM}, ClassicKM2: true, AdvertiseFragment: true}, false},
		{"classic-unsupported", Options{Ciphers: []string{"AES-256-CBC"}, ClassicKM2: true}, false},
		{"classic-duplicate", Options{Ciphers: []string{crypt.AES256GCM, crypt.AES256GCM}, ClassicKM2: true}, false},
		{"fallback-without-classic", Options{Ciphers: []string{crypt.AES256GCM}, DataCipherFallback: crypt.AES256GCM}, false},
		{"classic-fallback-chacha", Options{Ciphers: []string{crypt.AES256GCM}, ClassicKM2: true, DataCipherFallback: crypt.ChaCha20Poly1305}, false},
		{"classic-fallback-unsupported", Options{Ciphers: []string{crypt.AES256GCM}, ClassicKM2: true, DataCipherFallback: "AES-256-CBC"}, false},
		{"classic-fallback-excluded", Options{Ciphers: []string{crypt.AES256GCM}, ClassicKM2: true, DataCipherFallback: crypt.AES128GCM}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateClientOptions(tc.opts)
			if (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrConfig) {
				t.Fatalf("validateClientOptions = %v; valid=%t", err, tc.ok)
			}
		})
	}
}

func TestValidatePreviousNegotiationModes(t *testing.T) {
	classic := Options{Ciphers: []string{crypt.AES192GCM, crypt.AES256GCM}, ClassicKM2: true, DataCipherFallback: crypt.AES256GCM}
	for _, tc := range []struct {
		name     string
		opts     Options
		previous Negotiation
		ok       bool
	}{
		{"classic", classic, Negotiation{Cipher: crypt.AES192GCM, Derivation: crypt.ClassicKM2}, true},
		{"classic-fallback-selected", classic, Negotiation{Cipher: crypt.AES256GCM, Derivation: crypt.ClassicKM2}, true},
		{"classic-wrong-derivation", classic, Negotiation{Cipher: crypt.AES192GCM, Derivation: crypt.TLSExporter}, false},
		{"classic-empty-cipher", classic, Negotiation{Derivation: crypt.ClassicKM2}, false},
		{"classic-excluded-cipher", classic, Negotiation{Cipher: crypt.AES128GCM, Derivation: crypt.ClassicKM2}, false},
		{"classic-data-v1", classic, Negotiation{Cipher: crypt.AES192GCM, Derivation: crypt.ClassicKM2, DataV1: true}, false},
		{"modern", Options{Ciphers: []string{crypt.AES256GCM}}, Negotiation{Cipher: crypt.AES256GCM, Derivation: crypt.TLSExporter}, true},
		{"modern-classic-mismatch", Options{Ciphers: []string{crypt.AES256GCM}}, Negotiation{Cipher: crypt.AES256GCM, Derivation: crypt.ClassicKM2}, false},
		{"fixed", Options{Ciphers: []string{crypt.AES256GCM}, FixedAEAD: crypt.AES256GCM}, Negotiation{Cipher: crypt.AES256GCM, Derivation: crypt.ClassicKM2}, true},
		{"fixed-cipher-mismatch", Options{Ciphers: []string{crypt.AES256GCM}, FixedAEAD: crypt.AES256GCM}, Negotiation{Cipher: crypt.AES128GCM, Derivation: crypt.ClassicKM2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validatePreviousNegotiation(tc.opts, tc.previous)
			if (err == nil) != tc.ok || err != nil && !errors.Is(err, ErrNegotiation) {
				t.Fatalf("validatePreviousNegotiation = %v; valid=%t", err, tc.ok)
			}
		})
	}
}

func TestClassicPushDecisionMatrix(t *testing.T) {
	allowed := []string{crypt.AES256GCM, crypt.AES192GCM, crypt.AES128GCM}
	for _, tc := range []struct {
		name         string
		push         string
		classic      bool
		dataV1       bool
		fixed        string
		allow        []string
		allowExit    bool
		fallback     string
		optionCipher string
		optionState  uint8
		accept       bool
		wantCipher   string
		wantExporter bool
	}{
		{"valid-aes256", "PUSH_REPLY,peer-id 0,cipher AES-256-GCM", true, false, "", allowed, false, "", "", 0, true, crypt.AES256GCM, false},
		{"valid-aes192", "PUSH_REPLY,cipher AES-192-GCM,peer-id 7", true, false, "", allowed, false, "", "", 0, true, crypt.AES192GCM, false},
		{"valid-aes128", "PUSH_REPLY,peer-id 9,cipher AES-128-GCM", true, false, "", allowed, false, "", "", 0, true, crypt.AES128GCM, false},
		{"missing-peer-id", "PUSH_REPLY,cipher AES-256-GCM", true, false, "", allowed, false, "", "", 0, false, "", false},
		{"missing-cipher-no-fallback", "PUSH_REPLY,peer-id 0", true, false, "", allowed, false, "", crypt.AES256GCM, 1, false, "", false},
		{"fallback-matches-hint", "PUSH_REPLY,peer-id 0", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES256GCM, 1, true, crypt.AES256GCM, false},
		{"fallback-aes192-matches-hint", "PUSH_REPLY,peer-id 3", true, false, "", allowed, false, crypt.AES192GCM, crypt.AES192GCM, 1, true, crypt.AES192GCM, false},
		{"fallback-hint-mismatch", "PUSH_REPLY,peer-id 0", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES128GCM, 1, false, "", false},
		{"fallback-hint-absent", "PUSH_REPLY,peer-id 0", true, false, "", allowed, false, crypt.AES256GCM, "", 0, false, "", false},
		{"fallback-hint-ambiguous", "PUSH_REPLY,peer-id 0", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES256GCM, 2, false, "", false},
		{"fallback-without-peer-id", "PUSH_REPLY,ping 3", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"pushed-cipher-wins", "PUSH_REPLY,peer-id 0,cipher AES-128-GCM", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES256GCM, 1, true, crypt.AES128GCM, false},
		{"pushed-aes192-wins", "PUSH_REPLY,peer-id 0,cipher AES-192-GCM", true, false, "", allowed, false, crypt.AES128GCM, crypt.AES192GCM, 1, true, crypt.AES192GCM, false},
		{"pushed-cipher-wins-without-hint", "PUSH_REPLY,peer-id 0,cipher AES-128-GCM", true, false, "", allowed, false, crypt.AES256GCM, "", 0, true, crypt.AES128GCM, false},
		{"pushed-unsupported-never-falls-back", "PUSH_REPLY,peer-id 0,cipher AES-256-CBC", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"pushed-disallowed-never-falls-back", "PUSH_REPLY,peer-id 0,cipher AES-128-GCM", true, false, "", []string{crypt.AES256GCM}, false, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"pushed-duplicate-never-falls-back", "PUSH_REPLY,peer-id 0,cipher AES-128-GCM,cipher AES-128-GCM", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"pushed-duplicate-different-never-falls-back", "PUSH_REPLY,peer-id 0,cipher AES-256-GCM,cipher AES-128-GCM", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"exporter-key-derivation-rejected", "PUSH_REPLY,peer-id 0,key-derivation tls-ekm,cipher AES-256-GCM", true, false, "", allowed, false, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"exporter-protocol-flag-rejected", "PUSH_REPLY,peer-id 0,protocol-flags tls-ekm,cipher AES-256-GCM", true, false, "", allowed, true, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"exporter-protocol-flag-after-cipher-rejected", "PUSH_REPLY,peer-id 0,cipher AES-256-GCM,protocol-flags tls-ekm", true, false, "", allowed, true, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"exporter-protocol-flag-with-exit-rejected", "PUSH_REPLY,peer-id 0,protocol-flags tls-ekm cc-exit,cipher AES-256-GCM", true, false, "", allowed, true, crypt.AES256GCM, crypt.AES256GCM, 1, false, "", false},
		{"duplicate-peer-id", "PUSH_REPLY,peer-id 0,peer-id 1,cipher AES-256-GCM", true, false, "", allowed, false, "", "", 0, false, "", false},
		{"reserved-peer-id", "PUSH_REPLY,peer-id 16777215,cipher AES-256-GCM", true, false, "", allowed, false, "", "", 0, false, "", false},
		{"classic-with-fixed-aead-contradiction", "PUSH_REPLY,peer-id 0,cipher AES-256-GCM", true, false, crypt.AES256GCM, allowed, false, "", "", 0, false, "", false},
		{"classic-with-data-v1-contradiction", "PUSH_REPLY,peer-id 0,cipher AES-256-GCM", true, true, "", allowed, false, "", "", 0, false, "", false},
		{"modern-still-requires-exporter", "PUSH_REPLY,peer-id 0,cipher AES-256-GCM", false, false, "", allowed, false, "", "", 0, false, "", false},
		{"modern-valid", "PUSH_REPLY,peer-id 0,key-derivation tls-ekm,cipher AES-256-GCM", false, false, "", allowed, false, "", "", 0, true, crypt.AES256GCM, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := pushState{
				allowed: tc.allow, classicKM2: tc.classic, fixedDataV1: tc.dataV1, fixedAEAD: tc.fixed,
				allowExit: tc.allowExit, dataCipherFallback: tc.fallback,
				peerOptionCipher: tc.optionCipher, peerOptionCipherState: tc.optionState,
			}
			complete, err := p.add([]byte(tc.push))
			if tc.accept {
				if err != nil || !complete {
					t.Fatalf("push = %v, %v; want accepted", complete, err)
				}
				wantDerivation := crypt.TLSExporter
				if tc.classic {
					wantDerivation = crypt.ClassicKM2
				}
				if p.Cipher != tc.wantCipher || p.DataV1 || p.exporter != tc.wantExporter ||
					p.Derivation != wantDerivation {
					t.Fatalf("negotiation = %+v", p.Negotiation)
				}
			} else if !errors.Is(err, ErrNegotiation) || complete {
				t.Fatalf("push = %v, %v; want rejected", complete, err)
			}
		})
	}
}

func TestParsePeerOptionCipher(t *testing.T) {
	long := strings.Repeat("A", 65)
	for _, tc := range []struct {
		name    string
		options string
		cipher  string
		state   uint8
	}{
		{"present", "V4,dev-type tun,cipher AES-256-GCM,auth [null-digest]", crypt.AES256GCM, 1},
		{"aes192", "V4,cipher AES-192-GCM", crypt.AES192GCM, 1},
		{"absent", "V4,dev-type tun,auth [null-digest]", "", 0},
		{"empty", "", "", 0},
		{"similar-key", "V4,cipher-id AES-256-GCM", "", 0},
		{"different-case", "V4,Cipher AES-256-GCM", "", 0},
		{"duplicate-identical", "V4,cipher AES-256-GCM,cipher AES-256-GCM", "", 2},
		{"duplicate-spaced", "V4,cipher AES-256-GCM, cipher AES-128-GCM", "", 2},
		{"double-space", "V4,cipher  AES-256-GCM", "", 2},
		{"extra-argument", "V4,cipher AES-256-GCM extra", "", 2},
		{"missing-argument", "V4,cipher", "", 2},
		{"tab-separated", "V4,cipher\tAES-256-GCM", "", 2},
		{"oversized-name", "V4,cipher " + long, "", 2},
		{"trailing-comma", "V4,cipher AES-256-GCM,", crypt.AES256GCM, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cipher, state := parsePeerOptionCipher([]byte(tc.options))
			if cipher != tc.cipher || state != tc.state {
				t.Fatalf("parsePeerOptionCipher(%q) = %q, %d; want %q, %d", tc.options, cipher, state, tc.cipher, tc.state)
			}
		})
	}
}

func TestReadPeerKeyMethodClassicBoundedFourFields(t *testing.T) {
	const options = "V4,dev-type tun,link-mtu 1551,tun-mtu 1500,proto TCPv4_SERVER,cipher AES-192-GCM,auth [null-digest],keysize 192,key-method 2,tls-server"
	const next = "PUSH_REPLY,peer-id 0,cipher AES-192-GCM\x00"
	header := classicHeader(2)
	frame := append(bytes.Clone(header), lengthPrefixedField(options)...)
	frame = append(frame, 0, 0) // empty username
	frame = append(frame, 0, 0) // empty password
	frame = append(frame, lengthPrefixedField("IV_PROTO=2\nIV_CIPHERS=AES-256-GCM:AES-128-GCM\n")...)
	input := append(bytes.Clone(frame), next...)
	reader := bufio.NewReader(bytes.NewReader(input))
	var material crypt.ClassicMaterial
	metadata, err := readPeerKeyMethodClassic(t.Context(), reader, &material)
	if err != nil || metadata.optionCipher != crypt.AES192GCM || metadata.optionCipherState != 1 {
		t.Fatalf("classic key method = %+v, %v", metadata, err)
	}
	if !bytes.Equal(material.ServerRandom1[:], header[5:37]) ||
		!bytes.Equal(material.ServerRandom2[:], header[37:69]) {
		t.Fatal("classic server entropy was not captured")
	}
	left, err := io.ReadAll(reader)
	if err != nil || string(left) != next {
		t.Fatalf("remaining stream = %q, %v; want %q", left, err, next)
	}

	t.Run("empty-optional-fields", func(t *testing.T) {
		raw := append(bytes.Clone(header), lengthPrefixedField(options)...)
		raw = append(raw, 0, 0, 0, 0, 0, 0)
		meta, err := readPeerKeyMethodClassic(t.Context(), bufio.NewReader(bytes.NewReader(raw)), nil)
		if err != nil || meta.optionCipher != crypt.AES192GCM || meta.optionCipherState != 1 {
			t.Fatalf("empty optional fields = %+v, %v", meta, err)
		}
	})
	t.Run("duplicate-hint-is-metadata-only", func(t *testing.T) {
		raw := append(bytes.Clone(header), lengthPrefixedField(options+",cipher AES-256-GCM")...)
		raw = append(raw, 0, 0, 0, 0, 0, 0)
		meta, err := readPeerKeyMethodClassic(t.Context(), bufio.NewReader(bytes.NewReader(raw)), nil)
		if err != nil || meta.optionCipher != "" || meta.optionCipherState != 2 {
			t.Fatalf("duplicate hint metadata = %+v, %v", meta, err)
		}
	})
	t.Run("fifth-field-remains-unconsumed", func(t *testing.T) {
		raw := append(bytes.Clone(header), lengthPrefixedField(options)...)
		raw = append(raw, 0, 0, 0, 0, 0, 0)
		extra := lengthPrefixedField("not-a-keymethod-field")
		raw = append(raw, extra...)
		reader := bufio.NewReader(bytes.NewReader(raw))
		if _, err := readPeerKeyMethodClassic(t.Context(), reader, nil); err != nil {
			t.Fatal(err)
		}
		left, err := io.ReadAll(reader)
		if err != nil || !bytes.Equal(left, extra) {
			t.Fatalf("fifth field was consumed: left=%x want=%x err=%v", left, extra, err)
		}
	})

	for _, tc := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"truncated-header", header[:68], io.ErrUnexpectedEOF},
		{"wrong-key-method", classicHeader(1), ErrNegotiation},
		{"command", []byte("PUSH_REQUEST\x00"), ErrNegotiation},
		{"zero-length-options", append(classicHeader(2), 0, 0, 0, 0, 0, 0, 0, 0), ErrNegotiation},
		{"one-byte-options", append(append(classicHeader(2), 0, 1, 0), 0, 0, 0, 0, 0, 0), ErrNegotiation},
		{"oversized-options", append(classicHeader(2), 0x10, 0x01), ErrNegotiation},
		{"options-without-nul", append(append(classicHeader(2), lengthPrefixedFieldNoNUL(options)...), 0, 0, 0, 0, 0, 0), ErrNegotiation},
		{"interior-nul-options", append(append(classicHeader(2), lengthPrefixedField("V4,dev\x00cipher AES-256-GCM")...), 0, 0, 0, 0, 0, 0), ErrNegotiation},
		{"missing-fields", append(classicHeader(2), lengthPrefixedField(options)...), io.EOF},
		{"truncated-field-body", append(append(classicHeader(2), 0, 20), []byte("short")...), io.ErrUnexpectedEOF},
		{"oversized-username", append(append(append(classicHeader(2), lengthPrefixedField(options)...), 0x10, 0x01), 0, 0, 0, 0, 0), ErrNegotiation},
		{"username-without-nul", func() []byte {
			raw := append(classicHeader(2), lengthPrefixedField(options)...)
			raw = append(raw, lengthPrefixedFieldNoNUL("user")...)
			return append(raw, 0, 0, 0, 0)
		}(), ErrNegotiation},
		{"peer-field-without-nul", func() []byte {
			raw := append(classicHeader(2), lengthPrefixedField(options)...)
			raw = append(raw, 0, 0, 0, 0)
			raw = append(raw, lengthPrefixedFieldNoNUL("IV_PROTO=2")...)
			return raw
		}(), ErrNegotiation},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var material crypt.ClassicMaterial
			if _, err := readPeerKeyMethodClassic(t.Context(), bufio.NewReader(bytes.NewReader(tc.raw)), &material); !errors.Is(err, tc.want) {
				t.Fatalf("readPeerKeyMethodClassic = %v; want %v", err, tc.want)
			}
		})
	}
}

func TestServerCipherAllowListAndKeyMethodKeysize(t *testing.T) {
	peerInfo := []byte("IV_VER=2.6.23\nIV_PROTO=10\nIV_CIPHERS=CHACHA20-POLY1305:AES-128-GCM:AES-192-GCM:AES-256-GCM\n")
	for _, tc := range []struct {
		name     string
		allowed  []string
		required string
		want     string
		wantErr  bool
	}{
		{"default-order", nil, "", crypt.AES256GCM, false},
		{"explicit-aes192", []string{crypt.AES192GCM}, "", crypt.AES192GCM, false},
		{"server-preference-order", []string{crypt.AES128GCM, crypt.AES192GCM}, "", crypt.AES128GCM, false},
		{"explicit-chacha", []string{crypt.ChaCha20Poly1305}, "", crypt.ChaCha20Poly1305, false},
		{"required-aes192", []string{crypt.AES192GCM, crypt.AES128GCM}, crypt.AES192GCM, crypt.AES192GCM, false},
		{"required-not-allowed", []string{crypt.AES256GCM}, crypt.AES192GCM, "", true},
		{"normalized-required-cipher", []string{crypt.AES192GCM, crypt.AES128GCM}, crypt.AES128GCM, crypt.AES128GCM, false},
		{"invalid-allowed-duplicate", []string{crypt.AES192GCM, crypt.AES192GCM}, "", "", true},
		{"invalid-allowed-unknown", []string{"AES-192-CBC"}, "", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectServerCipherFor(peerInfo, tc.required, tc.allowed)
			if tc.wantErr {
				if !errors.Is(err, ErrNegotiation) {
					t.Fatalf("selectServerCipherFor = %q, %v; want ErrNegotiation", got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("selectServerCipherFor = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
	// AES-192 is explicit-only on the server default offer.
	if _, err := selectServerCipherFor([]byte("IV_PROTO=10\nIV_CIPHERS=AES-192-GCM\n"), "", nil); !errors.Is(err, ErrNegotiation) {
		t.Fatalf("default server accepted AES-192 only client: %v", err)
	}

	for _, tc := range []struct {
		cipher string
		bits   string
	}{
		{crypt.AES128GCM, "128"},
		{crypt.AES192GCM, "192"},
		{crypt.AES256GCM, "256"},
		{crypt.ChaCha20Poly1305, "256"},
	} {
		t.Run("keymethod/"+tc.cipher, func(t *testing.T) {
			var buf bytes.Buffer
			opts := ServerOptions{Network: "udp", TunnelMTU: 1500}
			if err := writeServerKeyMethod(&buf, opts, tc.cipher); err != nil {
				t.Fatal(err)
			}
			raw := buf.Bytes()
			if len(raw) < serverReplyHeaderSize || raw[4] != keyMethod {
				t.Fatalf("server key-method header = %x", raw)
			}
			fields := readLengthPrefixedFields(t, raw[serverReplyHeaderSize:], 4)
			if !strings.Contains(fields[0], ",cipher "+tc.cipher+",") ||
				!strings.Contains(fields[0], ",keysize "+tc.bits+",") ||
				!strings.HasSuffix(fields[0], ",key-method 2,tls-server") {
				t.Fatalf("server key-method options = %q", fields[0])
			}
			if fields[1] != "" || fields[2] != "" || fields[3] != "" {
				t.Fatalf("server key-method trailing fields = %q", fields[1:])
			}
		})
	}
	if err := writeServerKeyMethod(&bytes.Buffer{}, ServerOptions{}, "unknown"); !errors.Is(err, ErrNegotiation) {
		t.Fatalf("writeServerKeyMethod unknown = %v; want ErrNegotiation", err)
	}
}

func TestClassicHandshakeValidationErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"no-offer", Options{ClassicKM2: true}},
		{"fixed-conflict", Options{ClassicKM2: true, Ciphers: []string{crypt.AES256GCM}, FixedAEAD: crypt.AES256GCM}},
		{"chacha", Options{ClassicKM2: true, Ciphers: []string{crypt.ChaCha20Poly1305}}},
		{"excluded-fallback", Options{ClassicKM2: true, Ciphers: []string{crypt.AES256GCM}, DataCipherFallback: crypt.AES128GCM}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Establish(context.Background(), nil, tc.opts, nil); !errors.Is(err, ErrConfig) {
				t.Fatalf("Establish = %v; want ErrConfig before stream use", err)
			}
		})
	}
	// Previous negotiation mode is checked before touching the stream too.
	opts := Options{ClassicKM2: true, Ciphers: []string{crypt.AES256GCM}}
	previous := Negotiation{Cipher: crypt.AES128GCM, Derivation: crypt.ClassicKM2}
	if _, err := Establish(context.Background(), nil, opts, &previous); !errors.Is(err, ErrNegotiation) {
		t.Fatalf("Establish rekey mismatch = %v; want ErrNegotiation", err)
	}
}

func keyMethodOutputFields(t *testing.T, raw []byte) []string {
	t.Helper()
	if len(raw) < 117 || !bytes.Equal(raw[:5], []byte{0, 0, 0, 0, keyMethod}) {
		t.Fatalf("invalid key-method output: %x", raw)
	}
	return readLengthPrefixedFields(t, raw[117:], 4)
}

func readLengthPrefixedFields(t *testing.T, raw []byte, count int) []string {
	t.Helper()
	fields := make([]string, 0, count)
	for range count {
		if len(raw) < 2 {
			t.Fatalf("missing field length: %x", raw)
		}
		n := int(binary.BigEndian.Uint16(raw[:2]))
		raw = raw[2:]
		if n == 0 {
			fields = append(fields, "")
			continue
		}
		if len(raw) < n || raw[n-1] != 0 {
			t.Fatalf("invalid field body length %d in %x", n, raw)
		}
		fields = append(fields, string(raw[:n-1]))
		raw = raw[n:]
	}
	if len(raw) != 0 {
		t.Fatalf("unexpected trailing key-method bytes: %x", raw)
	}
	return fields
}

func classicHeader(method byte) []byte {
	header := make([]byte, 5+64)
	for i := range header {
		header[i] = byte(i + 1)
	}
	header[0], header[1], header[2], header[3], header[4] = 0, 0, 0, 0, method
	return header
}

func lengthPrefixedField(value string) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(value)+1))
	out = append(out, value...)
	return append(out, 0)
}

func lengthPrefixedFieldNoNUL(value string) []byte {
	out := binary.BigEndian.AppendUint16(nil, uint16(len(value)))
	return append(out, value...)
}
