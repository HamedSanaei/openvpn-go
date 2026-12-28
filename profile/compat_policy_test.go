package profile

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

const compatDNSHooks = "script-security 2\nup /etc/openvpn/update-resolv-conf\ndown /etc/openvpn/update-resolv-conf\n"

func TestCapabilityProfileImports(t *testing.T) {
	pki := testkit.NewPKI(t)
	ca, mutualTLS := section("ca", pki.CA), inlinePKI(pki)
	const login = "remote-cert-tls server\nauth-user-pass\n"
	const express = "ns-cert-type server\nverify-x509-name test-server- name-prefix\nauth-user-pass\n" +
		"fragment 1300\ncomp-lzo no\nfast-io\nroute-method exe\nroute-delay 2\nmssfix 1200\nsndbuf 524288\nrcvbuf 524288\n"
	const pritunl = "ignore-unknown-option data-ciphers\nignore-unknown-option block-outside-dns\n" +
		"setenv UV_ID test-id\nsetenv UV_NAME test-name\nmute 3\nping 10\nping-restart 60\nsndbuf 0\nrcvbuf 0\n" +
		"cipher AES-128-CBC\ndata-ciphers AES-128-GCM:AES-128-CBC:CHACHA20-POLY1305:AES-256-CBC\nreneg-sec 2592000\n"
	const proton = "setenv CLIENT_CERT 0\nblock-outside-dns\nmssfix 0\n"
	creds := &client.Credentials{Username: "fixture", Password: "generated-only"}
	for _, tc := range []struct {
		name, body, host, network string
		mode                      ServerTrustMode
		identity                  client.X509NameMode
		passwordOnly, exit, stub  bool
		fragment, warnings        int
		ciphers                   []string
		rekey                     time.Duration
	}{
		{"Proton UDP", "remote 192.0.2.9 1194 udp\n" + login + proton + ca + section("tls-crypt", staticFixture()),
			"192.0.2.9", "udp", ServerTrustAuto, "", true, false, false, 0, 2, nil, 0},
		{"Proton TCP with hooks", "remote 192.0.2.9 443 tcp\n" + login + compatDNSHooks + proton + ca + section("tls-crypt", staticFixture()),
			"192.0.2.9", "tcp", ServerTrustRemoteIPSAN, "", true, false, false, 0, 5, nil, 0},
		{"Proton exact name", "remote 192.0.2.9 443 tcp\n" + login + proton + ca,
			"192.0.2.9", "tcp", ServerTrustCommonName, client.X509CommonName, true, false, false, 0, 2, nil, 0},
		{"Express UDP", "remote vpn.example.test\n" + express + mutualTLS + section("tls-auth", staticFixture()),
			"vpn.example.test", "udp", ServerTrustAuto, client.X509CommonNamePrefix, false, true, false, 1300, 5, nil, 0},
		{"Express UDP with exit disabled", "remote vpn.example.test\nexplicit-exit-notify 0\n" + express + mutualTLS + section("tls-auth", staticFixture()),
			"vpn.example.test", "udp", ServerTrustAuto, client.X509CommonNamePrefix, false, false, false, 1300, 5, nil, 0},
		{"Pritunl", "remote vpn.example.test\nremote-cert-tls server\n" + pritunl + mutualTLS,
			"vpn.example.test", "udp", ServerTrustCommonName, client.X509CommonName, false, false, false, 0, 12,
			[]string{"AES-128-GCM", "CHACHA20-POLY1305"}, 7 * 24 * time.Hour},
		{"Access Server", "remote vpn.example.test\n" + login + "push-peer-info\nsetenv CLIENT_CERT 0\ncipher AES-256-CBC\n" + ca,
			"vpn.example.test", "udp", ServerTrustCommonName, client.X509CommonName, true, false, false, 0, 3, nil, 0},
		{"LZO stub without fragmentation", "remote vpn.example.test\ncomp-lzo no\n" + mutualTLS,
			"vpn.example.test", "udp", ServerTrustAuto, "", false, false, true, 0, 0, nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				Credentials: creds, AllowPasswordOnly: true, AllowCompatHints: true,
				AllowLegacyUDPFragmentation: true, AllowCNPrefixFallback: true, ServerTrustMode: tc.mode,
			}
			if tc.mode == ServerTrustCommonName {
				opts.ServerName = testkit.TestServerName
			}
			body := "client\ndev tun\n" + tc.body
			cfg, warnings, err := Parse(strings.NewReader(body), opts)
			if err != nil {
				t.Fatal(err)
			}
			end := cfg.Endpoints[0]
			if end.Host != tc.host || end.Network != tc.network || end.VerifyX509Name.Mode != tc.identity ||
				tc.identity == client.X509CommonName && end.VerifyX509Name.Value != opts.ServerName ||
				end.FragmentSize != tc.fragment || end.ExpressVPNFragmentSize != 0 ||
				end.ExplicitExitNotify != tc.exit || end.UncompressedLZO != (tc.stub || tc.fragment != 0) ||
				cfg.TLS.AllowPasswordOnly != tc.passwordOnly || cfg.RekeyInterval != tc.rekey || !slices.Equal(cfg.DataCiphers, tc.ciphers) {
				t.Fatalf("unexpected endpoint or policy: %+v, password-only=%v, ciphers=%v, rekey=%v",
					end, cfg.TLS.AllowPasswordOnly, cfg.DataCiphers, cfg.RekeyInterval)
			}
			c, err := client.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { c.Close() })
			report, err := InspectWithOptions(strings.NewReader(body), opts)
			if err != nil {
				t.Fatal(err)
			}
			var ignored []Diagnostic
			for _, entry := range report.Entries {
				switch entry.Capability {
				case Ignored:
					ignored = append(ignored, Diagnostic{Line: entry.Line, Directive: entry.Directive, Code: entry.Code})
				case Supported:
				default:
					t.Fatalf("inspection rejected accepted directive: %+v", entry)
				}
			}
			if len(warnings) != tc.warnings || !slices.Equal(ignored, warnings) {
				t.Fatalf("Parse warnings %v and Inspect warnings %v, want %d matching warnings", warnings, ignored, tc.warnings)
			}
			if tc.rekey == 7*24*time.Hour && !slices.ContainsFunc(warnings, func(d Diagnostic) bool {
				return d.Directive == "reneg-sec" && d.Code == CodeIgnored
			}) {
				t.Fatal("missing ignored_directive warning for capped reneg-sec")
			}
		})
	}
}

func TestExcludedLegacyCiphers(t *testing.T) {
	for _, name := range []string{
		"BF-CBC", "DES-CBC", "DES-EDE3-CBC", "AES-256-CFB", "AES-256-OFB", "CAMELLIA-256-CBC",
	} {
		t.Run(name, func(t *testing.T) {
			for _, opts := range []Options{{}, {AllowCompatHints: true}} {
				assertFailure(t, testProfile+"cipher "+name+"\n", opts, CodeUnsupported, "cipher", 4)
				assertFailure(t, testProfile+"data-ciphers AES-256-GCM:"+name+"\n", opts, CodeUnsupported, "data-ciphers", 4)
			}
			assertFailure(t, testProfile+"data-ciphers-fallback "+name+"\n", Options{ClassicKM2: true}, CodeUnsupported, "data-ciphers-fallback", 4)
		})
	}
}

func TestCapabilityPolicyRejectsUnsafeProfiles(t *testing.T) {
	const base = "client\ndev tun\n"
	const fragments = "fragment 1300\ncomp-lzo no\nremote-cert-tls server\nverify-x509-name example name-prefix\nauth-user-pass\n"
	pki := inlinePKI(testkit.NewPKI(t))
	compat := Options{AllowCompatHints: true, AllowLegacyUDPFragmentation: true, AllowCNPrefixFallback: true}
	remoteIP := Options{ServerTrustMode: ServerTrustRemoteIPSAN}
	cn := Options{ServerTrustMode: ServerTrustCommonName, ServerName: "example"}
	for _, tc := range []struct {
		name, body, directive string
		opts                  Options
		code                  Code
	}{
		{"strict LZO", "compress lzo\n", "compress", Options{}, CodeUnsupported},
		{"strict LZ4", "compress lz4\n", "compress", Options{}, CodeUnsupported},
		{"strict LZ4 v2", "compress lz4-v2\n", "compress", Options{}, CodeUnsupported},
		{"strict adaptive", "comp-lzo adaptive\n", "comp-lzo", Options{}, CodeUnsupported},
		{"strict active LZO", "comp-lzo yes\n", "comp-lzo", Options{}, CodeUnsupported},
		{"allow compression", "allow-compression yes\n", "allow-compression", Options{}, CodeUnsupported},
		{"TLS 1.0 minimum", "tls-version-min 1.0\n", "tls-version-min", Options{}, CodeUnsupported},
		{"TLS 1.1 minimum", "tls-version-min 1.1 or-highest\n", "tls-version-min", Options{}, CodeUnsupported},
		{"TLS 1.0 maximum", "tls-version-max 1.0\n", "tls-version-max", Options{}, CodeUnsupported},
		{"TLS 1.1 maximum", "tls-version-max 1.1\n", "tls-version-max", Options{}, CodeUnsupported},
		{"insecure certificate profile", "tls-cert-profile insecure\n", "tls-cert-profile", Options{}, CodeUnsupported},
		{"disable certificate verification", "verify-client-cert none\n", "verify-client-cert", Options{}, CodeUnsupported},
		{"legacy certificate hash", "verify-hash secret-value\n", "verify-hash", Options{}, CodeUnsupported},
		{"MD5 with hints", "auth md5\n", "auth", compat, CodeUnsupported},
		{"active LZO", "comp-lzo yes\n", "comp-lzo", compat, CodeValue},
		{"adaptive LZO", "comp-lzo adaptive\n", "comp-lzo", compat, CodeValue},
		{"bare LZO", "comp-lzo\n", "comp-lzo", compat, CodeSyntax},
		{"compression", "compress lz4\n", "compress", compat, CodeUnsupported},
		{"incomplete hooks", "script-security 2\n", "script-security", compat, CodeConflict},
		{"altered hook", "up /private/script\n", "up", compat, CodeValue},
		{"plugin", "plugin /private/plugin\n", "plugin", compat, CodeUnsupported},
		{"key file", "key private-key.pem\n", "key", compat, CodeFile},
		{"auth file", "auth-user-pass private-auth.txt\n", "auth-user-pass", compat, CodeFile},
		{"fixed cipher", "ncp-disable\n", "ncp-disable", compat, CodeUnsupported},
		{"weak TLS", "tls-version-min 1.0\n", "tls-version-min", compat, CodeUnsupported},
		{"no AEAD cipher", "data-ciphers AES-256-CBC\n", "data-ciphers", compat, CodeUnsupported},
		{"unknown cipher", "data-ciphers AES-128-GCM:BF-CBC\n", "data-ciphers", compat, CodeUnsupported},
		{"unknown directive", "sensitive-unknown secret-value\n", "", compat, CodeUnsupported},
		{"strict hint", "fast-io\n", "fast-io", Options{}, CodeUnsupported},
		{"timer ceiling", "reneg-sec 2592001\n", "reneg-sec", compat, CodeValue},
		{"strict timer ceiling", "reneg-sec 86401\n", "reneg-sec", Options{}, CodeValue},
		{"DNS remote under IP policy", "remote vpn.example.test\n" + pki, "remote", remoteIP, CodeValue},
		{"mapped IPv4", "remote ::ffff:192.0.2.1\n" + pki, "remote", remoteIP, CodeValue},
		{"zoned IPv6", "remote fe80::1%private-zone\n" + pki, "remote", remoteIP, CodeValue},
		{"IP policy name override", "verify-x509-name example name\n", "verify-x509-name", remoteIP, CodeConflict},
		{"conflicting exact identity", "verify-x509-name override name\n", "verify-x509-name", cn, CodeConflict},
		{"prefix without server usage", "verify-x509-name example name-prefix\n" + pki, "verify-x509-name", compat, CodeConflict},
		{"prefix without CA", "verify-x509-name example name-prefix\nremote-cert-tls server\n", "verify-x509-name", compat, CodeConflict},
		{"fragment without caller opt-in", "fragment 1300\n" + pki, "fragment", Options{AllowCompatHints: true}, CodeUnsupported},
		{"fragment with fixed cipher", "fragment 1300\ncompat-fixed-aead AES-256-GCM\n" + pki, "fragment", compat, CodeConflict},
		{"fragment over TCP", "remote vpn.example.test 443 tcp\n" + fragments + pki + section("tls-auth", staticFixture()), "remote", compat, CodeValue},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := base + tc.body
			if !strings.HasPrefix(tc.body, "remote ") {
				body = testProfile + tc.body
			}
			_, _, err := Parse(strings.NewReader(body), tc.opts)
			var diag *Diagnostic
			if !errors.As(err, &diag) || diag.Code != tc.code || diag.Directive != tc.directive {
				t.Fatalf("Parse = %v, want %s (%s)", err, tc.code, tc.directive)
			}
			report, err := InspectWithOptions(strings.NewReader(body), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(report.Entries, func(entry CapabilityEntry) bool {
				return entry.Directive == diag.Directive && entry.Line == diag.Line && entry.Code == diag.Code &&
					(entry.Capability == Rejected || entry.Capability == PolicyDisabled)
			}) {
				t.Fatalf("Inspect did not report %v: %+v", diag, report)
			}
			raw, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"private", "sensitive-unknown", "secret-value", "vpn.example.test"} {
				if strings.Contains(string(raw), secret) || strings.Contains(diag.Error(), secret) {
					t.Fatal("diagnostic exposed profile arguments")
				}
			}
		})
	}
}

func TestReportRetainsUnmatchedPolicyDiagnostic(t *testing.T) {
	// Final policy checks can produce profile-wide diagnostics without a directive line.
	diag := (location{name: "verify-x509-name"}).diagnostic(CodeConflict)
	report := Report{Entries: []CapabilityEntry{{Line: 1, Directive: "verify-x509-name", Capability: Supported}}}
	if err := report.reject(diag); err != nil {
		t.Fatal(err)
	}
	want := CapabilityEntry{Directive: "verify-x509-name", Capability: Rejected, Code: CodeConflict}
	if len(report.Entries) != 2 || report.Entries[1] != want || report.Entries[0].Capability != Supported {
		t.Fatalf("report lost the unmatched diagnostic: %+v", report)
	}
	report = Report{Entries: make([]CapabilityEntry, maxInspectEntries)}
	err := report.reject(diag)
	if !errors.As(err, &diag) || diag.Code != CodeLimit || !report.Incomplete || len(report.Entries) != maxInspectEntries {
		t.Fatalf("unmatched diagnostic exceeded the report limit: len=%d, incomplete=%v, error=%v",
			len(report.Entries), report.Incomplete, err)
	}
}

func TestCapabilityImportOptionConflicts(t *testing.T) {
	for _, opts := range []Options{
		{ServerTrustMode: ServerTrustCommonName},
		{ServerTrustMode: ServerTrustRemoteIPSAN, ServerName: "example"},
		{ServerName: "example"},
		{AllowCompatHints: true, ExpressVPNManual: true},
	} {
		_, _, parseErr := Parse(nil, opts)
		_, inspectErr := InspectWithOptions(nil, opts)
		for _, err := range []error{opts.ValidateImportPolicy(), parseErr, inspectErr} {
			var diag *Diagnostic
			if !errors.As(err, &diag) || diag.Code != CodeConflict || diag.Directive != "verify-x509-name" {
				t.Fatalf("expected the same conflict before reading input, got %v", err)
			}
		}
	}
}
