package profile

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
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

func TestLegacyAndCapabilityImportEquivalence(t *testing.T) {
	pki := testkit.NewPKI(t)
	ca, mutualTLS := section("ca", pki.CA), inlinePKI(pki)
	creds := &client.Credentials{Username: "fixture-user", Password: "fixture-secret-password"}
	tlsAuth := section("tls-auth", staticFixture())
	tlsCrypt := section("tls-crypt", staticFixture())

	const protonBody = "client\ndev tun\nremote 192.0.2.9 443 tcp4\nremote 192.0.2.10 8443 tcp4\n" +
		"remote-random\nauth-user-pass\nremote-cert-tls server\nsetenv CLIENT_CERT 0\n" +
		"mssfix 0\ntun-mtu 1500\nreneg-sec 0\ncipher AES-256-GCM\nblock-outside-dns\n" + compatDNSHooks
	const expressBody = "tls-client\npull\ndev tun\nremote vpn.example.test 1194 udp\n" +
		"ns-cert-type server\nverify-x509-name test-server- name-prefix\nauth-user-pass\n" +
		"fragment 1300\ncomp-lzo no\nmssfix 1200\nfast-io\nroute-method exe\nroute-delay 2\n" +
		"sndbuf 524288\nrcvbuf 524288\ncipher AES-256-GCM\nauth SHA512\nkey-direction 1\n"
	const pritunlBody = "client\ndev tun\nremote vpn.example.test 1194 udp\nremote-cert-tls server\n" +
		"ignore-unknown-option data-ciphers\nignore-unknown-option block-outside-dns\n" +
		"setenv UV_ID synthetic-id\nsetenv UV_NAME synthetic-name\nmute 4\npush-peer-info\n" +
		"ping 10\nping-restart 60\nsndbuf 393216\nrcvbuf 393216\ncipher AES-256-CBC\n" +
		"data-ciphers AES-256-GCM:AES-256-CBC\nreneg-sec 2592000\nblock-outside-dns\n"
	const accessAutoBody = "client\ndev tun\nremote vpn.example.test 1194 udp\nremote vpn.example.test 443 tcp\n" +
		"remote-cert-tls server\ntls-version-min 1.3\nreneg-sec 604800\ntun-mtu 1420\n" +
		"cipher AES-256-CBC\npush-peer-info\nverb 3\n"
	const accessLockedBody = "client\ndev tun\nremote vpn.example.test 1194 udp\nremote-cert-tls server\n" +
		"auth-user-pass\nsetenv CLIENT_CERT 0\ncipher AES-256-CBC\npush-peer-info\n"

	for _, tc := range []struct {
		name    string
		body    string
		legacy  Options
		generic Options
		express bool
	}{
		{
			name:    "ProtonVPN exact CN",
			body:    protonBody + ca + tlsCrypt,
			legacy:  Options{ProtonVPNServerName: testkit.TestServerName, AllowPasswordOnly: true, Credentials: creds},
			generic: Options{AllowCompatHints: true, AllowPasswordOnly: true, ServerTrustMode: ServerTrustCommonName, ServerName: testkit.TestServerName, Credentials: creds},
		},
		{
			name:    "ProtonVPN remote IP SAN",
			body:    protonBody + ca + tlsCrypt,
			legacy:  Options{ProtonVPNVerifyIP: true, AllowPasswordOnly: true, Credentials: creds},
			generic: Options{AllowCompatHints: true, AllowPasswordOnly: true, ServerTrustMode: ServerTrustRemoteIPSAN, Credentials: creds},
		},
		{
			name:    "ExpressVPN UDP manual",
			body:    expressBody + mutualTLS + tlsAuth,
			legacy:  Options{ExpressVPNManual: true, Credentials: creds},
			generic: Options{AllowCompatHints: true, AllowLegacyUDPFragmentation: true, AllowCNPrefixFallback: true, Credentials: creds},
			express: true,
		},
		{
			name:    "Pritunl export",
			body:    pritunlBody + mutualTLS,
			legacy:  Options{PritunlServerName: testkit.TestServerName},
			generic: Options{AllowCompatHints: true, ServerTrustMode: ServerTrustCommonName, ServerName: testkit.TestServerName},
		},
		{
			name:    "Access Server auto-login",
			body:    accessAutoBody + mutualTLS,
			legacy:  Options{AccessServerName: "OpenVPN Server"},
			generic: Options{AllowCompatHints: true, ServerTrustMode: ServerTrustCommonName, ServerName: "OpenVPN Server"},
		},
		{
			name:    "Access Server locked password-only",
			body:    accessLockedBody + ca,
			legacy:  Options{AccessServerName: "OpenVPN Server", AllowPasswordOnly: true, Credentials: creds},
			generic: Options{AllowCompatHints: true, AllowPasswordOnly: true, ServerTrustMode: ServerTrustCommonName, ServerName: "OpenVPN Server", Credentials: creds},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.legacy.ValidateImportPolicy(); err != nil {
				t.Fatalf("legacy ValidateImportPolicy: %v", err)
			}
			if err := tc.generic.ValidateImportPolicy(); err != nil {
				t.Fatalf("generic ValidateImportPolicy: %v", err)
			}
			legacyCfg, legacyWarn, err := Parse(strings.NewReader(tc.body), tc.legacy)
			if err != nil {
				t.Fatalf("legacy Parse: %v", err)
			}
			genericCfg, genericWarn, err := Parse(strings.NewReader(tc.body), tc.generic)
			if err != nil {
				t.Fatalf("generic Parse: %v", err)
			}
			if len(legacyCfg.Endpoints) != len(genericCfg.Endpoints) ||
				legacyCfg.RemoteRandom != genericCfg.RemoteRandom ||
				legacyCfg.RekeyInterval != genericCfg.RekeyInterval ||
				legacyCfg.DisableTimedRekey != genericCfg.DisableTimedRekey ||
				legacyCfg.TLS.RequireServerUsage != genericCfg.TLS.RequireServerUsage ||
				legacyCfg.TLS.AllowPasswordOnly != genericCfg.TLS.AllowPasswordOnly ||
				legacyCfg.TLS.MinVersion != genericCfg.TLS.MinVersion ||
				legacyCfg.Control.Mode != genericCfg.Control.Mode ||
				legacyCfg.Control.Direction != genericCfg.Control.Direction ||
				legacyCfg.Control.Digest != genericCfg.Control.Digest ||
				!slices.Equal(legacyCfg.DataCiphers, genericCfg.DataCiphers) {
				t.Fatalf("config divergence:\nlegacy:  %+v\ngeneric: %+v", legacyCfg, genericCfg)
			}
			for i := range legacyCfg.Endpoints {
				le, ge := legacyCfg.Endpoints[i], genericCfg.Endpoints[i]
				if tc.express {
					if le.ExpressVPNFragmentSize != 1300 || le.FragmentSize != 0 ||
						ge.ExpressVPNFragmentSize != 0 || ge.FragmentSize != 1300 || !ge.UncompressedLZO {
						t.Fatalf("unexpected ExpressVPN framing mapping: legacy=%+v generic=%+v", le, ge)
					}
					le.ExpressVPNFragmentSize, ge.FragmentSize, ge.UncompressedLZO = 0, 0, false
				}
				if le != ge {
					t.Fatalf("endpoint[%d] divergence:\nlegacy:  %+v\ngeneric: %+v", i, le, ge)
				}
			}
			if !slices.Equal(legacyWarn, genericWarn) {
				t.Fatalf("warnings divergence:\nlegacy:  %v\ngeneric: %v", legacyWarn, genericWarn)
			}
			for _, pair := range []struct {
				label string
				cfg   client.Config
				opts  Options
			}{
				{"legacy", legacyCfg, tc.legacy},
				{"generic", genericCfg, tc.generic},
			} {
				c, err := client.New(pair.cfg)
				if err != nil {
					t.Fatalf("%s client.New: %v", pair.label, err)
				}
				c.Close()
				report, err := InspectWithOptions(strings.NewReader(tc.body), pair.opts)
				if err != nil || report.Incomplete {
					t.Fatalf("%s InspectWithOptions: report=%+v err=%v", pair.label, report, err)
				}
				for _, entry := range report.Entries {
					if entry.Capability == Rejected || entry.Capability == PolicyDisabled {
						t.Fatalf("%s InspectWithOptions rejected directive: %+v", pair.label, entry)
					}
				}
				raw, err := json.Marshal(report)
				if err != nil {
					t.Fatal(err)
				}
				for _, secret := range []string{"fixture-user", "fixture-secret-password", "synthetic-id", "synthetic-name"} {
					if strings.Contains(string(raw), secret) {
						t.Fatalf("%s InspectWithOptions leaked secret %q", pair.label, secret)
					}
				}
			}
		})
	}
}

func TestCapabilityImportOptionConflicts(t *testing.T) {
	conflictCases := []struct {
		name      string
		opts      Options
		code      Code
		directive string
	}{
		{"common-name without name", Options{ServerTrustMode: ServerTrustCommonName}, CodeConflict, "verify-x509-name"},
		{"remote-ip-san with name", Options{ServerTrustMode: ServerTrustRemoteIPSAN, ServerName: "example"}, CodeConflict, "verify-x509-name"},
		{"auto trust with name", Options{ServerName: "example"}, CodeConflict, "verify-x509-name"},
		{"unknown trust mode", Options{ServerTrustMode: ServerTrustMode("unknown")}, CodeValue, "verify-x509-name"},
		{"control char server name", Options{ServerTrustMode: ServerTrustCommonName, ServerName: "bad\x00name"}, CodeValue, "verify-x509-name"},
		{"legacy express + compat hints", Options{AllowCompatHints: true, ExpressVPNManual: true}, CodeConflict, "verify-x509-name"},
		{"legacy express + udp frag", Options{AllowLegacyUDPFragmentation: true, ExpressVPNManual: true}, CodeConflict, "verify-x509-name"},
		{"legacy express + stub framing", Options{AllowStubFraming: true, ExpressVPNManual: true}, CodeConflict, "verify-x509-name"},
		{"legacy express + cn prefix", Options{AllowCNPrefixFallback: true, ExpressVPNManual: true}, CodeConflict, "verify-x509-name"},
		{"legacy proton + server trust", Options{ProtonVPNServerName: "vpn.example.test", ServerTrustMode: ServerTrustRemoteIPSAN}, CodeConflict, "verify-x509-name"},
		{"legacy proton ip + compat hints", Options{ProtonVPNVerifyIP: true, AllowCompatHints: true}, CodeConflict, "verify-x509-name"},
		{"legacy access + stub framing", Options{AccessServerName: "OpenVPN Server", AllowStubFraming: true}, CodeConflict, "verify-x509-name"},
		{"legacy pritunl + cn prefix", Options{PritunlServerName: "vpn.example.test", AllowCNPrefixFallback: true}, CodeConflict, "verify-x509-name"},
		{"two legacy modes proton+access", Options{ProtonVPNServerName: "vpn.example.test", AccessServerName: "OpenVPN Server"}, CodeConflict, "verify-x509-name"},
		{"two legacy modes pritunl+express", Options{PritunlServerName: "vpn.example.test", ExpressVPNManual: true}, CodeConflict, "verify-x509-name"},
		{"legacy pritunl + password only", Options{PritunlServerName: "vpn.example.test", AllowPasswordOnly: true}, CodeConflict, "verify-x509-name"},
		{"legacy express + password only", Options{ExpressVPNManual: true, AllowPasswordOnly: true}, CodeConflict, "verify-x509-name"},
	}
	for _, tc := range conflictCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, parseErr := Parse(nil, tc.opts)
			_, inspectErr := InspectWithOptions(nil, tc.opts)
			for _, err := range []error{tc.opts.ValidateImportPolicy(), parseErr, inspectErr} {
				var diag *Diagnostic
				if !errors.As(err, &diag) || diag.Code != tc.code || diag.Directive != tc.directive {
					t.Fatalf("expected %s (%s) before reading input, got %v", tc.code, tc.directive, err)
				}
			}
		})
	}

	t.Run("root and resolver conflict", func(t *testing.T) {
		root, err := os.OpenRoot(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		defer root.Close()
		opts := Options{
			Root: root,
			Resolver: func(string) (fs.File, error) {
				t.Fatal("resolver should not run when options conflict")
				return nil, nil
			},
		}
		_, _, parseErr := Parse(nil, opts)
		_, inspectErr := InspectWithOptions(nil, opts)
		for _, err := range []error{opts.ValidateImportPolicy(), parseErr, inspectErr} {
			var diag *Diagnostic
			if !errors.As(err, &diag) || diag.Code != CodeConflict || diag.Directive != "" {
				t.Fatalf("expected root/resolver conflict, got %v", err)
			}
		}
	})
}
