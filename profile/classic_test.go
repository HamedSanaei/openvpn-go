package profile

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestStrictProfileExplicitAES192(t *testing.T) {
	pki := testkit.NewPKI(t)
	mat := inlinePKI(pki)
	source := testProfile + "data-ciphers AES-192-GCM:AES-256-GCM\n" + mat
	cfg, warnings, err := Parse(strings.NewReader(source), Options{})
	if err != nil || len(warnings) != 0 {
		t.Fatalf("Parse = %v, warnings %v", err, warnings)
	}
	if !slices.Equal(cfg.DataCiphers, []string{crypt.AES192GCM, crypt.AES256GCM}) ||
		cfg.Endpoints[0].ClassicKM2 || cfg.Endpoints[0].DataCipherFallback != "" {
		t.Fatalf("strict explicit AES-192 profile = ciphers %v endpoint %+v", cfg.DataCiphers, cfg.Endpoints[0])
	}
	c, err := client.New(cfg)
	if err != nil {
		t.Fatalf("client.New = %v", err)
	}
	c.Close()
	report, err := InspectWithOptions(strings.NewReader(source), Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range report.Entries {
		if entry.Capability != Supported {
			t.Fatalf("strict explicit AES-192 inspection rejected entry: %+v", entry)
		}
	}

	// Omission preserves the default modern offer and never enables classic mode.
	cfg, _, err = Parse(strings.NewReader(testProfile+mat), Options{})
	if err != nil || cfg.DataCiphers != nil || cfg.Endpoints[0].ClassicKM2 {
		t.Fatalf("default strict profile = ciphers %v endpoint %+v err %v", cfg.DataCiphers, cfg.Endpoints[0], err)
	}
	for _, tc := range []struct {
		name, line, directive string
	}{
		{"fallback", "data-ciphers-fallback AES-256-GCM\n", "data-ciphers-fallback"},
		{"ncp-ciphers", "ncp-ciphers AES-256-GCM:AES-128-GCM\n", "ncp-ciphers"},
	} {
		source := testProfile + tc.line + mat
		assertFailure(t, source, Options{}, CodeUnsupported, tc.directive, 4)
		report, err := InspectWithOptions(strings.NewReader(source), Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(report.Entries, func(entry CapabilityEntry) bool {
			return entry.Line == 4 && entry.Directive == tc.directive &&
				entry.Capability == PolicyDisabled && entry.Code == CodeUnsupported
		}) {
			t.Fatalf("Inspect did not mark %s policy-disabled: %+v", tc.name, report)
		}
	}
}

func TestModernDuplicateCipherListLastValidWins(t *testing.T) {
	pki := testkit.NewPKI(t)
	mat := inlinePKI(pki)
	const offers = "data-ciphers AES-256-GCM\ndata-ciphers AES-192-GCM:AES-128-GCM\n"
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"strict", Options{}},
		{"generic-policy", Options{AllowCompatHints: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := testProfile + offers + mat
			cfg, warnings, err := Parse(strings.NewReader(source), tc.opts)
			if err != nil || len(warnings) != 0 {
				t.Fatalf("Parse = %v, warnings %v", err, warnings)
			}
			if !slices.Equal(cfg.DataCiphers, []string{crypt.AES192GCM, crypt.AES128GCM}) ||
				len(cfg.Endpoints) != 1 || cfg.Endpoints[0].ClassicKM2 || cfg.Endpoints[0].DataCipherFallback != "" {
				t.Fatalf("modern duplicate profile = ciphers %v endpoint %+v", cfg.DataCiphers, cfg.Endpoints)
			}
			c, err := client.New(cfg)
			if err != nil {
				t.Fatalf("client.New = %v", err)
			}
			c.Close()
			report, err := InspectWithOptions(strings.NewReader(source), tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range []int{4, 5} {
				if !slices.Contains(report.Entries, CapabilityEntry{Line: line, Directive: "data-ciphers", Capability: Supported}) {
					t.Fatalf("Inspect missing supported data-ciphers at line %d: %+v", line, report.Entries)
				}
			}
		})
	}

	// Every repeated assignment is still validated at its own line.
	source := testProfile + "data-ciphers AES-256-GCM\ndata-ciphers AES-256-CBC\n" + mat
	_, _, parseErr := Parse(strings.NewReader(source), Options{})
	var diag *Diagnostic
	if !errors.As(parseErr, &diag) || diag.Code != CodeUnsupported ||
		diag.Directive != "data-ciphers" || diag.Line != 5 {
		t.Fatalf("invalid repeated modern offer = %v; want unsupported data-ciphers at line 5", parseErr)
	}
	report, inspectErr := InspectWithOptions(strings.NewReader(source), Options{})
	if inspectErr != nil {
		t.Fatal(inspectErr)
	}
	if !slices.ContainsFunc(report.Entries, func(entry CapabilityEntry) bool {
		return entry.Line == 5 && entry.Directive == "data-ciphers" &&
			entry.Capability == PolicyDisabled && entry.Code == CodeUnsupported
	}) {
		t.Fatalf("Inspect did not report invalid repeated offer: %+v", report.Entries)
	}
}

func TestClassicProfileImportPolicy(t *testing.T) {
	pki := testkit.NewPKI(t)
	mat := inlinePKI(pki)
	classic := Options{ClassicKM2: true}
	for _, tc := range []struct {
		name     string
		body     string
		ciphers  []string
		fallback string
	}{
		{"classic-default-offer", "", nil, ""},
		{"ncp-ciphers-and-fallback", "ncp-ciphers AES-256-GCM:AES-192-GCM:AES-128-GCM\ndata-ciphers-fallback AES-192-GCM\n",
			[]string{crypt.AES256GCM, crypt.AES192GCM, crypt.AES128GCM}, crypt.AES192GCM},
		{"data-ciphers-aes192-and-fallback", "data-ciphers AES-192-GCM:AES-256-GCM\ndata-ciphers-fallback AES-256-GCM\n",
			[]string{crypt.AES192GCM, crypt.AES256GCM}, crypt.AES256GCM},
		{"ncp-ciphers-single-aes128", "ncp-ciphers AES-128-GCM\n", []string{crypt.AES128GCM}, ""},
		{"ncp-ciphers-single-aes192-fallback", "ncp-ciphers AES-192-GCM\ndata-ciphers-fallback AES-192-GCM\n",
			[]string{crypt.AES192GCM}, crypt.AES192GCM},
		{"data-ciphers-single-aes256-fallback", "data-ciphers AES-256-GCM\ndata-ciphers-fallback AES-256-GCM\n",
			[]string{crypt.AES256GCM}, crypt.AES256GCM},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := testProfile + tc.body + "remote second.example.test\n" + mat
			cfg, warnings, err := Parse(strings.NewReader(source), classic)
			if err != nil || len(warnings) != 0 {
				t.Fatalf("Parse = %v, warnings %v", err, warnings)
			}
			if !slices.Equal(cfg.DataCiphers, tc.ciphers) {
				t.Fatalf("DataCiphers = %v; want %v", cfg.DataCiphers, tc.ciphers)
			}
			if len(cfg.Endpoints) != 2 {
				t.Fatalf("endpoints = %+v", cfg.Endpoints)
			}
			for _, endpoint := range cfg.Endpoints {
				if !endpoint.ClassicKM2 || endpoint.DataCipherFallback != tc.fallback ||
					endpoint.FixedAEAD != "" || endpoint.FixedAEADDataV1 {
					t.Fatalf("classic endpoint = %+v", endpoint)
				}
			}
			c, err := client.New(cfg)
			if err != nil {
				t.Fatalf("client.New = %v", err)
			}
			c.Close()
			report, err := InspectWithOptions(strings.NewReader(source), classic)
			if err != nil {
				t.Fatal(err)
			}
			for _, entry := range report.Entries {
				if entry.Capability != Supported {
					t.Fatalf("Inspect rejected accepted classic profile: %+v", entry)
				}
			}
		})
	}

	// Provider selections remain mutually exclusive with the explicit classic policy.
	for _, tc := range []struct {
		name string
		edit func(*Options)
	}{
		{"proton-name", func(o *Options) { o.ProtonVPNServerName = "vpn.example.test" }},
		{"proton-ip", func(o *Options) { o.ProtonVPNVerifyIP = true }},
		{"express", func(o *Options) { o.ExpressVPNManual = true }},
		{"access", func(o *Options) { o.AccessServerName = "vpn.example.test" }},
		{"pritunl", func(o *Options) { o.PritunlServerName = "vpn.example.test" }},
	} {
		t.Run("provider-conflict/"+tc.name, func(t *testing.T) {
			opts := Options{ClassicKM2: true}
			tc.edit(&opts)
			for _, err := range []error{func() error { return opts.ValidateImportPolicy() }(),
				func() error { _, _, err := Parse(nil, opts); return err }(),
				func() error { _, err := InspectWithOptions(nil, opts); return err }()} {
				var diag *Diagnostic
				if !errors.As(err, &diag) || diag.Code != CodeConflict {
					t.Fatalf("classic + %s conflict = %v; want %s", tc.name, err, CodeConflict)
				}
			}
		})
	}

	// Generic server trust policy composes with classic mode.
	if err := (Options{ClassicKM2: true, ServerTrustMode: ServerTrustCommonName,
		ServerName: testkit.TestServerName}).ValidateImportPolicy(); err != nil {
		t.Fatalf("classic + generic trust policy rejected: %v", err)
	}
}

func TestClassicProfileRejectionsAndInspectParity(t *testing.T) {
	pki := testkit.NewPKI(t)
	mat := inlinePKI(pki)
	classic := Options{ClassicKM2: true}
	for _, tc := range []struct {
		name, body, directive string
		code                  Code
		line                  int
	}{
		{"ncp-chacha", "ncp-ciphers CHACHA20-POLY1305\n", "ncp-ciphers", CodeUnsupported, 4},
		{"data-chacha", "data-ciphers AES-256-GCM:CHACHA20-POLY1305\n", "data-ciphers", CodeUnsupported, 4},
		{"ncp-mixed-chacha", "ncp-ciphers AES-256-GCM:CHACHA20-POLY1305\n", "ncp-ciphers", CodeUnsupported, 4},
		{"data-cbc", "data-ciphers AES-256-GCM:AES-256-CBC\n", "data-ciphers", CodeUnsupported, 4},
		{"data-duplicate-entry", "data-ciphers AES-256-GCM:AES-256-GCM\n", "data-ciphers", CodeUnsupported, 4},
		{"data-five-entries", "data-ciphers AES-256-GCM:AES-192-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-GCM\n", "data-ciphers", CodeUnsupported, 4},
		{"duplicate-data-ciphers", "data-ciphers AES-256-GCM\ndata-ciphers AES-128-GCM\n", "data-ciphers", CodeConflict, 5},
		{"duplicate-ncp-ciphers", "ncp-ciphers AES-256-GCM\nncp-ciphers AES-128-GCM\n", "ncp-ciphers", CodeConflict, 5},
		{"data-and-ncp-duplicate", "data-ciphers AES-256-GCM\nncp-ciphers AES-128-GCM\n", "ncp-ciphers", CodeConflict, 5},
		{"fallback-chacha", "data-ciphers-fallback CHACHA20-POLY1305\n", "data-ciphers-fallback", CodeUnsupported, 4},
		{"fallback-cbc", "data-ciphers-fallback AES-256-CBC\n", "data-ciphers-fallback", CodeUnsupported, 4},
		{"fallback-unsupported", "data-ciphers-fallback AES-192-CCM\n", "data-ciphers-fallback", CodeUnsupported, 4},
		{"duplicate-fallback", "data-ciphers-fallback AES-256-GCM\ndata-ciphers-fallback AES-128-GCM\n", "data-ciphers-fallback", CodeConflict, 5},
		{"fallback-excluded-explicit", "data-ciphers AES-192-GCM\ndata-ciphers-fallback AES-256-GCM\n", "data-ciphers-fallback", CodeConflict, 5},
		{"fallback-excluded-default-explicit", "data-ciphers AES-192-GCM:AES-128-GCM\ndata-ciphers-fallback AES-256-GCM\n", "data-ciphers-fallback", CodeConflict, 5},
		{"fallback-excluded-aes192", "data-ciphers AES-256-GCM:AES-128-GCM\ndata-ciphers-fallback AES-192-GCM\n", "data-ciphers-fallback", CodeConflict, 5},
		{"compat-fixed-aead", "compat-fixed-aead AES-256-GCM\n", "compat-fixed-aead", CodeUnsupported, 4},
		{"compat-fixed-aead-v1", "compat-fixed-aead-v1 AES-256-GCM\n", "compat-fixed-aead-v1", CodeUnsupported, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := testProfile + tc.body + mat
			_, _, parseErr := Parse(strings.NewReader(source), classic)
			var diag *Diagnostic
			if !errors.As(parseErr, &diag) || diag.Code != tc.code || diag.Directive != tc.directive || diag.Line != tc.line {
				t.Fatalf("Parse error = %v; want %s (%s) at line %d", parseErr, tc.code, tc.directive, tc.line)
			}
			report, inspectErr := InspectWithOptions(strings.NewReader(source), classic)
			if inspectErr != nil {
				t.Fatalf("InspectWithOptions error = %v", inspectErr)
			}
			if !slices.ContainsFunc(report.Entries, func(entry CapabilityEntry) bool {
				return entry.Line == tc.line && entry.Directive == tc.directive && entry.Code == tc.code &&
					(entry.Capability == Rejected || entry.Capability == PolicyDisabled)
			}) {
				t.Fatalf("Inspect report does not match Parse diagnostic %v: %+v", diag, report)
			}
		})
	}
}

func TestClassicProfileRejectsLegacyFraming(t *testing.T) {
	pki := testkit.NewPKI(t)
	mat := inlinePKI(pki)
	t.Run("comp-lzo", func(t *testing.T) {
		source := testProfile + "comp-lzo no\n" + mat
		opts := Options{ClassicKM2: true, AllowCompatHints: true}
		_, _, err := Parse(strings.NewReader(source), opts)
		var diag *Diagnostic
		if !errors.As(err, &diag) || diag.Code != CodeConflict || diag.Directive != "comp-lzo" || diag.Line != 4 {
			t.Fatalf("classic + comp-lzo = %v; want conflict at comp-lzo", err)
		}
		report, inspectErr := InspectWithOptions(strings.NewReader(source), opts)
		if inspectErr != nil {
			t.Fatal(inspectErr)
		}
		if !slices.ContainsFunc(report.Entries, func(entry CapabilityEntry) bool {
			return entry.Line == 4 && entry.Directive == "comp-lzo" && entry.Capability == Rejected && entry.Code == CodeConflict
		}) {
			t.Fatalf("Inspect did not reject classic comp-lzo: %+v", report)
		}
	})
	t.Run("fragment", func(t *testing.T) {
		creds := &client.Credentials{Username: "fixture", Password: "fixture"}
		source := "client\ndev tun\nremote vpn.example.test\n" +
			"remote-cert-tls server\nverify-x509-name test-server- name-prefix\nauth-user-pass\n" +
			"fragment 1300\ncomp-lzo no\n" + section("tls-auth", staticFixture()) + mat
		opts := Options{ClassicKM2: true, AllowCompatHints: true, AllowLegacyUDPFragmentation: true,
			AllowCNPrefixFallback: true, Credentials: creds}
		_, _, err := Parse(strings.NewReader(source), opts)
		var diag *Diagnostic
		if !errors.As(err, &diag) || diag.Code != CodeConflict || diag.Directive != "fragment" || diag.Line != 7 {
			t.Fatalf("classic + fragment = %v; want conflict at fragment", err)
		}
		report, inspectErr := InspectWithOptions(strings.NewReader(source), opts)
		if inspectErr != nil {
			t.Fatal(inspectErr)
		}
		if !slices.ContainsFunc(report.Entries, func(entry CapabilityEntry) bool {
			return entry.Line == 7 && entry.Directive == "fragment" && entry.Capability == Rejected && entry.Code == CodeConflict
		}) {
			t.Fatalf("Inspect did not reject classic fragment: %+v", report)
		}
	})
}

func TestClassicProfileFixedDirectiveConflictPreservesModernFixedImport(t *testing.T) {
	pki := testkit.NewPKI(t)
	mat := inlinePKI(pki)
	// Existing fixed-policy profiles remain usable without ClassicKM2.
	fixed := testProfile + "compat-fixed-aead AES-256-GCM\n" + mat
	if cfg, _, err := Parse(strings.NewReader(fixed), Options{}); err != nil ||
		cfg.Endpoints[0].FixedAEAD != crypt.AES256GCM || cfg.Endpoints[0].ClassicKM2 {
		t.Fatalf("modern fixed profile = %+v, %v", cfg.Endpoints, err)
	}
	_, _, err := Parse(strings.NewReader(fixed), Options{ClassicKM2: true})
	var diag *Diagnostic
	if !errors.As(err, &diag) || diag.Code != CodeUnsupported || diag.Directive != "compat-fixed-aead" {
		t.Fatalf("classic + fixed = %v; want unsupported fixed directive", err)
	}
}
