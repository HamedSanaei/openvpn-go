package profile

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
)

func TestInspectEnumeratesAndRedacts(t *testing.T) {
	text := "client\nremote private.example 443 tcp\nverb 3\ncompress lzo\nsynthetic-unknown confidential\nallow-compression yes\n<auth-user-pass>\nsecret-user\nsecret-password\n</auth-user-pass>\n<secret>\nINLINE-MATERIAL\n</secret>\nup /private/script\nca /private/ca\n"
	report, err := Inspect(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	want := []CapabilityEntry{
		{1, "client", Supported, ""}, {2, "remote", Supported, ""}, {3, "verb", Ignored, CodeIgnored},
		{4, "compress", PolicyDisabled, CodeUnsupported}, {5, "", Rejected, CodeUnsupported},
		{6, "allow-compression", PolicyDisabled, CodeUnsupported}, {7, "auth-user-pass", Supported, ""},
		{11, "secret", PolicyDisabled, CodeUnsupported}, {14, "up", PolicyDisabled, CodeUnsupported},
		{15, "ca", Rejected, CodeFile},
	}
	if len(report.Entries) != len(want) {
		t.Fatalf("entries = %+v", report.Entries)
	}
	for i, entry := range report.Entries {
		if entry != want[i] {
			t.Errorf("entry %d = %+v; want %+v", i, entry, want[i])
		}
	}
	json, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"private.example", "synthetic-unknown", "confidential", "secret-user",
		"secret-password", "INLINE-MATERIAL", "/private/script", "/private/ca"} {
		if strings.Contains(string(json), value) {
			t.Fatal("report exposed profile input")
		}
	}
}

func TestInspectDisabledRegistry(t *testing.T) {
	for name, rule := range directives {
		if rule.enabled(importPolicy{}) {
			continue
		}
		report, err := Inspect(strings.NewReader(name + " REDACTED_VALUE\n"))
		if err != nil || len(report.Entries) != 1 ||
			report.Entries[0] != (CapabilityEntry{1, name, PolicyDisabled, CodeUnsupported}) {
			t.Fatalf("%s classification = %+v, %v", name, report, err)
		}
	}
}

func TestInspectRecoversAfterMissingBlockRemote(t *testing.T) {
	source := "<connection>\nproto udp\n</connection>\nclient\ndev tun\nremote localhost\n"
	report, err := Inspect(strings.NewReader(source))
	if err != nil {
		t.Fatal(err)
	}
	var missing, recognized bool
	for _, entry := range report.Entries {
		missing = missing || entry.Line == 3 && entry.Directive == "connection" && entry.Code == CodeRequired
		recognized = recognized || entry.Line == 4 && entry.Directive == "client" && entry.Capability == Supported
	}
	if !missing || !recognized {
		t.Fatalf("unexpected inspection recovery: %+v", report.Entries)
	}
	if _, _, err := Parse(strings.NewReader(source), Options{}); err == nil {
		t.Fatal("strict import accepted the incomplete block")
	}
}

func TestInspectSkippedInlineSectionsRequireClosingTag(t *testing.T) {
	for _, inspect := range []func(string) (Report, error){
		func(s string) (Report, error) { return Inspect(strings.NewReader(s)) },
		func(s string) (Report, error) {
			return InspectWithOptions(strings.NewReader(s), Options{ProtonVPNVerifyIP: true})
		},
	} {
		for _, tc := range []struct {
			tail   string
			closed bool
		}{
			{"", false},
			{"</different>", false},
			{"</secret>\n", true},
			{"  </secret>\t\n", true},
		} {
			report, err := inspect("client\n<secret>\nprivate-marker\nremote private-host\n" + tc.tail)
			if err != nil {
				t.Fatal(err)
			}
			want := []CapabilityEntry{{1, "client", Supported, ""}, {2, "secret", PolicyDisabled, CodeUnsupported}}
			if !tc.closed {
				want = append(want, CapabilityEntry{2, "secret", Rejected, CodeSyntax})
			}
			if !slices.Equal(report.Entries, want) || report.Incomplete != !tc.closed {
				t.Fatalf("unexpected report: %+v (incomplete=%v, want %v)", report.Entries, report.Incomplete, !tc.closed)
			}
		}
	}
}

func TestInspectMultiDiagnosticGenericAndExpressVPNParity(t *testing.T) {
	const text = "tls-client\n" + // 1
		"pull\n" + // 2
		"dev tun\n" + // 3
		"remote synthetic-secret-host.invalid 1194 udp\n" + // 4
		"fast-io\n" + // 5
		"comp-lzo no\n" + // 6
		"comp-lzo no\n" + // 7 (duplicate)
		"fragment 1300\n" + // 8
		"fragment 1280\n" + // 9 (duplicate)
		"ns-cert-type server\n" + // 10
		"mssfix 1200\n" + // 11
		"route-method exe\n" + // 12
		"route-delay 2\n" + // 13
		"sndbuf 524288\n" + // 14
		"rcvbuf 524288\n" + // 15
		"cipher AES-256-GCM\n" + // 16
		"verb 3\n" + // 17
		"synthetic-unknown-directive confidential-arg\n" + // 18
		"remote \"unterminated-secret-token\n" + // 19
		"up /private/hook.sh\n" + // 20
		"plugin /private/plugin.so\n" + // 21
		"ca /abs/secret-ca.pem\n" + // 22
		"auth-user-pass secret-auth.txt\n" + // 23
		"<ca>\n" + // 24
		"-----BEGIN CERTIFICATE-----\n" +
		"SYNTHETIC-PEM-BODY\n" +
		"-----END CERTIFICATE-----\n" +
		"</ca>\n" + // 28
		"<secret>\n" + // 29
		"SYNTHETIC-STATIC-SECRET\n" +
		"</secret>\n" // 31

	secrets := []string{
		"synthetic-secret-host", "synthetic-unknown-directive", "confidential-arg",
		"unterminated-secret-token", "/private/hook.sh", "/private/plugin.so",
		"/abs/secret-ca.pem", "secret-auth.txt", "SYNTHETIC-PEM-BODY", "SYNTHETIC-STATIC-SECRET",
	}

	assertRedactedAndOrdered := func(t *testing.T, report Report) {
		t.Helper()
		if report.Incomplete {
			t.Fatalf("complete profile unexpectedly marked incomplete: %+v", report)
		}
		for i := 1; i < len(report.Entries); i++ {
			if report.Entries[i].Line < report.Entries[i-1].Line {
				t.Fatalf("entries not in deterministic ascending line order: %+v", report.Entries)
			}
		}
		encoded, err := json.Marshal(report)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(encoded), `"incomplete"`) {
			t.Fatalf("complete report should omit incomplete field: %s", encoded)
		}
		for _, s := range secrets {
			if strings.Contains(string(encoded), s) {
				t.Fatalf("report leaked secret %q: %s", s, encoded)
			}
		}
	}

	// Generic mode: ExpressVPN-only directives are policy-disabled, auth-user-pass relative path is supported syntax.
	genericReport, err := InspectWithOptions(strings.NewReader(text), Options{})
	if err != nil {
		t.Fatal(err)
	}
	assertRedactedAndOrdered(t, genericReport)
	wantGeneric := []CapabilityEntry{
		{1, "tls-client", Supported, ""},
		{2, "pull", Supported, ""},
		{3, "dev", Supported, ""},
		{4, "remote", Supported, ""},
		{5, "fast-io", PolicyDisabled, CodeUnsupported},
		{6, "comp-lzo", PolicyDisabled, CodeUnsupported},
		{7, "comp-lzo", PolicyDisabled, CodeUnsupported},
		{8, "fragment", PolicyDisabled, CodeUnsupported},
		{9, "fragment", PolicyDisabled, CodeUnsupported},
		{10, "ns-cert-type", PolicyDisabled, CodeUnsupported},
		{11, "mssfix", PolicyDisabled, CodeUnsupported},
		{12, "route-method", PolicyDisabled, CodeUnsupported},
		{13, "route-delay", PolicyDisabled, CodeUnsupported},
		{14, "sndbuf", PolicyDisabled, CodeUnsupported},
		{15, "rcvbuf", PolicyDisabled, CodeUnsupported},
		{16, "cipher", Ignored, CodeIgnored},
		{17, "verb", Ignored, CodeIgnored},
		{18, "", Rejected, CodeUnsupported},
		{19, "remote", Rejected, CodeSyntax},
		{20, "up", PolicyDisabled, CodeUnsupported},
		{21, "plugin", PolicyDisabled, CodeUnsupported},
		{22, "ca", Rejected, CodeFile},
		{23, "auth-user-pass", Supported, ""},
		{24, "ca", Supported, ""},
		{29, "secret", PolicyDisabled, CodeUnsupported},
	}
	if !slices.Equal(genericReport.Entries, wantGeneric) {
		t.Fatalf("generic entries mismatch:\ngot:  %+v\nwant: %+v", genericReport.Entries, wantGeneric)
	}

	// ExpressVPNManual mode: ExpressVPN directives match Parse, duplicates conflict, and file auth-user-pass is policy-disabled.
	expressReport, err := InspectWithOptions(strings.NewReader(text), Options{ExpressVPNManual: true})
	if err != nil {
		t.Fatal(err)
	}
	assertRedactedAndOrdered(t, expressReport)
	wantExpress := []CapabilityEntry{
		{1, "tls-client", Supported, ""},
		{2, "pull", Supported, ""},
		{3, "dev", Supported, ""},
		{4, "remote", Supported, ""},
		{5, "fast-io", Ignored, CodeIgnored},
		{6, "comp-lzo", Supported, ""},
		{7, "comp-lzo", Rejected, CodeConflict},
		{8, "fragment", Supported, ""},
		{9, "fragment", Rejected, CodeConflict},
		{10, "ns-cert-type", Supported, ""},
		{11, "mssfix", Ignored, CodeIgnored},
		{12, "route-method", Ignored, CodeIgnored},
		{13, "route-delay", Ignored, CodeIgnored},
		{14, "sndbuf", Ignored, CodeIgnored},
		{15, "rcvbuf", Ignored, CodeIgnored},
		{16, "cipher", Ignored, CodeIgnored},
		{17, "verb", Ignored, CodeIgnored},
		{18, "", Rejected, CodeUnsupported},
		{19, "remote", Rejected, CodeSyntax},
		{20, "up", PolicyDisabled, CodeUnsupported},
		{21, "plugin", PolicyDisabled, CodeUnsupported},
		{22, "ca", Rejected, CodeFile},
		{23, "auth-user-pass", PolicyDisabled, CodeUnsupported},
		{24, "ca", Supported, ""},
		{29, "secret", PolicyDisabled, CodeUnsupported},
	}
	if !slices.Equal(expressReport.Entries, wantExpress) {
		t.Fatalf("express entries mismatch:\ngot:  %+v\nwant: %+v", expressReport.Entries, wantExpress)
	}

	// Inline <auth-user-pass> under ExpressVPNManual is also policy-disabled without exposing credentials.
	inlineAuth := "client\n<auth-user-pass>\nsynthetic-user\nsynthetic-pass\n</auth-user-pass>\n"
	inlineReport, err := InspectWithOptions(strings.NewReader(inlineAuth), Options{ExpressVPNManual: true})
	if err != nil {
		t.Fatal(err)
	}
	wantInline := []CapabilityEntry{
		{1, "client", Supported, ""},
		{2, "auth-user-pass", PolicyDisabled, CodeUnsupported},
	}
	if !slices.Equal(inlineReport.Entries, wantInline) || inlineReport.Incomplete {
		t.Fatalf("inline auth report = %+v, want %+v", inlineReport, wantInline)
	}
	encoded, _ := json.Marshal(inlineReport)
	if strings.Contains(string(encoded), "synthetic-user") || strings.Contains(string(encoded), "synthetic-pass") {
		t.Fatalf("inline auth report leaked credentials: %s", encoded)
	}
}

func TestInspectMalformedAndUnterminatedSectionsMarkIncomplete(t *testing.T) {
	t.Run("unterminated inline ca swallows subsequent lines", func(t *testing.T) {
		src := "client\nfast-io\n<ca>\nSYNTHETIC-PEM-SECRET\ncomp-lzo yes\n"
		report, err := InspectWithOptions(strings.NewReader(src), Options{})
		if err != nil {
			t.Fatal(err)
		}
		want := []CapabilityEntry{
			{1, "client", Supported, ""},
			{2, "fast-io", PolicyDisabled, CodeUnsupported},
			{3, "ca", Rejected, CodeSyntax},
		}
		if !report.Incomplete || !slices.Equal(report.Entries, want) {
			t.Fatalf("report = %+v, want incomplete %+v", report, want)
		}
		raw, _ := json.Marshal(report)
		if strings.Contains(string(raw), "SYNTHETIC-PEM-SECRET") || !strings.Contains(string(raw), `"incomplete":true`) {
			t.Fatalf("unexpected json: %s", raw)
		}
	})

	t.Run("nested tag inside unterminated ca", func(t *testing.T) {
		src := "client\n<ca>\nSYNTHETIC-CA\n<cert>\nSYNTHETIC-CERT\n</cert>\n"
		report, err := Inspect(strings.NewReader(src))
		if err != nil {
			t.Fatal(err)
		}
		want := []CapabilityEntry{
			{1, "client", Supported, ""},
			{2, "ca", Rejected, CodeSyntax},
			{4, "ca", Rejected, CodeSyntax},
			{6, "ca", Rejected, CodeSyntax},
		}
		if !report.Incomplete || !slices.Equal(report.Entries, want) {
			t.Fatalf("report = %+v, want incomplete %+v", report, want)
		}
	})

	t.Run("unterminated connection preserves proton hook validation", func(t *testing.T) {
		src := "script-security 2\nup /etc/openvpn/update-resolv-conf\n<connection>\nproto udp\nfast-io\n"
		report, err := InspectWithOptions(strings.NewReader(src), Options{ProtonVPNVerifyIP: true})
		if err != nil {
			t.Fatal(err)
		}
		want := []CapabilityEntry{
			{1, "script-security", Rejected, CodeConflict},
			{2, "up", Ignored, CodeIgnored},
			{3, "connection", Supported, ""},
			{3, "connection", Rejected, CodeSyntax},
			{4, "proto", Supported, ""},
			{5, "fast-io", PolicyDisabled, CodeUnsupported},
		}
		if !report.Incomplete || !slices.Equal(report.Entries, want) {
			t.Fatalf("report = %+v, want incomplete %+v", report, want)
		}
	})
}

func TestInspectBoundedEntryCount(t *testing.T) {
	lines := strings.Repeat("verb 3\n", maxInspectEntries+5)
	report, err := Inspect(strings.NewReader(lines))
	var diag *Diagnostic
	if !errors.As(err, &diag) || diag.Code != CodeLimit || diag.Line != maxInspectEntries+1 {
		t.Fatalf("Inspect limit error = %v, want limit_exceeded at line %d", err, maxInspectEntries+1)
	}
	if !report.Incomplete || len(report.Entries) != maxInspectEntries {
		t.Fatalf("report incomplete=%v len=%d, want true and %d", report.Incomplete, len(report.Entries), maxInspectEntries)
	}
	if report.Entries[0].Line != 1 || report.Entries[maxInspectEntries-1].Line != maxInspectEntries {
		t.Fatalf("unexpected entry line range: first=%+v last=%+v", report.Entries[0], report.Entries[maxInspectEntries-1])
	}
}

func TestInspectStrictParseContractAndEdgeCases(t *testing.T) {
	// Conflicting provider options fail identically in InspectWithOptions and Parse.
	conflict := Options{ExpressVPNManual: true, AllowPasswordOnly: true}
	for _, fn := range []func() error{
		func() error { _, err := InspectWithOptions(strings.NewReader("client\n"), conflict); return err },
		func() error { _, _, err := Parse(strings.NewReader("client\n"), conflict); return err },
	} {
		var diag *Diagnostic
		if err := fn(); !errors.As(err, &diag) || diag.Code != CodeConflict {
			t.Fatalf("conflict error = %v, want conflicting_directive", err)
		}
	}

	// Oversized input (>1 MiB) fails identically with CodeLimit.
	oversized := strings.Repeat("a", maxProfile+1)
	for _, fn := range []func() error{
		func() error { _, err := Inspect(strings.NewReader(oversized)); return err },
		func() error { _, _, err := Parse(strings.NewReader(oversized), Options{}); return err },
	} {
		var diag *Diagnostic
		if err := fn(); !errors.As(err, &diag) || diag.Code != CodeLimit {
			t.Fatalf("oversized error = %v, want limit_exceeded", err)
		}
	}

	// Invalid UTF-8 and control characters produce redacted CodeSyntax without exposing bytes.
	badBytes := "client\n\xff\xfeSECRET\nremote example.test\x00\n"
	report, err := Inspect(strings.NewReader(badBytes))
	if err != nil {
		t.Fatal(err)
	}
	wantBad := []CapabilityEntry{
		{1, "client", Supported, ""},
		{2, "", Rejected, CodeSyntax},
		{3, "", Rejected, CodeSyntax},
	}
	if !slices.Equal(report.Entries, wantBad) || report.Incomplete {
		t.Fatalf("bad bytes report = %+v, want %+v", report, wantBad)
	}
	if _, _, err := Parse(strings.NewReader(badBytes), Options{}); err == nil {
		t.Fatal("Parse accepted invalid UTF-8")
	}

	// Contract demonstration: all entries classified Supported can still fail strict Parse
	// on missing required fields, bad PEM material, or unauthorized file references.
	cases := []struct {
		name      string
		profile   string
		opts      Options
		wantCode  Code
		wantField string
	}{
		{
			name:      "missing required ca",
			profile:   "client\ndev tun\nremote vpn.example.test 1194\n",
			opts:      Options{},
			wantCode:  CodeRequired,
			wantField: "ca",
		},
		{
			name:      "invalid inline pem material",
			profile:   "client\ndev tun\nremote vpn.example.test 1194\n<ca>\nNOT-A-CERT\n</ca>\n",
			opts:      Options{},
			wantCode:  CodeMaterial,
			wantField: "ca",
		},
		{
			name:      "unauthorized relative file reference",
			profile:   "client\ndev tun\nremote vpn.example.test 1194\nca ca.pem\n",
			opts:      Options{},
			wantCode:  CodeFile,
			wantField: "ca",
		},
		{
			name: "missing required ExpressVPN fragment",
			profile: "tls-client\npull\ndev tun\nremote vpn.example.test 1194\n" +
				"ns-cert-type server\nverify-x509-name Server- name-prefix\ncomp-lzo no\nauth-user-pass\n",
			opts:      Options{ExpressVPNManual: true, Credentials: &client.Credentials{Username: "u", Password: "p"}},
			wantCode:  CodeRequired,
			wantField: "fragment",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rep, err := InspectWithOptions(strings.NewReader(tc.profile), tc.opts)
			if err != nil || rep.Incomplete {
				t.Fatalf("InspectWithOptions = (%+v, %v)", rep, err)
			}
			for _, entry := range rep.Entries {
				if entry.Capability == Rejected || entry.Capability == PolicyDisabled {
					t.Fatalf("expected directive-clean inspection before strict Parse, got %+v", entry)
				}
			}
			_, _, err = Parse(strings.NewReader(tc.profile), tc.opts)
			var diag *Diagnostic
			if !errors.As(err, &diag) || diag.Code != tc.wantCode || diag.Directive != tc.wantField {
				t.Fatalf("strict Parse = %v, want %s (%s)", err, tc.wantCode, tc.wantField)
			}
		})
	}
}
