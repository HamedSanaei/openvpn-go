package profile

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestExplicitFramingPolicy(t *testing.T) {
	pki := inlinePKI(testkit.NewPKI(t))
	for _, tc := range []struct {
		body string
		size int
		stub client.StubFraming
		lzo  bool
	}{
		{"fragment 256\n", 256, "", false},
		{"fragment 65507\ncomp-lzo no\n", 65507, "", true},
		{"fragment 1200\ncompress stub\n", 1200, client.StubFramingV1, false},
		{"compress stub-v2\nfragment 1000\n", 1000, client.StubFramingV2, false},
		{"proto tcp\ncompress stub-v2\n", 0, client.StubFramingV2, false},
		{"compress stub\n", 0, client.StubFramingV1, false},
	} {
		opts := Options{AllowLegacyUDPFragmentation: tc.size != 0, AllowStubFraming: tc.stub != ""}
		text := testProfile + tc.body + pki
		cfg, warnings, err := Parse(strings.NewReader(text), opts)
		if err != nil || len(warnings) != 0 {
			t.Fatalf("parse %q: %v, warnings %v", tc.body, err, warnings)
		}
		e := cfg.Endpoints[0]
		if e.ExpressVPNFragmentSize != 0 || e.FragmentSize != tc.size || e.StubFraming != tc.stub ||
			e.UncompressedLZO != tc.lzo || e.VerifyX509Name.Mode != "" || e.ServerName != testkit.TestServerName {
			t.Fatal("framing changed the ordinary SAN or endpoint policy")
		}
		c, err := client.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
		report, err := InspectWithOptions(strings.NewReader(text), opts)
		if err != nil || slices.ContainsFunc(report.Entries, func(e CapabilityEntry) bool { return e.Capability != Supported }) {
			t.Fatalf("unexpected inspection for %q: %+v, %v", tc.body, report, err)
		}
	}
}

func TestFramingPolicyRefusesUnsupportedModes(t *testing.T) {
	enabled := Options{AllowLegacyUDPFragmentation: true, AllowStubFraming: true}
	for _, tc := range []struct {
		body string
		opts Options
		code Code
	}{
		{"fragment 1200", Options{}, CodeUnsupported},
		{"compress stub", Options{}, CodeUnsupported},
		{"compress stub-v2", Options{AllowLegacyUDPFragmentation: true}, CodeUnsupported},
		{"compress", enabled, CodeSyntax},
		{"compress migrate", enabled, CodeUnsupported},
		{"compress lz4-v2", enabled, CodeUnsupported},
		{"compress lzo", enabled, CodeUnsupported},
		{"allow-compression asym", enabled, CodeUnsupported},
		{"compress stub-v2\ncompress stub", enabled, CodeConflict},
		{"comp-lzo no\ncompress stub", enabled, CodeConflict},
		{"compress stub-v2\ncomp-lzo no", enabled, CodeConflict},
		{"fragment 1200 mtu", enabled, CodeSyntax},
		{"fragment 255", enabled, CodeValue},
		{"fragment 65508", enabled, CodeValue},
		{"fragment 1300\nremote 127.0.0.1 443 tcp", enabled, CodeValue},
		{"compress stub", Options{ClassicKM2: true, AllowStubFraming: true}, CodeConflict},
	} {
		text := testProfile + tc.body + "\n"
		_, _, err := Parse(strings.NewReader(text), tc.opts)
		var diag *Diagnostic
		if !errors.As(err, &diag) || diag.Code != tc.code {
			t.Fatalf("%q: got %v, want %v", tc.body, err, tc.code)
		}
		report, err := InspectWithOptions(strings.NewReader(text), tc.opts)
		if err != nil || !slices.ContainsFunc(report.Entries, func(e CapabilityEntry) bool {
			return e.Directive == diag.Directive && e.Line == diag.Line && e.Code == tc.code
		}) {
			t.Fatalf("%q: inspection disagrees with Parse: %+v, %v", tc.body, report, err)
		}
	}
}
