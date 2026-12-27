package profile

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestPullFilterProfile(t *testing.T) {
	source := testProfile + "--pull-filter accept 'route 10.42.'\n" +
		"pull-filter ignore \"route \"\npull-filter reject route-gateway\n" +
		"pull-filter ignore sensitive-marker\nroute-nopull\n" + inlinePKI(testkit.NewPKI(t))
	cfg, warnings, err := Parse(strings.NewReader(source), Options{})
	if err != nil || len(warnings) != 0 || !cfg.PushPolicy.RouteNoPull {
		t.Fatalf("policy import: %v, %v", warnings, err)
	}
	for input, want := range map[string]tunnel.PushAction{
		"route 10.42.1.1":        tunnel.PushAccept,
		"route 10.43.1.1":        tunnel.PushIgnore,
		"route-gateway 10.0.0.1": tunnel.PushReject,
		"route-ipv6 fd49::/64":   tunnel.PushAccept,
	} {
		if got := cfg.PushPolicy.PullFilterAction([]byte(input)); got != want {
			t.Errorf("action for %q = %v, want %v", input, got, want)
		}
	}
	report, err := Inspect(strings.NewReader(source))
	if err != nil || report.Incomplete || len(report.Entries) != 11 {
		t.Fatalf("inspection: %+v, %v", report, err)
	}
	for _, entry := range report.Entries {
		if entry.Capability != Supported {
			t.Fatalf("inspection disagrees with parse: %+v", entry)
		}
	}
	raw, err := json.Marshal(report)
	if err != nil || strings.Contains(string(raw), "sensitive-marker") {
		t.Fatal("inspection failed or disclosed a filter argument")
	}
}

func TestPullFilterProfileErrors(t *testing.T) {
	for _, tc := range []struct {
		source, name string
		line         int
		code         Code
	}{
		{"pull-filter ignore", "pull-filter", 1, CodeSyntax},
		{"pull-filter IGNORE sensitive-marker", "pull-filter", 1, CodeValue},
		{"pull-filter ignore ''", "pull-filter", 1, CodeValue},
		{"pull-filter ignore route,up", "pull-filter", 1, CodeValue},
		{"pull-filter accept route 10.", "pull-filter", 1, CodeSyntax},
		{"pull-filter reject " + strings.Repeat("a", 1025), "pull-filter", 1, CodeValue},
		{strings.Repeat("pull-filter ignore route\n", 129), "pull-filter", 129, CodeLimit},
		{"route-nopull yes", "route-nopull", 1, CodeSyntax},
		{"<connection>\npull-filter ignore dns\nremote vpn.example.test\n</connection>", "pull-filter", 2, CodeScope},
		{"<connection>\nroute-nopull\nremote vpn.example.test\n</connection>", "route-nopull", 2, CodeScope},
	} {
		assertFailure(t, tc.source, Options{}, tc.code, tc.name, tc.line)
		report, err := Inspect(strings.NewReader(tc.source))
		want := CapabilityEntry{Line: tc.line, Directive: tc.name, Capability: Rejected, Code: tc.code}
		if err != nil || len(report.Entries) < tc.line || report.Entries[tc.line-1] != want {
			t.Fatalf("inspection did not report %+v: %v", want, err)
		}
	}
}
