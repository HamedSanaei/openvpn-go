// Package architecture_test checks the production build graph before CI
// builds the SDK. Test-only peers and fixtures can exercise both roles.
package architecture_test

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

const module = "github.com/hamedsanaei/openvpn-go/"

// Direct non-standard imports allowed by ADR 0011. Every local dependency
// is checked in turn, so a new intermediate package cannot hide a back edge.
var imports = map[string][]string{
	"client": {
		"internal/cleanup", "internal/control", "internal/crypt", "internal/data",
		"internal/failover", "internal/hostname", "internal/observability",
		"internal/session", "internal/tlscontrol", "transport", "tunnel",
	},
	"server": {
		"internal/cleanup", "internal/control", "internal/crypt", "internal/data",
		"internal/observability", "internal/tlscontrol", "internal/wire", "transport", "tunnel",
	},
	"profile": {
		"client", "internal/control", "internal/crypt", "internal/tlscontrol", "internal/pemutil", "tunnel",
	},
	"internal/session": {
		"internal/control", "internal/crypt", "internal/data", "internal/mss", "internal/observability",
		"internal/tlscontrol", "transport", "tunnel",
	},
	"internal/tlscontrol": {
		"internal/control", "internal/crypt", "internal/httpsurl", "internal/observability",
		"internal/pemutil", "tunnel",
	},
	"internal/control":       {"internal/observability", "internal/pemutil", "internal/wire", "transport"},
	"internal/data":          {"internal/crypt", "internal/wire"},
	"internal/crypt":         {"golang.org/x/crypto/chacha20poly1305"},
	"internal/wire":          {},
	"internal/mss":           {},
	"transport":              {},
	"tunnel":                 {},
	"internal/cleanup":       {},
	"internal/failover":      {},
	"internal/hostname":      {},
	"internal/httpsurl":      {},
	"internal/observability": {},
	"internal/pemutil":       {},
}

func allowed(from, to string) bool {
	return slices.Contains(imports[from], to)
}

func TestProductionImports(t *testing.T) {
	// Let the Go build system resolve platform constraints, aliases and
	// transitive dependencies. Omit -test so only linked SDK code counts.
	cmd := exec.CommandContext(t.Context(), "go", "list", "-mod=readonly", "-deps", "-json=ImportPath,Imports,Standard,Module",
		"./client", "./server", "./profile", "./transport", "./tunnel", "./internal/session",
		"./internal/tlscontrol", "./internal/control", "./internal/data", "./internal/mss", "./internal/crypt", "./internal/wire")
	cmd.Dir = "../.."
	cmd.Env = append(cmd.Environ(), "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("list SDK dependencies: %v\n%s", err, stderr.String())
	}
	standard := make(map[string]bool)
	decoder := json.NewDecoder(bytes.NewReader(out))
	for decoder.More() {
		var pkg struct {
			ImportPath string
			Imports    []string
			Standard   bool
			Module     *struct{ Path string }
		}
		if err := decoder.Decode(&pkg); err != nil {
			t.Fatal(err)
		}
		// go list -deps emits dependencies before their importers.
		if pkg.Standard {
			standard[pkg.ImportPath] = true
			continue
		}
		from, local := strings.CutPrefix(pkg.ImportPath, module)
		if !local {
			if pkg.Module == nil || (pkg.Module.Path != "golang.org/x/crypto" && pkg.Module.Path != "golang.org/x/sys") {
				t.Errorf("unreviewed SDK dependency %s", pkg.ImportPath)
			}
			continue
		}
		if _, known := imports[from]; !known {
			t.Errorf("unclassified SDK package %s", from)
		}
		for _, path := range pkg.Imports {
			if !standard[path] && !allowed(from, strings.TrimPrefix(path, module)) {
				t.Errorf("forbidden production import %s -> %s (ADR 0011)", from, path)
			}
		}
	}
}

func TestForbiddenImports(t *testing.T) {
	for _, edge := range [][2]string{
		{"client", "server"}, {"server", "client"}, {"server", "internal/session"},
		{"internal/control", "server"}, {"internal/tlscontrol", "client"},
		{"internal/mss", "internal/session"}, {"internal/mss", "transport"},
		{"internal/crypt", "internal/data"}, {"internal/wire", "transport"},
		{"internal/data", "internal/testkit"}, {"transport", "integrations/xray"},
		{"server", "profile"}, {"client", "integrations/netstack"}, {"server", "example.org/panel"},
		{"profile", "server"}, {"profile", "internal/session"},
	} {
		if allowed(edge[0], edge[1]) {
			t.Errorf("accepted forbidden import %s -> %s", edge[0], edge[1])
		}
	}
}

func TestAllowedProfileImports(t *testing.T) {
	for _, dependency := range []string{"client", "internal/control", "internal/tlscontrol", "tunnel"} {
		if !allowed("profile", dependency) {
			t.Errorf("rejected reviewed profile dependency %s", dependency)
		}
	}
}
