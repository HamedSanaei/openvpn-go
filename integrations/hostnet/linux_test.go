//go:build linux

package hostnet

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/tunnel"
	"golang.org/x/sys/unix"
)

func TestFileJournalSurvivesControllerExit(t *testing.T) {
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	first, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := OpenJournal(path); err == nil {
		other.Close()
		t.Fatal("journal lock was shared")
	}
	plan, err := samplePolicy().plan(generation().Control.Tunnel)
	if err != nil || first.Save(plan) != nil {
		first.Close()
		t.Fatal("could not save lease")
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if got, err := second.Load(); err != nil || got == nil || got.Link != plan.Link || len(got.Routes) != 1 {
		t.Fatalf("recovered journal: %+v, %v", got, err)
	}
	if err := second.Delete(); err != nil {
		t.Fatal(err)
	}
	if got, err := second.Load(); err != nil || got != nil {
		t.Fatalf("delete: %v", err)
	}
}

func TestLinuxJournalRejectsSymlinkWrongOwnerAndInsecurePerms(t *testing.T) {
	base := t.TempDir()

	// 1. Fresh directory created via EnsureJournalDir opens with 0700 and survives reopen.
	fresh := filepath.Join(base, "nested", "journal-ovpn0")
	if err := EnsureJournalDir(fresh); err != nil {
		t.Fatalf("EnsureJournalDir(fresh) = %v", err)
	}
	info, err := os.Lstat(fresh)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("fresh dir mode = %v, err=%v", info.Mode(), err)
	}
	j, err := OpenJournal(fresh)
	if err != nil {
		t.Fatalf("OpenJournal(fresh) = %v", err)
	}
	_ = j.Close()

	// 2. Direct symlink pointing to a legitimate 0700 dir must be rejected.
	linkPath := filepath.Join(base, "journal-symlink")
	if err := os.Symlink(fresh, linkPath); err != nil {
		t.Fatal(err)
	}
	if err := EnsureJournalDir(linkPath); !errors.Is(err, ErrJournal) {
		t.Fatalf("EnsureJournalDir(symlink) = %v, want ErrJournal", err)
	}
	if got, err := OpenJournal(linkPath); err == nil || !errors.Is(err, ErrJournal) {
		if got != nil {
			_ = got.Close()
		}
		t.Fatalf("OpenJournal(symlink) = %v, want ErrJournal", err)
	}

	// 3. Symlink as intermediate ancestor must be rejected.
	ancestorChild := filepath.Join(linkPath, "child")
	if err := EnsureJournalDir(ancestorChild); !errors.Is(err, ErrJournal) {
		t.Fatalf("EnsureJournalDir(ancestor-symlink) = %v, want ErrJournal", err)
	}
	if _, err := OpenJournal(ancestorChild); !errors.Is(err, ErrJournal) {
		t.Fatalf("OpenJournal(ancestor-symlink) = %v, want ErrJournal", err)
	}

	// 4. Pre-existing directory with insecure mode (0755/0777) must NOT be silently
	// chmodded and must be rejected by OpenJournal.
	for _, badMode := range []os.FileMode{0755, 0750, 0777} {
		badDir := filepath.Join(base, "bad-"+badMode.String())
		if err := os.Mkdir(badDir, badMode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badDir, badMode); err != nil {
			t.Fatal(err)
		}
		_ = EnsureJournalDir(badDir)
		after, err := os.Lstat(badDir)
		if err != nil {
			t.Fatal(err)
		}
		if after.Mode().Perm() != badMode {
			t.Fatalf("EnsureJournalDir modified permissions of pre-existing dir from %o to %o", badMode, after.Mode().Perm())
		}
		if got, err := OpenJournal(badDir); err == nil || !errors.Is(err, ErrJournal) {
			if got != nil {
				_ = got.Close()
			}
			t.Fatalf("OpenJournal(mode %o) = %v, want ErrJournal", badMode, err)
		}
	}

	// 5. Ownership and special-bit checks fail closed.
	euid := uint32(os.Geteuid())
	if validLinuxJournalStat(euid+1, euid, unix.S_IFDIR|0o700) {
		t.Fatal("wrong UID owner accepted")
	}
	if validLinuxJournalStat(euid, euid, unix.S_IFDIR|0o2700) {
		t.Fatal("setgid 02700 accepted")
	}
	if validLinuxJournalStat(euid, euid, unix.S_IFREG|0o700) {
		t.Fatal("non-directory accepted")
	}
	if !validLinuxJournalStat(euid, euid, unix.S_IFDIR|0o700) {
		t.Fatal("valid 0700 directory owned by euid rejected")
	}
}

func TestLinuxLeaseInIsolatedNamespace(t *testing.T) {
	if os.Getenv("OPENVPN_TEST_HOSTNET") != "1" {
		t.Skip("requires an explicitly isolated network namespace with CAP_NET_ADMIN")
	}
	ctx := t.Context()
	ip := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, ipCommand, args...).CombinedOutput(); err != nil {
			t.Fatalf("isolated ip operation failed: %v %s", err, out)
		}
	}
	ip("link", "add", "testvpn", "type", "dummy")
	t.Cleanup(func() { exec.Command(ipCommand, "link", "delete", "testvpn").Run() })
	ip("link", "set", "testvpn", "up")
	backend, err := LinuxBackend("testvpn", 1050, false)
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{Link: "testvpn", Table: 1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.8.0.9/24")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")}}
	// An already absent table is a valid recovery state.
	if err := backend.Clear(ctx, plan); err != nil {
		t.Fatal(err)
	}
	if err := backend.Apply(ctx, plan); err != nil {
		t.Fatal(err)
	}
	if backend.(linuxBackend).routeAbsent(ctx, plan.Routes[0]) {
		t.Fatal("route absent after commit")
	}
	for range 2 {
		if err := backend.Clear(ctx, plan); err != nil {
			t.Fatal(err)
		}
	}
	if !backend.(linuxBackend).routeAbsent(ctx, plan.Routes[0]) {
		t.Fatal("owned route leaked")
	}
}

func TestLinuxBackendPartialApplyAndRuleCleanupUnit(t *testing.T) {
	// Deterministic command-runner simulation verifying that Apply installs
	// addresses, routes, and narrowly scoped IPv4+IPv6 policy rules, and that
	// failing Apply at EVERY step triggers an idempotent Clear over the full
	// journaled plan without leaking rules, routes or journal state.
	pol := Policy{
		Link:              "testvpn",
		Table:             1050,
		AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24"), netip.MustParsePrefix("fd00:49::/64")},
		RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16"), netip.MustParsePrefix("fd00:50::/48")},
		ExcludeEndpoints:  []netip.Addr{netip.MustParseAddr("198.51.100.10")},
		ManagePolicyRules: true,
	}
	cfg := tunnel.Configuration{
		Topology:    tunnel.TopologySubnet,
		IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		IPv6:        netip.MustParsePrefix("fd00:49::2/64"),
		GatewayIPv6: netip.MustParseAddr("fd00:49::1"),
	}.WithNetworkOptions([]tunnel.Route{
		{Destination: netip.MustParsePrefix("10.9.0.0/24")},
		{Destination: netip.MustParsePrefix("fd00:50::/48")},
	}, tunnel.DNSConfig{})
	gen := client.TunnelGeneration{Number: 1, Control: client.ControlInfo{Tunnel: cfg}}

	// 2 addresses + 4 routes + 4 rules = 10 Apply commands.
	for failStep := 0; failStep < 10; failStep++ {
		t.Run("fail_apply_step_"+string(rune('0'+failStep)), func(t *testing.T) {
			rulesPresent := map[string]bool{}
			routesPresent := map[string]bool{}
			applyCalls := 0
			runner := func(_ context.Context, _ string, args ...string) ([]byte, []byte, int, error) {
				cmd := strings.Join(args, " ")
				switch {
				case strings.Contains(cmd, " add "):
					idx := applyCalls
					applyCalls++
					if idx == failStep {
						return nil, []byte("simulated apply failure"), 2, errors.New("exit status 2")
					}
					if strings.Contains(cmd, " rule add ") {
						rulesPresent[args[0]+" "+args[4]] = true
					} else if strings.Contains(cmd, " route add ") {
						routesPresent[args[0]+" "+args[3]] = true
					}
					return nil, nil, 0, nil
				case strings.Contains(cmd, " rule del "):
					key := args[0] + " " + args[4]
					if !rulesPresent[key] {
						return nil, []byte("RTNETLINK answers: No such file or directory\n"), 2, errors.New("exit status 2")
					}
					delete(rulesPresent, key)
					return nil, nil, 0, nil
				case strings.Contains(cmd, " rule show "):
					// Build JSON only for remaining rules of requested family.
					fam := args[1]
					var items []string
					for key := range rulesPresent {
						if !strings.HasPrefix(key, fam+" ") {
							continue
						}
						pfx := netip.MustParsePrefix(strings.TrimPrefix(key, fam+" "))
						if pfx.IsSingleIP() {
							items = append(items, `{"priority":11050,"src":"all","dst":"`+pfx.Addr().String()+`","table":"1050"}`)
						} else {
							items = append(items, `{"priority":11050,"src":"all","dst":"`+pfx.Addr().String()+`","dstlen":`+string(rune('0'+pfx.Bits()/10))+string(rune('0'+pfx.Bits()%10))+`,"table":"1050"}`)
						}
					}
					return []byte("[" + strings.Join(items, ",") + "]"), nil, 0, nil
				case strings.Contains(cmd, " route del "):
					key := args[0] + " " + args[3]
					if !routesPresent[key] {
						return nil, []byte("RTNETLINK answers: No such file or directory\n"), 2, errors.New("exit status 2")
					}
					delete(routesPresent, key)
					return nil, nil, 0, nil
				case strings.Contains(cmd, " route show "):
					fam := args[1]
					key := fam + " " + args[7]
					if routesPresent[key] {
						return []byte(`[{"dst":"` + args[7] + `"}]`), nil, 0, nil
					}
					return []byte(`[]`), nil, 0, nil
				case strings.Contains(cmd, " address flush "):
					return nil, nil, 0, nil
				default:
					return nil, nil, 1, errors.New("unexpected command: " + cmd)
				}
			}

			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			journal, err := OpenJournal(dir)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			backend, err := newLinuxBackend("testvpn", 1050, false, runner)
			if err != nil {
				t.Fatal(err)
			}
			ctrl, err := New(pol, backend, journal)
			if err != nil {
				t.Fatal(err)
			}
			rb, err := ctrl.Configure(t.Context(), gen)
			if rb != nil || !errors.Is(err, ErrApply) {
				t.Fatalf("Configure step %d = (rb=%v, %v), want ErrApply", failStep, rb != nil, err)
			}
			if ctrl.CleanupError() != nil {
				t.Fatalf("CleanupError after partial Apply step %d = %v", failStep, ctrl.CleanupError())
			}
			if len(rulesPresent) != 0 || len(routesPresent) != 0 {
				t.Fatalf("leaked resources after rollback: rules=%v routes=%v", rulesPresent, routesPresent)
			}
			if pending, err := journal.Load(); err != nil || pending != nil {
				t.Fatalf("journal not cleared after rollback: pending=%+v err=%v", pending, err)
			}
		})
	}
}

func TestLinuxManagedRoutingAndRulesInNamespace(t *testing.T) {
	if os.Getenv("OPENVPN_TEST_HOSTNET") != "1" {
		t.Skip("requires an explicitly isolated network namespace with CAP_NET_ADMIN")
	}
	ctx := t.Context()
	runIP := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, ipCommand, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v failed: %v\n%s", args, err, out)
		}
		return string(out)
	}

	// Provision a physical uplink dummy interface with host main-table routes,
	// plus a dedicated VPN dummy link, inside this isolated namespace.
	runIP("link", "add", "uplink0", "type", "dummy")
	t.Cleanup(func() { exec.Command(ipCommand, "link", "delete", "uplink0").Run() })
	runIP("link", "set", "uplink0", "up")
	runIP("-4", "addr", "add", "198.51.100.2/24", "dev", "uplink0")
	runIP("-6", "addr", "add", "2001:db8::2/64", "dev", "uplink0", "nodad")

	runIP("link", "add", "testvpn", "type", "dummy")
	t.Cleanup(func() { exec.Command(ipCommand, "link", "delete", "testvpn").Run() })
	runIP("link", "set", "testvpn", "up")

	pol := Policy{
		Link:              "testvpn",
		Table:             1050,
		AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24"), netip.MustParsePrefix("fd00:49::/64")},
		RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16"), netip.MustParsePrefix("fd00:50::/48")},
		ExcludeEndpoints:  []netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8::10")},
		ManagePolicyRules: true,
	}
	cfg := tunnel.Configuration{
		Topology:    tunnel.TopologySubnet,
		IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		IPv6:        netip.MustParsePrefix("fd00:49::2/64"),
		IPv6Peer:    netip.MustParseAddr("fd00:49::1"),
		GatewayIPv6: netip.MustParseAddr("fd00:49::1"),
	}.WithNetworkOptions([]tunnel.Route{
		{Destination: netip.MustParsePrefix("10.9.0.0/24")},
		{Destination: netip.MustParsePrefix("fd00:50::/48")},
	}, tunnel.DNSConfig{})
	gen := client.TunnelGeneration{
		Number:   1,
		Endpoint: client.Endpoint{Host: "198.51.100.10", Port: 1194},
		Control:  client.ControlInfo{Tunnel: cfg},
	}

	jDir := t.TempDir()
	if err := os.Chmod(jDir, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(jDir)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := LinuxBackend("testvpn", 1050, false)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := New(pol, backend, journal)
	if err != nil {
		t.Fatal(err)
	}

	rollback, err := ctrl.Configure(ctx, gen)
	if err != nil {
		t.Fatalf("Configure failed: %v", err)
	}

	// Verify IPv4 & IPv6 gateway reachability and allowed pushed routes resolve
	// through table 1050 on testvpn.
	for _, tc := range []struct {
		fam  string
		dst  string
		want []string
	}{
		{"-4", "10.49.0.1", []string{"dev testvpn", "table 1050", "src 10.49.0.2"}},
		{"-4", "10.9.0.42", []string{"dev testvpn", "table 1050", "src 10.49.0.2"}},
		{"-6", "fd00:49::1", []string{"dev testvpn", "table 1050", "src fd00:49::2"}},
		{"-6", "fd00:50::42", []string{"dev testvpn", "table 1050", "src fd00:49::2"}},
		// Physical transport endpoints MUST remain on uplink0 (main table), never captured.
		{"-4", "198.51.100.10", []string{"dev uplink0", "src 198.51.100.2"}},
		{"-6", "2001:db8::10", []string{"dev uplink0", "src 2001:db8::2"}},
	} {
		out := runIP(tc.fam, "route", "get", tc.dst)
		for _, sub := range tc.want {
			if !strings.Contains(out, sub) {
				t.Fatalf("ip %s route get %s = %q, missing %q", tc.fam, tc.dst, out, sub)
			}
		}
		if strings.HasPrefix(tc.dst, "198.51.100.") || strings.HasPrefix(tc.dst, "2001:db8::") {
			if strings.Contains(out, "testvpn") || strings.Contains(out, "table 1050") {
				t.Fatalf("transport endpoint %s captured by tunnel: %s", tc.dst, out)
			}
		}
	}

	// Unallowed destination must NOT resolve through testvpn / table 1050.
	if out, err := exec.CommandContext(ctx, ipCommand, "-4", "route", "get", "203.0.113.5").CombinedOutput(); err == nil {
		if strings.Contains(string(out), "testvpn") || strings.Contains(string(out), "table 1050") {
			t.Fatalf("unallowed destination captured by tunnel: %s", out)
		}
	}

	// Simulate crash recovery: close journal WITHOUT calling rollback(), then
	// reopen in a fresh Controller and verify Recover removes every rule, route,
	// and address while leaving uplink0 intact.
	if err := journal.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenJournal(jDir)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	recovered, err := New(pol, backend, reopened)
	if err != nil {
		t.Fatal(err)
	}
	if err := recovered.Recover(ctx); err != nil {
		t.Fatalf("Recover after simulated crash failed: %v", err)
	}
	lb := backend.(linuxBackend)
	plan, _ := pol.plan(cfg)
	for _, r := range plan.Rules {
		if !lb.ruleAbsent(ctx, r) {
			t.Fatalf("policy rule leaked after crash recovery: %+v", r)
		}
	}
	for _, rt := range plan.Routes {
		if !lb.routeAbsent(ctx, rt) {
			t.Fatalf("route leaked after crash recovery: %s", rt)
		}
	}
	// Host uplink0 main-table route must be untouched.
	if out := runIP("-4", "route", "get", "198.51.100.10"); !strings.Contains(out, "dev uplink0") {
		t.Fatalf("host uplink0 disturbed by recovery: %s", out)
	}

	// Normal Configure + clean rollback lifecycle also leaves zero leaked rules/routes.
	rb2, err := recovered.Configure(ctx, gen)
	if err != nil {
		t.Fatalf("second Configure failed: %v", err)
	}
	rb2()
	if recovered.CleanupError() != nil {
		t.Fatalf("second rollback CleanupError = %v", recovered.CleanupError())
	}
	for _, r := range plan.Rules {
		if !lb.ruleAbsent(ctx, r) {
			t.Fatalf("policy rule leaked after normal rollback: %+v", r)
		}
	}
	_ = rollback // intentionally unused because simulated crash skipped rollback
}
