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
							items = append(items, `{"priority":1050,"src":"all","dst":"`+pfx.Addr().String()+`","table":"1050"}`)
						} else {
							items = append(items, `{"priority":1050,"src":"all","dst":"`+pfx.Addr().String()+`","dstlen":`+string(rune('0'+pfx.Bits()/10))+string(rune('0'+pfx.Bits()%10))+`,"table":"1050"}`)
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
					if len(args) >= 8 && args[6] == "exact" {
						key := fam + " " + args[7]
						if routesPresent[key] {
							return []byte(`[{"dst":"` + args[7] + `"}]`), nil, 0, nil
						}
						return []byte(`[]`), nil, 0, nil
					}
					var items []string
					for key := range routesPresent {
						if dst, ok := strings.CutPrefix(key, fam+" "); ok {
							items = append(items, `{"dst":"`+dst+`"}`)
						}
					}
					return []byte("[" + strings.Join(items, ",") + "]"), nil, 0, nil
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

	// Pre-existing foreign rule at priority 1050 MUST be preserved untouched and
	// cause Configure to fail closed with ErrScopeConflict before any side effect.
	runIP("-4", "rule", "add", "to", "203.0.113.0/24", "lookup", "main", "pref", "1050")
	t.Cleanup(func() {
		exec.Command(ipCommand, "-4", "rule", "del", "to", "203.0.113.0/24", "lookup", "main", "pref", "1050").Run()
	})
	if rbForeign, err := recovered.Configure(ctx, gen); rbForeign != nil || !errors.Is(err, ErrScopeConflict) {
		t.Fatalf("foreign rule at pref 1050 = (rb=%v, %v), want ErrScopeConflict", rbForeign != nil, err)
	}
	if out := runIP("-j", "-4", "rule", "show", "pref", "1050"); !strings.Contains(out, "203.0.113.0") {
		t.Fatalf("foreign rule at pref 1050 was disturbed: %s", out)
	}
	runIP("-4", "rule", "del", "to", "203.0.113.0/24", "lookup", "main", "pref", "1050")

	// Distinct tables and priorities (1050 and 1051) coexist cleanly across two links.
	runIP("link", "add", "testvpn2", "type", "dummy")
	t.Cleanup(func() { exec.Command(ipCommand, "link", "delete", "testvpn2").Run() })
	runIP("link", "set", "testvpn2", "up")
	pol2 := Policy{
		Link:              "testvpn2",
		Table:             1051,
		AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.52.0.0/24")},
		RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.53.0.0/24")},
		ManagePolicyRules: true,
	}
	cfg2 := tunnel.Configuration{
		Topology:    tunnel.TopologySubnet,
		IPv4:        netip.MustParsePrefix("10.52.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.52.0.1"),
	}.WithNetworkOptions([]tunnel.Route{{Destination: netip.MustParsePrefix("10.53.0.0/24")}}, tunnel.DNSConfig{})
	jDir2 := filepath.Join(t.TempDir(), "journal2")
	if err := EnsureJournalDir(jDir2); err != nil {
		t.Fatal(err)
	}
	journal2, err := OpenJournal(jDir2)
	if err != nil {
		t.Fatal(err)
	}
	defer journal2.Close()
	backend2, err := LinuxBackend("testvpn2", 1051, false)
	if err != nil {
		t.Fatal(err)
	}
	ctrl2, err := New(pol2, backend2, journal2)
	if err != nil {
		t.Fatal(err)
	}
	rbA, err := recovered.Configure(ctx, gen)
	if err != nil {
		t.Fatalf("first concurrent client Configure failed: %v", err)
	}
	defer rbA()
	rbB, err := ctrl2.Configure(ctx, client.TunnelGeneration{
		Number:     1,
		RemoteAddr: netip.MustParseAddr("198.51.100.11"),
		Control:    client.ControlInfo{Tunnel: cfg2},
	})
	if err != nil {
		t.Fatalf("second concurrent client Configure failed: %v", err)
	}
	defer rbB()
	if out := runIP("-4", "route", "get", "10.49.0.1"); !strings.Contains(out, "dev testvpn") || !strings.Contains(out, "table 1050") {
		t.Fatalf("first client route lookup broken during coexistence: %s", out)
	}
	if out := runIP("-4", "route", "get", "10.52.0.1"); !strings.Contains(out, "dev testvpn2") || !strings.Contains(out, "table 1051") {
		t.Fatalf("second client route lookup broken during coexistence: %s", out)
	}
	_ = rollback // intentionally unused because simulated crash skipped rollback
}

func TestLinuxScopeReservationAndForeignRuleUnit(t *testing.T) {
	scopeDir := filepath.Join(t.TempDir(), "scopes")

	// 1. Atomic scope reservation rejects duplicate table and duplicate priority.
	lock1, err := ReserveScope(scopeDir, 1050, 1050)
	if err != nil {
		t.Fatalf("ReserveScope(1050, 1050) = %v", err)
	}
	if dup, err := ReserveScope(scopeDir, 1050, 1050); !errors.Is(err, ErrScopeConflict) {
		if dup != nil {
			_ = dup.Close()
		}
		t.Fatalf("duplicate table/prio reservation = %v, want ErrScopeConflict", err)
	}
	// Different table sharing the same explicit priority must also fail closed.
	if dupPrio, err := ReserveScope(scopeDir, 40001, 1050); !errors.Is(err, ErrScopeConflict) {
		if dupPrio != nil {
			_ = dupPrio.Close()
		}
		t.Fatalf("conflicting priority reservation = %v, want ErrScopeConflict", err)
	}
	// Distinct table + priority (11050 previously collided modulo 10000) coexists cleanly!
	lock2, err := ReserveScope(scopeDir, 11050, 11050)
	if err != nil {
		_ = lock1.Close()
		t.Fatalf("ReserveScope(11050, 11050) failed: %v", err)
	}
	_ = lock2.Close()
	_ = lock1.Close()
	// After release, 1050 can be re-reserved cleanly.
	lockRe, err := ReserveScope(scopeDir, 1050, 1050)
	if err != nil {
		t.Fatalf("ReserveScope after release = %v", err)
	}
	_ = lockRe.Close()

	// 2. Pre-existing foreign rule at chosen priority causes Configure to fail
	// BEFORE saving journal or calling any mutating ip command.
	mutated := false
	runner := func(_ context.Context, _ string, args ...string) ([]byte, []byte, int, error) {
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, " route show ") {
			return []byte(`[]`), nil, 0, nil
		}
		if strings.Contains(cmd, " rule show ") {
			return []byte(`[{"priority":1050,"src":"all","dst":"203.0.113.0","dstlen":24,"table":"main"}]`), nil, 0, nil
		}
		mutated = true
		return nil, nil, 0, nil
	}
	backend, err := newLinuxBackend("testvpn", 1050, false, runner)
	if err != nil {
		t.Fatal(err)
	}
	store := new(memoryJournal)
	pol := Policy{
		Link:              "testvpn",
		Table:             1050,
		AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24")},
		ManagePolicyRules: true,
	}
	ctrl, err := New(pol, backend, store)
	if err != nil {
		t.Fatal(err)
	}
	gen := client.TunnelGeneration{
		Number:     1,
		RemoteAddr: netip.MustParseAddr("198.51.100.10"),
		Control: client.ControlInfo{Tunnel: tunnel.Configuration{
			IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
			GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		}},
	}
	if rb, err := ctrl.Configure(t.Context(), gen); rb != nil || !errors.Is(err, ErrScopeConflict) {
		t.Fatalf("Configure with foreign rule = (rb=%v, %v), want ErrScopeConflict", rb != nil, err)
	}
	if mutated || store.pending != nil {
		t.Fatalf("foreign rule check allowed host mutation (%t) or journal save (%v)", mutated, store.pending)
	}
}

type countingJournal struct {
	memoryJournal
	saveCalls int
}

func (j *countingJournal) Save(plan Plan) error {
	j.saveCalls++
	return j.memoryJournal.Save(plan)
}

func TestLinuxPrecheckTableOwnershipUnit(t *testing.T) {
	pol := Policy{
		Link:              "testvpn",
		Table:             1050,
		AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24")},
		RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")},
		ManagePolicyRules: true,
	}
	cfg := tunnel.Configuration{
		Topology:    tunnel.TopologySubnet,
		IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
	}.WithNetworkOptions([]tunnel.Route{
		{Destination: netip.MustParsePrefix("10.9.0.0/16")},
	}, tunnel.DNSConfig{})
	gen := client.TunnelGeneration{
		Number:     1,
		RemoteAddr: netip.MustParseAddr("198.51.100.10"),
		Control:    client.ControlInfo{Tunnel: cfg},
	}

	type routeResp struct {
		out  string
		errS string
		code int
		err  error
	}

	t.Run("empty_and_unallocated_tables_succeed", func(t *testing.T) {
		cases := []struct {
			name string
			v4   routeResp
			v6   routeResp
		}{
			{
				name: "empty_ipv4_and_ipv6_tables",
				v4:   routeResp{out: "[]\n"},
				v6:   routeResp{out: "[]\n"},
			},
			{
				name: "unallocated_fib_tables_with_empty_json",
				v4:   routeResp{out: "[]\n", errS: "Error: ipv4: FIB table does not exist.\nDump terminated\n", code: 2, err: errors.New("exit status 2")},
				v6:   routeResp{out: "[]\n", errS: "Error: ipv6: FIB table does not exist.\nDump terminated\n", code: 2, err: errors.New("exit status 2")},
			},
			{
				name: "unallocated_rtnetlink_enoent_empty_stdout",
				v4:   routeResp{errS: "RTNETLINK answers: No such file or directory\nDump terminated\n", code: 2, err: errors.New("exit status 2")},
				v6:   routeResp{out: "[]"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var v4Checked, v6Checked bool
				routesAdded := map[string]bool{}
				runner := func(_ context.Context, _ string, args ...string) ([]byte, []byte, int, error) {
					cmd := strings.Join(args, " ")
					switch {
					case cmd == "-j -4 route show table 1050":
						v4Checked = true
						return []byte(tc.v4.out), []byte(tc.v4.errS), tc.v4.code, tc.v4.err
					case cmd == "-j -6 route show table 1050":
						v6Checked = true
						return []byte(tc.v6.out), []byte(tc.v6.errS), tc.v6.code, tc.v6.err
					case strings.Contains(cmd, " rule show "):
						return []byte("[]"), nil, 0, nil
					case strings.Contains(cmd, " route add "):
						routesAdded[args[0]+" "+args[3]] = true
						return nil, nil, 0, nil
					case strings.Contains(cmd, " route del "):
						delete(routesAdded, args[0]+" "+args[3])
						return nil, nil, 0, nil
					default:
						return nil, nil, 0, nil
					}
				}
				backend, err := newLinuxBackend("testvpn", 1050, false, runner)
				if err != nil {
					t.Fatal(err)
				}
				store := &countingJournal{}
				ctrl, err := New(pol, backend, store)
				if err != nil {
					t.Fatal(err)
				}
				rb, err := ctrl.Configure(t.Context(), gen)
				if err != nil || rb == nil {
					t.Fatalf("Configure = (rb=%v, %v), want success", rb != nil, err)
				}
				if !v4Checked || !v6Checked {
					t.Fatalf("expected both IPv4 and IPv6 table checks, got v4=%t v6=%t", v4Checked, v6Checked)
				}
				if store.saveCalls != 1 {
					t.Fatalf("saveCalls = %d, want 1", store.saveCalls)
				}
				rb()
				if ctrl.CleanupError() != nil {
					t.Fatalf("CleanupError = %v", ctrl.CleanupError())
				}
			})
		}
	})

	t.Run("foreign_routes_malformed_json_and_command_failures_fail_closed", func(t *testing.T) {
		cases := []struct {
			name    string
			v4      routeResp
			v6      routeResp
			wantErr error
		}{
			{
				name:    "foreign_more_specific_ipv4_route",
				v4:      routeResp{out: `[{"dst":"10.9.1.0/24","dev":"eth0","protocol":"boot","scope":"link"}]`},
				v6:      routeResp{out: `[]`},
				wantErr: ErrScopeConflict,
			},
			{
				name:    "foreign_ipv6_route",
				v4:      routeResp{out: `[]`},
				v6:      routeResp{out: `[{"dst":"fd00:50:1::/64","dev":"eth0","metric":1024}]`},
				wantErr: ErrScopeConflict,
			},
			{
				name:    "foreign_ipv4_default_route",
				v4:      routeResp{out: `[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"}]`},
				v6:      routeResp{out: `[]`},
				wantErr: ErrScopeConflict,
			},
			{
				name:    "foreign_ipv6_default_route",
				v4:      routeResp{out: `[]`},
				v6:      routeResp{out: `[{"dst":"default","gateway":"fe80::1","dev":"eth0"}]`},
				wantErr: ErrScopeConflict,
			},
			{
				name:    "foreign_blackhole_route",
				v4:      routeResp{out: `[{"type":"blackhole","dst":"10.9.2.0/24"}]`},
				v6:      routeResp{out: `[]`},
				wantErr: ErrScopeConflict,
			},
			{
				name:    "foreign_unicast_route",
				v4:      routeResp{out: `[{"type":"unicast","dst":"10.9.3.0/24","dev":"eth0"}]`},
				v6:      routeResp{out: `[]`},
				wantErr: ErrScopeConflict,
			},
			{
				name:    "malformed_json_syntax",
				v4:      routeResp{out: `[{"dst":`},
				v6:      routeResp{out: `[]`},
				wantErr: ErrApply,
			},
			{
				name:    "malformed_json_null",
				v4:      routeResp{out: `null`},
				v6:      routeResp{out: `[]`},
				wantErr: ErrApply,
			},
			{
				name:    "malformed_json_object",
				v4:      routeResp{out: `[]`},
				v6:      routeResp{out: `{"dst":"fd00::/64"}`},
				wantErr: ErrApply,
			},
			{
				name:    "malformed_empty_stdout_on_zero_exit",
				v4:      routeResp{out: ``},
				v6:      routeResp{out: `[]`},
				wantErr: ErrApply,
			},
			{
				name:    "permission_error_exit_2",
				v4:      routeResp{errS: "RTNETLINK answers: Operation not permitted\n", code: 2, err: errors.New("exit status 2")},
				v6:      routeResp{out: `[]`},
				wantErr: ErrApply,
			},
			{
				name:    "unexpected_command_failure",
				v4:      routeResp{out: `[]`},
				v6:      routeResp{errS: "Cannot open netlink socket\n", code: 1, err: errors.New("exit status 1")},
				wantErr: ErrApply,
			},
			{
				name:    "enoent_stderr_with_nonempty_route_stdout",
				v4:      routeResp{out: `[{"dst":"10.9.1.0/24"}]`, errS: "Error: ipv4: FIB table does not exist.\nDump terminated\n", code: 2, err: errors.New("exit status 2")},
				v6:      routeResp{out: `[]`},
				wantErr: ErrApply,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				foreignRoute := tc.v4.out
				if foreignRoute == "[]" {
					foreignRoute = tc.v6.out
				}
				var mutatedCmds []string
				runner := func(_ context.Context, path string, args ...string) ([]byte, []byte, int, error) {
					cmd := strings.Join(args, " ")
					switch cmd {
					case "-j -4 route show table 1050":
						return []byte(tc.v4.out), []byte(tc.v4.errS), tc.v4.code, tc.v4.err
					case "-j -6 route show table 1050":
						return []byte(tc.v6.out), []byte(tc.v6.errS), tc.v6.code, tc.v6.err
					default:
						mutatedCmds = append(mutatedCmds, path+" "+cmd)
						return nil, nil, 0, nil
					}
				}
				backend, err := newLinuxBackend("testvpn", 1050, false, runner)
				if err != nil {
					t.Fatal(err)
				}
				store := &countingJournal{}
				ctrl, err := New(pol, backend, store)
				if err != nil {
					t.Fatal(err)
				}
				rb, err := ctrl.Configure(t.Context(), gen)
				if rb != nil || !errors.Is(err, tc.wantErr) {
					t.Fatalf("Configure = (rb=%v, %v), want %v", rb != nil, err, tc.wantErr)
				}
				if store.saveCalls != 0 || store.pending != nil {
					t.Fatalf("journal modified after failed precheck: saveCalls=%d pending=%+v", store.saveCalls, store.pending)
				}
				if len(mutatedCmds) != 0 {
					t.Fatalf("unexpected host commands after failed precheck: %v", mutatedCmds)
				}
				// Confirm foreign route snapshot was never touched or flushed.
				if tc.wantErr == ErrScopeConflict && foreignRoute == "" {
					t.Fatal("expected foreign route fixture")
				}
			})
		}
	})

	t.Run("foreign_route_survives_recovery_and_blocks_reconfigure", func(t *testing.T) {
		foreignRoutes := map[string]bool{"-4 10.9.1.0/24": true}
		ownedRoutes := map[string]bool{"-4 10.49.0.1/32": true, "-4 10.9.0.0/16": true}
		var mutatedAfterRecovery []string
		recovered := false

		runner := func(_ context.Context, path string, args ...string) ([]byte, []byte, int, error) {
			cmd := strings.Join(args, " ")
			switch {
			case cmd == "-j -4 route show table 1050":
				var items []string
				for k := range foreignRoutes {
					items = append(items, `{"dst":"`+strings.TrimPrefix(k, "-4 ")+`","dev":"eth0"}`)
				}
				for k := range ownedRoutes {
					items = append(items, `{"dst":"`+strings.TrimPrefix(k, "-4 ")+`","dev":"testvpn","protocol":"222"}`)
				}
				return []byte("[" + strings.Join(items, ",") + "]"), nil, 0, nil
			case cmd == "-j -6 route show table 1050":
				return []byte("[]"), nil, 0, nil
			case strings.Contains(cmd, " route del "):
				if recovered {
					mutatedAfterRecovery = append(mutatedAfterRecovery, path+" "+cmd)
				}
				delete(ownedRoutes, args[0]+" "+args[3])
				return nil, nil, 0, nil
			case strings.Contains(cmd, " rule del "), strings.Contains(cmd, " address flush "):
				if recovered {
					mutatedAfterRecovery = append(mutatedAfterRecovery, path+" "+cmd)
				}
				return nil, nil, 0, nil
			default:
				if recovered {
					mutatedAfterRecovery = append(mutatedAfterRecovery, path+" "+cmd)
				}
				return nil, nil, 0, nil
			}
		}

		backend, err := newLinuxBackend("testvpn", 1050, false, runner)
		if err != nil {
			t.Fatal(err)
		}
		stalePlan, err := pol.planWithEndpoint(cfg, gen.RemoteAddr, "")
		if err != nil {
			t.Fatal(err)
		}
		store := &countingJournal{memoryJournal: memoryJournal{pending: &stalePlan}}
		ctrl, err := New(pol, backend, store)
		if err != nil {
			t.Fatal(err)
		}
		if err := ctrl.Recover(t.Context()); err != nil {
			t.Fatalf("Recover failed: %v", err)
		}
		recovered = true
		if len(ownedRoutes) != 0 || !foreignRoutes["-4 10.9.1.0/24"] {
			t.Fatalf("recovery state unexpected: owned=%v foreign=%v", ownedRoutes, foreignRoutes)
		}
		if rb, err := ctrl.Configure(t.Context(), gen); rb != nil || !errors.Is(err, ErrScopeConflict) {
			t.Fatalf("Configure after recovery with foreign route = (rb=%v, %v), want ErrScopeConflict", rb != nil, err)
		}
		if store.saveCalls != 0 || store.pending != nil {
			t.Fatalf("journal saved despite foreign route after recovery: saveCalls=%d pending=%+v", store.saveCalls, store.pending)
		}
		if len(mutatedAfterRecovery) != 0 {
			t.Fatalf("host mutated after failed post-recovery precheck: %v", mutatedAfterRecovery)
		}
		if !foreignRoutes["-4 10.9.1.0/24"] {
			t.Fatal("foreign route was removed")
		}
	})
}

func TestLinuxForeignRouteInManagedTableNamespace(t *testing.T) {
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

	// 1. Create an uplink interface and a VPN dummy link in this isolated netns.
	runIP("link", "add", "uplinkf0", "type", "dummy")
	t.Cleanup(func() { exec.Command(ipCommand, "link", "delete", "uplinkf0").Run() })
	runIP("link", "set", "uplinkf0", "up")
	runIP("-4", "addr", "add", "198.51.100.2/24", "dev", "uplinkf0")
	runIP("-6", "addr", "add", "2001:db8::2/64", "dev", "uplinkf0", "nodad")

	runIP("link", "add", "testvpnf0", "type", "dummy")
	t.Cleanup(func() { exec.Command(ipCommand, "link", "delete", "testvpnf0").Run() })
	runIP("link", "set", "testvpnf0", "up")

	// Snapshot main routing tables and uplink addresses before Configure attempt.
	mainV4Before := runIP("-4", "route", "show", "table", "main")
	mainV6Before := runIP("-6", "route", "show", "table", "main")
	uplinkBefore := runIP("addr", "show", "dev", "uplinkf0")

	// 2. Add a foreign more-specific route (10.9.1.0/24) to table 1050.
	runIP("-4", "route", "add", "10.9.1.0/24", "dev", "uplinkf0", "table", "1050")
	t.Cleanup(func() {
		exec.Command(ipCommand, "-4", "route", "del", "10.9.1.0/24", "dev", "uplinkf0", "table", "1050").Run()
	})

	pol := Policy{
		Link:              "testvpnf0",
		Table:             1050,
		AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24")},
		RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")},
		ExcludeEndpoints:  []netip.Addr{netip.MustParseAddr("198.51.100.10")},
		ManagePolicyRules: true,
	}
	cfg := tunnel.Configuration{
		Topology:    tunnel.TopologySubnet,
		IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
	}.WithNetworkOptions([]tunnel.Route{
		{Destination: netip.MustParsePrefix("10.9.0.0/16")},
	}, tunnel.DNSConfig{})
	gen := client.TunnelGeneration{
		Number:     1,
		RemoteAddr: netip.MustParseAddr("198.51.100.10"),
		Control:    client.ControlInfo{Tunnel: cfg},
	}

	jDir := filepath.Join(t.TempDir(), "journal-foreign")
	if err := EnsureJournalDir(jDir); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(jDir)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	backend, err := LinuxBackend("testvpnf0", 1050, false)
	if err != nil {
		t.Fatal(err)
	}
	ctrl, err := New(pol, backend, journal)
	if err != nil {
		t.Fatal(err)
	}

	// 3 & 4. Attempt to configure an allowed enclosing VPN route (10.9.0.0/16) -> must fail closed.
	if rb, err := ctrl.Configure(ctx, gen); rb != nil || !errors.Is(err, ErrScopeConflict) {
		t.Fatalf("Configure with foreign route in table 1050 = (rb=%v, %v), want ErrScopeConflict", rb != nil, err)
	}

	// 5. Foreign route in table 1050 must remain completely untouched.
	t1050V4 := runIP("-4", "route", "show", "table", "1050")
	if !strings.Contains(t1050V4, "10.9.1.0/24 dev uplinkf0") {
		t.Fatalf("foreign route in table 1050 was modified or removed: %s", t1050V4)
	}
	if strings.Contains(t1050V4, "10.9.0.0/16") || strings.Contains(t1050V4, "10.49.0.1") || strings.Contains(t1050V4, "testvpnf0") {
		t.Fatalf("tunnel route was installed despite precheck failure: %s", t1050V4)
	}

	// 6. Main routing tables and uplink interface must remain completely unchanged.
	if got := runIP("-4", "route", "show", "table", "main"); got != mainV4Before {
		t.Fatalf("IPv4 main table changed:\nbefore:\n%s\nafter:\n%s", mainV4Before, got)
	}
	if got := runIP("-6", "route", "show", "table", "main"); got != mainV6Before {
		t.Fatalf("IPv6 main table changed:\nbefore:\n%s\nafter:\n%s", mainV6Before, got)
	}
	if got := runIP("addr", "show", "dev", "uplinkf0"); got != uplinkBefore {
		t.Fatalf("uplinkf0 addresses changed:\nbefore:\n%s\nafter:\n%s", uplinkBefore, got)
	}

	// 7. No tunnel address, no policy rule, and no journal lease were installed.
	if out := runIP("-4", "addr", "show", "dev", "testvpnf0"); strings.Contains(out, "10.49.0.2") {
		t.Fatalf("tunnel address installed despite precheck failure: %s", out)
	}
	if out := strings.TrimSpace(runIP("-j", "-4", "rule", "show", "pref", "1050")); out != "[]" {
		t.Fatalf("IPv4 policy rule installed despite precheck failure: %s", out)
	}
	if out := strings.TrimSpace(runIP("-j", "-6", "rule", "show", "pref", "1050")); out != "[]" {
		t.Fatalf("IPv6 policy rule installed despite precheck failure: %s", out)
	}
	if pending, err := journal.Load(); err != nil || pending != nil {
		t.Fatalf("journal persisted despite failed precheck: pending=%+v err=%v", pending, err)
	}

	// Also verify a pre-existing foreign IPv6 route in table 1050 fails closed
	// with zero mutations after the IPv4 foreign route is removed.
	runIP("-4", "route", "del", "10.9.1.0/24", "dev", "uplinkf0", "table", "1050")
	runIP("-6", "route", "add", "fd00:50:1::/64", "dev", "uplinkf0", "table", "1050")
	t.Cleanup(func() {
		exec.Command(ipCommand, "-6", "route", "del", "fd00:50:1::/64", "dev", "uplinkf0", "table", "1050").Run()
	})
	if rb, err := ctrl.Configure(ctx, gen); rb != nil || !errors.Is(err, ErrScopeConflict) {
		t.Fatalf("Configure with foreign IPv6 route in table 1050 = (rb=%v, %v), want ErrScopeConflict", rb != nil, err)
	}
	if out := runIP("-6", "route", "show", "table", "1050"); !strings.Contains(out, "fd00:50:1::/64 dev uplinkf0") {
		t.Fatalf("foreign IPv6 route in table 1050 was disturbed: %s", out)
	}
	if out := strings.TrimSpace(runIP("-j", "-4", "rule", "show", "pref", "1050")); out != "[]" {
		t.Fatalf("IPv4 policy rule installed despite foreign IPv6 route: %s", out)
	}
}

func TestLinuxRuleAbsentStrictValidation(t *testing.T) {
	v4Rule := PolicyRule{Priority: 1050, Prefix: netip.MustParsePrefix("10.9.0.0/24")}
	v6Rule := PolicyRule{Priority: 1050, Prefix: netip.MustParsePrefix("fd00:50::/48")}

	cases := []struct {
		name    string
		rule    PolicyRule
		out     string
		cmdErr  error
		wantAbs bool
	}{
		{
			name:    "valid_empty_array_ipv4",
			rule:    v4Rule,
			out:     "[]\n",
			wantAbs: true,
		},
		{
			name:    "valid_empty_array_ipv6",
			rule:    v6Rule,
			out:     "[]",
			wantAbs: true,
		},
		{
			name:    "owned_ipv4_rule_present",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.9.0.0","dstlen":24,"table":"1050"}]`,
			wantAbs: false,
		},
		{
			name:    "owned_ipv6_rule_present",
			rule:    v6Rule,
			out:     `[{"priority":1050,"src":"all","dst":"fd00:50::","dstlen":48,"table":"1050"}]`,
			wantAbs: false,
		},
		{
			name:    "valid_unrelated_rule_different_table",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.88.0.0","dstlen":24,"table":"1051"}]`,
			wantAbs: true,
		},
		{
			name:    "valid_unrelated_rule_same_table_different_dst",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.88.0.0","dstlen":24,"table":"1050"}]`,
			wantAbs: true,
		},
		{
			name:    "valid_unrelated_ipv6_rule",
			rule:    v6Rule,
			out:     `[{"priority":1050,"src":"all","dst":"fd00:88::","dstlen":48,"table":"1051"}]`,
			wantAbs: true,
		},
		{
			name:    "json_null",
			rule:    v4Rule,
			out:     `null`,
			wantAbs: false,
		},
		{
			name:    "empty_output",
			rule:    v4Rule,
			out:     ``,
			wantAbs: false,
		},
		{
			name:    "whitespace_only_output",
			rule:    v4Rule,
			out:     "   \n\t ",
			wantAbs: false,
		},
		{
			name:    "malformed_json",
			rule:    v4Rule,
			out:     `[{"priority":1050,`,
			wantAbs: false,
		},
		{
			name:    "top_level_object_not_array",
			rule:    v4Rule,
			out:     `{"priority":1050,"dst":"10.88.0.0","dstlen":24,"table":"1051"}`,
			wantAbs: false,
		},
		{
			name:    "trailing_json_data",
			rule:    v4Rule,
			out:     `[] []`,
			wantAbs: false,
		},
		{
			name:    "null_element_in_array",
			rule:    v4Rule,
			out:     `[null]`,
			wantAbs: false,
		},
		{
			name:    "missing_priority",
			rule:    v4Rule,
			out:     `[{"src":"all","dst":"10.88.0.0","dstlen":24,"table":"1051"}]`,
			wantAbs: false,
		},
		{
			name:    "missing_table",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.88.0.0","dstlen":24}]`,
			wantAbs: false,
		},
		{
			name:    "missing_destination",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dstlen":24,"table":"1050"}]`,
			wantAbs: false,
		},
		{
			name:    "wildcard_all_destination",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"all","dstlen":24,"table":"1050"}]`,
			wantAbs: false,
		},
		{
			name:    "invalid_destination_ip",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"not-an-ip","dstlen":24,"table":"1051"}]`,
			wantAbs: false,
		},
		{
			name:    "wrong_address_family_destination",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"fd00:50::","dstlen":48,"table":"1051"}]`,
			wantAbs: false,
		},
		{
			name:    "missing_destination_prefix_length",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.9.0.0","table":"1050"}]`,
			wantAbs: false,
		},
		{
			name:    "invalid_destination_prefix_length_zero",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.88.0.0","dstlen":0,"table":"1051"}]`,
			wantAbs: false,
		},
		{
			name:    "invalid_destination_prefix_length_negative",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.88.0.0","dstlen":-1,"table":"1051"}]`,
			wantAbs: false,
		},
		{
			name:    "invalid_destination_prefix_length_ipv4_overflow",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.88.0.0","dstlen":33,"table":"1051"}]`,
			wantAbs: false,
		},
		{
			name:    "invalid_destination_prefix_length_ipv6_overflow",
			rule:    v6Rule,
			out:     `[{"priority":1050,"src":"all","dst":"fd00:88::","dstlen":129,"table":"1051"}]`,
			wantAbs: false,
		},
		{
			name:    "command_failure",
			rule:    v4Rule,
			out:     "[]",
			cmdErr:  errors.New("ip rule show failed"),
			wantAbs: false,
		},
		{
			name:    "valid_unrelated_followed_by_incomplete_record",
			rule:    v4Rule,
			out:     `[{"priority":1050,"src":"all","dst":"10.88.0.0","dstlen":24,"table":"1051"},{"priority":1050,"src":"all","dst":"10.9.0.0","table":"1050"}]`,
			wantAbs: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := func(_ context.Context, _ string, _ ...string) ([]byte, []byte, int, error) {
				if tc.cmdErr != nil {
					return []byte(tc.out), []byte("command failed"), 2, tc.cmdErr
				}
				return []byte(tc.out), nil, 0, nil
			}
			b, err := newLinuxBackend("testvpn", 1050, false, runner)
			if err != nil {
				t.Fatal(err)
			}
			got := b.(linuxBackend).ruleAbsent(t.Context(), tc.rule)
			if got != tc.wantAbs {
				t.Fatalf("ruleAbsent(%s) = %t, want %t", tc.name, got, tc.wantAbs)
			}
		})
	}

	// Transactional verification: when rule deletion fails and ruleAbsent
	// receives ambiguous/malformed output (e.g. JSON null, empty output, missing
	// dstlen, or query error), Clear must return ErrCleanup and Controller must
	// retain the durable journal until a valid subsequent recovery confirms cleanup.
	for _, tc := range []struct {
		name   string
		out    string
		cmdErr error
	}{
		{name: "null_json_retains_journal", out: "null"},
		{name: "empty_stdout_retains_journal", out: ""},
		{name: "missing_dstlen_retains_journal", out: `[{"priority":1050,"src":"all","dst":"10.9.0.0","table":"1050"}]`},
		{name: "command_failure_retains_journal", cmdErr: errors.New("netlink error")},
	} {
		t.Run("transactional_"+tc.name, func(t *testing.T) {
			pol := Policy{
				Link:              "testvpn",
				Table:             1050,
				AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24")},
				RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")},
				ManagePolicyRules: true,
			}
			plan := Plan{
				Link:      "testvpn",
				Table:     1050,
				Addresses: []netip.Prefix{netip.MustParsePrefix("10.49.0.2/24")},
				Routes:    []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")},
				Rules:     []PolicyRule{{Priority: 1050, Prefix: netip.MustParsePrefix("10.9.0.0/24")}},
			}
			ruleShowOut := tc.out
			ruleShowErr := tc.cmdErr
			var foreignDeleted bool

			runner := func(_ context.Context, _ string, args ...string) ([]byte, []byte, int, error) {
				cmd := strings.Join(args, " ")
				switch {
				case strings.Contains(cmd, " rule del "):
					if !strings.Contains(cmd, "10.9.0.0/24") {
						foreignDeleted = true
					}
					return nil, []byte("RTNETLINK answers: No such file or directory\n"), 2, errors.New("exit status 2")
				case strings.Contains(cmd, " rule show "):
					if ruleShowErr != nil {
						return nil, []byte("failed"), 2, ruleShowErr
					}
					return []byte(ruleShowOut), nil, 0, nil
				case strings.Contains(cmd, " route del "), strings.Contains(cmd, " address flush "):
					return nil, nil, 0, nil
				default:
					return []byte("[]"), nil, 0, nil
				}
			}

			jDir := filepath.Join(t.TempDir(), "journal")
			if err := EnsureJournalDir(jDir); err != nil {
				t.Fatal(err)
			}
			journal, err := OpenJournal(jDir)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			if err := journal.Save(plan); err != nil {
				t.Fatal(err)
			}
			b, err := newLinuxBackend("testvpn", 1050, false, runner)
			if err != nil {
				t.Fatal(err)
			}
			ctrl, err := New(pol, b, journal)
			if err != nil {
				t.Fatal(err)
			}
			if err := ctrl.Recover(t.Context()); !errors.Is(err, ErrCleanup) {
				t.Fatalf("Recover with invalid rule inventory = %v, want ErrCleanup", err)
			}
			if foreignDeleted {
				t.Fatal("foreign rule was deleted during recovery")
			}
			// Durable journal MUST be retained when cleanup fails.
			if pending, err := journal.Load(); err != nil || pending == nil {
				t.Fatalf("journal was deleted despite ErrCleanup: pending=%+v err=%v", pending, err)
			}

			// Subsequent recovery receiving a valid empty array succeeds and deletes the journal.
			ruleShowOut = "[]"
			ruleShowErr = nil
			if err := ctrl.Recover(t.Context()); err != nil {
				t.Fatalf("subsequent Recover with valid empty inventory failed: %v", err)
			}
			if pending, err := journal.Load(); err != nil || pending != nil {
				t.Fatalf("journal remained after successful recovery: pending=%+v err=%v", pending, err)
			}
		})
	}
}
