//go:build windows

package hostnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestWindowsFileJournalSurvivesControllerExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "journal")
	if err := EnsureJournalDir(path); err != nil {
		t.Fatal(err)
	}
	first, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := OpenJournal(path); err == nil {
		other.Close()
		t.Fatal("journal lock was shared on Windows")
	}
	plan, err := samplePolicy().plan(generation().Control.Tunnel)
	if err != nil || first.Save(plan) != nil {
		first.Close()
		t.Fatalf("could not save lease: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	got, err := second.Load()
	if err != nil || got == nil || got.Link != plan.Link || len(got.Routes) != 1 {
		t.Fatalf("recovered journal: %+v, %v", got, err)
	}
	if err := second.Delete(); err != nil {
		t.Fatal(err)
	}
	if got, err := second.Load(); err != nil || got != nil {
		t.Fatalf("delete: %+v, %v", got, err)
	}
}

func TestWindowsBackendApplyClearAndRollback(t *testing.T) {
	var calls []string
	failAt := -1
	runner := func(_ context.Context, path string, args ...string) ([]byte, error) {
		idx := len(calls)
		calls = append(calls, path+" "+strings.Join(args, " "))
		if idx == failAt {
			return nil, errors.New("simulated failure")
		}
		return nil, nil
	}

	b, err := newWindowsBackend("testvpn", 1050, true, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
	if err != nil {
		t.Fatal(err)
	}
	jPath := filepath.Join(t.TempDir(), "journal")
	if err := EnsureJournalDir(jPath); err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(jPath)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	ctrl, err := New(samplePolicy(), b, journal)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := ctrl.Configure(t.Context(), generation())
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if len(calls) != 4 {
		t.Fatalf("expected 4 apply commands (addr, route, dns, nrpt), got %d: %v", len(calls), calls)
	}
	if !strings.Contains(calls[0], "address=10.8.0.9 mask=255.255.255.0 store=active") {
		t.Fatalf("unexpected address command: %s", calls[0])
	}
	if !strings.Contains(calls[1], "prefix=10.9.0.0/24 interface=testvpn store=active") {
		t.Fatalf("unexpected route command: %s", calls[1])
	}
	if !strings.Contains(calls[2], "set dnsservers name=testvpn source=static address=10.9.0.53") {
		t.Fatalf("unexpected dns command: %s", calls[2])
	}
	if !strings.Contains(calls[3], "Add-DnsClientNrptRule -Namespace '.corp.test'") || !strings.Contains(calls[3], "openvpn-go:testvpn") {
		t.Fatalf("unexpected NRPT command: %s", calls[3])
	}

	calls = nil
	rollback()
	if ctrl.CleanupError() != nil {
		t.Fatalf("CleanupError = %v", ctrl.CleanupError())
	}
	if len(calls) != 4 || !strings.Contains(calls[0], "Remove-DnsClientNrptRule") || !strings.Contains(calls[3], "delete address") {
		t.Fatalf("unexpected rollback commands: %v", calls)
	}

	// Partial failure during Apply triggers automatic rollback and clears journal.
	calls = nil
	failAt = 1
	if rb, err := ctrl.Configure(t.Context(), generation()); rb != nil || !errors.Is(err, ErrApply) {
		t.Fatalf("partial Apply = (hasRollback=%t, %v), want ErrApply", rb != nil, err)
	}
	if ctrl.CleanupError() != nil {
		t.Fatalf("rollback after partial Apply failed: %v", ctrl.CleanupError())
	}

	// Reject DNS policy when DNS is disabled on backend.
	noDNS, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, "", runner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(samplePolicy(), noDNS, journal); !errors.Is(err, ErrPolicy) {
		t.Fatalf("expected ErrPolicy when DNS disabled on backend, got %v", err)
	}

	// IPv6 address and route formatting.
	calls = nil
	failAt = -1
	v6Plan := Plan{
		Link:      "testvpn",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("fd00:49::2/64")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("fd00:50::/48")},
	}
	if err := noDNS.Apply(t.Context(), v6Plan); err != nil {
		t.Fatalf("IPv6 Apply: %v", err)
	}
	if len(calls) != 2 || !strings.Contains(calls[0], "ipv6 add address interface=testvpn address=fd00:49::2/64 store=active") ||
		!strings.Contains(calls[1], "ipv6 add route prefix=fd00:50::/48 interface=testvpn store=active") {
		t.Fatalf("unexpected IPv6 commands: %v", calls)
	}
}

func TestWindowsJournalRejectsReparsePointAndPermissiveACL(t *testing.T) {
	base := t.TempDir()

	// 1. Fresh private journal directory succeeds.
	validDir := filepath.Join(base, "private-state", "journal-ovpn0")
	if err := EnsureJournalDir(validDir); err != nil {
		t.Fatalf("EnsureJournalDir(validDir) = %v", err)
	}
	j, err := OpenJournal(validDir)
	if err != nil {
		t.Fatalf("OpenJournal(validDir) = %v", err)
	}
	_ = j.Close()

	// 2. Unprotected inherited directory (default TempDir child) must be rejected.
	inheritedDir := filepath.Join(base, "inherited")
	if err := os.Mkdir(inheritedDir, 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := OpenJournal(inheritedDir); err == nil || !errors.Is(err, ErrJournal) {
		if got != nil {
			_ = got.Close()
		}
		t.Fatalf("OpenJournal(inheritedDir) = %v, want ErrJournal", err)
	}

	// 3. Protected directory granting Everyone or Users must be rejected and NEVER silently modified.
	permissiveDir := filepath.Join(base, "permissive")
	if err := os.Mkdir(permissiveDir, 0700); err != nil {
		t.Fatal(err)
	}
	icacls := filepath.Join(os.Getenv("SystemRoot"), "System32", "icacls.exe")
	if out, err := exec.Command(icacls, permissiveDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-1-0:(OI)(CI)RX").CombinedOutput(); err != nil {
		t.Fatalf("icacls setup failed: %v %s", err, out)
	}
	_ = EnsureJournalDir(permissiveDir)
	if got, err := OpenJournal(permissiveDir); err == nil || !errors.Is(err, ErrJournal) {
		if got != nil {
			_ = got.Close()
		}
		t.Fatalf("OpenJournal(permissive Everyone ACL) = %v, want ErrJournal", err)
	}

	// 4. Directory junction (reparse point) targeting a legitimate private directory
	// must be rejected both directly and as an ancestor component.
	junctionPath := filepath.Join(base, "journal-junction")
	cmdExe := filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe")
	if out, err := exec.Command(cmdExe, "/c", "mklink", "/J", junctionPath, validDir).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J failed: %v %s", err, out)
	}
	t.Cleanup(func() { _ = os.Remove(junctionPath) })
	if err := EnsureJournalDir(junctionPath); !errors.Is(err, ErrJournal) {
		t.Fatalf("EnsureJournalDir(junction) = %v, want ErrJournal", err)
	}
	if got, err := OpenJournal(junctionPath); err == nil || !errors.Is(err, ErrJournal) {
		if got != nil {
			_ = got.Close()
		}
		t.Fatalf("OpenJournal(junction) = %v, want ErrJournal", err)
	}
	junctionChild := filepath.Join(junctionPath, "nested")
	if err := EnsureJournalDir(junctionChild); !errors.Is(err, ErrJournal) {
		t.Fatalf("EnsureJournalDir(junction/nested) = %v, want ErrJournal", err)
	}
	if _, err := OpenJournal(junctionChild); !errors.Is(err, ErrJournal) {
		t.Fatalf("OpenJournal(junction/nested) = %v, want ErrJournal", err)
	}
}

func TestWindowsBackendIdempotentClearOnPartialApplyFailureAtEveryStep(t *testing.T) {
	pol := Policy{
		Link:              "testvpn",
		Table:             1050,
		AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24"), netip.MustParsePrefix("fd00:49::/64")},
		RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16"), netip.MustParsePrefix("fd00:50::/48")},
		DNSServers:        []netip.Addr{netip.MustParseAddr("10.9.0.53"), netip.MustParseAddr("fd00:50::53")},
		DNSDomains:        []string{"corp.test"},
		ManagePolicyRules: true,
	}
	cfg := tunnel.Configuration{
		Topology:    tunnel.TopologySubnet,
		IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		IPv6:        netip.MustParsePrefix("fd00:49::2/64"),
		GatewayIPv6: netip.MustParseAddr("fd00:49::1"),
	}.WithNetworkOptions(
		[]tunnel.Route{
			{Destination: netip.MustParsePrefix("10.9.0.0/24")},
			{Destination: netip.MustParsePrefix("fd00:50::/48")},
		},
		tunnel.DNSConfig{
			Servers: []tunnel.DNSServer{{
				Addresses:      []netip.AddrPort{netip.MustParseAddrPort("10.9.0.53:53"), netip.MustParseAddrPort("[fd00:50::53]:53")},
				ResolveDomains: []string{"corp.test"},
			}},
		},
	)
	gen := client.TunnelGeneration{Number: 1, Control: client.ControlInfo{Tunnel: cfg}}

	// Apply executes 9 commands:
	// 0: v4 addr, 1: v6 addr, 2: v4 gw route, 3: v6 gw route,
	// 4: v4 route, 5: v6 route, 6: v4 dns, 7: v6 dns, 8: NRPT.
	for failStep := 0; failStep < 9; failStep++ {
		t.Run(fmt.Sprintf("fail_apply_step_%d", failStep), func(t *testing.T) {
			addrs := map[string]bool{}
			routes := map[string]bool{}
			applyIdx := 0
			runner := func(_ context.Context, path string, args ...string) ([]byte, error) {
				cmd := strings.Join(args, " ")
				isMutatingApply := strings.Contains(cmd, " add address ") ||
					strings.Contains(cmd, " add route ") ||
					strings.Contains(cmd, "source=static") ||
					strings.Contains(cmd, "Add-DnsClientNrptRule")
				if isMutatingApply {
					cur := applyIdx
					applyIdx++
					if cur == failStep {
						return []byte("simulated apply failure"), errors.New("exit status 1")
					}
					switch {
					case strings.Contains(cmd, "ipv4 add address"):
						for _, a := range args {
							if v, ok := strings.CutPrefix(a, "address="); ok {
								addrs["ipv4:"+v] = true
							}
						}
					case strings.Contains(cmd, "ipv6 add address"):
						for _, a := range args {
							if v, ok := strings.CutPrefix(a, "address="); ok {
								addrs["ipv6:"+strings.Split(v, "/")[0]] = true
							}
						}
					case strings.Contains(cmd, " add route "):
						proto := args[1]
						for _, a := range args {
							if v, ok := strings.CutPrefix(a, "prefix="); ok {
								routes[proto+":"+v] = true
							}
						}
					}
					return nil, nil
				}

				switch {
				case strings.Contains(cmd, "Remove-DnsClientNrptRule"), strings.Contains(cmd, "source=dhcp"):
					return nil, nil
				case strings.Contains(cmd, " delete route "):
					proto := args[1]
					var pfx string
					for _, a := range args {
						if v, ok := strings.CutPrefix(a, "prefix="); ok {
							pfx = v
						}
					}
					key := proto + ":" + pfx
					if !routes[key] {
						return []byte("Element not found.\r\n"), errors.New("exit status 1")
					}
					delete(routes, key)
					return nil, nil
				case strings.Contains(cmd, " show route "):
					proto := args[1]
					var sb strings.Builder
					sb.WriteString("Publish  Type      Met  Prefix                    Idx  Gateway/Interface Name\r\n")
					for key := range routes {
						if pfx, ok := strings.CutPrefix(key, proto+":"); ok {
							sb.WriteString(fmt.Sprintf("No       Manual    0    %-24s  25   testvpn\r\n", pfx))
						}
					}
					return []byte(sb.String()), nil
				case strings.Contains(cmd, " delete address "):
					proto := args[1]
					var ip string
					for _, a := range args {
						if v, ok := strings.CutPrefix(a, "addr="); ok {
							ip = v
						} else if v, ok := strings.CutPrefix(a, "address="); ok {
							ip = v
						}
					}
					key := proto + ":" + ip
					if !addrs[key] {
						return []byte("Element not found.\r\n"), errors.New("exit status 1")
					}
					delete(addrs, key)
					return nil, nil
				case strings.Contains(cmd, " show addresses "):
					proto := args[1]
					var sb strings.Builder
					for key := range addrs {
						if ip, ok := strings.CutPrefix(key, proto+":"); ok {
							if proto == "ipv4" {
								sb.WriteString("    IP Address: " + ip + "\r\n")
							} else {
								sb.WriteString("Address " + ip + " Parameters\r\n")
							}
						}
					}
					return []byte(sb.String()), nil
				default:
					return nil, fmt.Errorf("unexpected command %s %s", path, cmd)
				}
			}

			jPath := filepath.Join(t.TempDir(), "journal")
			if err := EnsureJournalDir(jPath); err != nil {
				t.Fatal(err)
			}
			journal, err := OpenJournal(jPath)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()
			backend, err := newWindowsBackend("testvpn", 1050, true, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
			if err != nil {
				t.Fatal(err)
			}
			ctrl, err := New(pol, backend, journal)
			if err != nil {
				t.Fatal(err)
			}
			rb, err := ctrl.Configure(t.Context(), gen)
			if rb != nil || !errors.Is(err, ErrApply) {
				t.Fatalf("step %d Configure = (rb=%v, %v), want ErrApply", failStep, rb != nil, err)
			}
			if ctrl.CleanupError() != nil {
				t.Fatalf("step %d rollback CleanupError = %v (expected idempotent clean)", failStep, ctrl.CleanupError())
			}
			if len(addrs) != 0 || len(routes) != 0 {
				t.Fatalf("step %d leaked Windows state: addrs=%v routes=%v", failStep, addrs, routes)
			}
			if pending, err := journal.Load(); err != nil || pending != nil {
				t.Fatalf("step %d journal not cleared: pending=%+v err=%v", failStep, pending, err)
			}
		})
	}

	// Genuine cleanup failure (route delete fails AND route is STILL present on interface)
	// MUST remain visible as ErrCleanup and retain the journal.
	t.Run("genuine_cleanup_failure_remains_visible", func(t *testing.T) {
		runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			switch {
			case strings.Contains(cmd, " delete route "):
				return []byte("Access is denied.\r\n"), errors.New("exit status 1")
			case strings.Contains(cmd, " show route "):
				return []byte("No Manual 0 10.9.0.0/24 25 testvpn\r\n"), nil
			default:
				return nil, nil
			}
		}
		jPath := filepath.Join(t.TempDir(), "journal")
		if err := EnsureJournalDir(jPath); err != nil {
			t.Fatal(err)
		}
		journal, err := OpenJournal(jPath)
		if err != nil {
			t.Fatal(err)
		}
		defer journal.Close()
		backend, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, "", runner)
		if err != nil {
			t.Fatal(err)
		}
		plan := Plan{
			Link:      "testvpn",
			Table:     1050,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.49.0.2/24")},
			Routes:    []netip.Prefix{netip.MustParsePrefix("10.9.0.0/24")},
		}
		if err := backend.Clear(t.Context(), plan); !errors.Is(err, ErrCleanup) {
			t.Fatalf("genuine route delete failure = %v, want ErrCleanup", err)
		}
	})

	// Failed state query during Clear MUST also fail closed (never mask delete errors).
	t.Run("failed_show_query_does_not_mask_delete_error", func(t *testing.T) {
		runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			if strings.Contains(cmd, " delete address ") || strings.Contains(cmd, " show addresses ") {
				return []byte("Access is denied.\r\n"), errors.New("exit status 1")
			}
			return nil, nil
		}
		backend, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, "", runner)
		if err != nil {
			t.Fatal(err)
		}
		plan := Plan{
			Link:      "testvpn",
			Table:     1050,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.49.0.2/24")},
		}
		if err := backend.Clear(t.Context(), plan); !errors.Is(err, ErrCleanup) {
			t.Fatalf("failed show query masked delete error: got %v, want ErrCleanup", err)
		}
	})
}
