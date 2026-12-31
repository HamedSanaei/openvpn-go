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
	"golang.org/x/sys/windows"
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
		cmd := strings.Join(args, " ")
		if strings.Contains(cmd, "Get-NetRoute") {
			return []byte(`[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":1,"AddressFamily":"IPv4"},{"DestinationPrefix":"::/0","InterfaceAlias":"Ethernet","InterfaceIndex":1,"AddressFamily":"IPv6"}]`), nil
		}
		idx := len(calls)
		calls = append(calls, path+" "+cmd)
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
	noDNS, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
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
				if strings.Contains(cmd, "Get-NetRoute") {
					return []byte(`[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":1,"AddressFamily":"IPv4"},{"DestinationPrefix":"::/0","InterfaceAlias":"Ethernet","InterfaceIndex":1,"AddressFamily":"IPv6"}]`), nil
				}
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

type countingWindowsJournal struct {
	memoryJournal
	saveCalls int
}

func (j *countingWindowsJournal) Save(plan Plan) error {
	j.saveCalls++
	return j.memoryJournal.Save(plan)
}

func TestWindowsRoutePrecheckUnit(t *testing.T) {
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
		{Destination: netip.MustParsePrefix("10.9.0.0/16")},
		{Destination: netip.MustParsePrefix("fd00:50::/48")},
	}, tunnel.DNSConfig{})
	gen := client.TunnelGeneration{
		Number:     1,
		RemoteAddr: netip.MustParseAddr("198.51.100.10"),
		Control:    client.ControlInfo{Tunnel: cfg},
	}

	t.Run("harmless_default_less_specific_and_non_overlapping_routes_allowed", func(t *testing.T) {
		routeJSON := `[
			{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"},
			{"DestinationPrefix":"::/0","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv6"},
			{"DestinationPrefix":"10.0.0.0/8","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"},
			{"DestinationPrefix":"192.168.1.0/24","InterfaceAlias":"Wi-Fi","InterfaceIndex":7,"AddressFamily":"IPv4"},
			{"DestinationPrefix":"2001:db8::/32","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv6"}
		]`
		var queried int
		var applied int
		runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			if strings.Contains(cmd, "Get-NetRoute") {
				queried++
				return []byte(routeJSON), nil
			}
			if strings.Contains(cmd, " add ") {
				applied++
			}
			return nil, nil
		}
		backend, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
		if err != nil {
			t.Fatal(err)
		}
		store := &countingWindowsJournal{}
		ctrl, err := New(pol, backend, store)
		if err != nil {
			t.Fatal(err)
		}
		rb, err := ctrl.Configure(t.Context(), gen)
		if err != nil || rb == nil {
			t.Fatalf("Configure = (rb=%v, %v), want success", rb != nil, err)
		}
		if queried == 0 || applied == 0 || store.saveCalls != 1 {
			t.Fatalf("expected route precheck + apply + journal save, got queried=%d applied=%d saveCalls=%d", queried, applied, store.saveCalls)
		}
		rb()
		if ctrl.CleanupError() != nil {
			t.Fatalf("CleanupError = %v", ctrl.CleanupError())
		}
	})

	t.Run("foreign_conflicts_malformed_json_and_command_failures_fail_closed", func(t *testing.T) {
		cases := []struct {
			name      string
			psPath    string
			routeJSON string
			queryErr  error
			wantErr   error
		}{
			{
				name:      "foreign_more_specific_ipv4_route",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"},{"DestinationPrefix":"10.9.1.0/24","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrScopeConflict,
			},
			{
				name:      "foreign_more_specific_ipv6_route",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"::/0","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv6"},{"DestinationPrefix":"fd00:50:0:1::/64","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv6"}]`,
				wantErr:   ErrScopeConflict,
			},
			{
				name:      "foreign_same_prefix_ipv4_route",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"10.9.0.0/16","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrScopeConflict,
			},
			{
				name:      "foreign_same_prefix_ipv6_route",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"fd00:50::/48","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv6"}]`,
				wantErr:   ErrScopeConflict,
			},
			{
				name:      "foreign_more_specific_overlapping_connected_ipv4_subnet",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"10.49.0.128/25","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrScopeConflict,
			},
			{
				name:      "foreign_same_prefix_connected_ipv4_subnet",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"10.49.0.0/24","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrScopeConflict,
			},
			{
				name:      "foreign_more_specific_overlapping_connected_ipv6_subnet",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"fd00:49:0:0:1::/80","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv6"}]`,
				wantErr:   ErrScopeConflict,
			},
			{
				name:      "malformed_json_syntax",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":`,
				wantErr:   ErrApply,
			},
			{
				name:      "malformed_json_null",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `null`,
				wantErr:   ErrApply,
			},
			{
				name:      "malformed_json_object",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `{"DestinationPrefix":"0.0.0.0/0"}`,
				wantErr:   ErrApply,
			},
			{
				name:      "malformed_empty_output",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: ``,
				wantErr:   ErrApply,
			},
			{
				name:      "malformed_trailing_data",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[] garbage`,
				wantErr:   ErrApply,
			},
			{
				name:     "route_query_command_failure",
				psPath:   `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				queryErr: errors.New("Get-NetRoute access denied"),
				wantErr:  ErrApply,
			},
			{
				name:    "missing_powershell_path_fails_closed",
				psPath:  "",
				wantErr: ErrApply,
			},
			{
				name:      "missing_destination_prefix",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrApply,
			},
			{
				name:      "invalid_destination_prefix",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"not-a-prefix","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrApply,
			},
			{
				name:      "unmasked_destination_prefix",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"10.9.1.5/24","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrApply,
			},
			{
				name:      "missing_interface_alias",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrApply,
			},
			{
				name:      "missing_interface_index",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","AddressFamily":"IPv4"}]`,
				wantErr:   ErrApply,
			},
			{
				name:      "zero_interface_index",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":0,"AddressFamily":"IPv4"}]`,
				wantErr:   ErrApply,
			},
			{
				name:      "missing_address_family",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":4}]`,
				wantErr:   ErrApply,
			},
			{
				name:      "mismatched_address_family",
				psPath:    `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`,
				routeJSON: `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv6"}]`,
				wantErr:   ErrApply,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var mutated []string
				runner := func(_ context.Context, path string, args ...string) ([]byte, error) {
					cmd := strings.Join(args, " ")
					if strings.Contains(cmd, "Get-NetRoute") {
						return []byte(tc.routeJSON), tc.queryErr
					}
					mutated = append(mutated, path+" "+cmd)
					return nil, nil
				}
				backend, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, tc.psPath, runner)
				if err != nil {
					t.Fatal(err)
				}
				store := &countingWindowsJournal{}
				ctrl, err := New(pol, backend, store)
				if err != nil {
					t.Fatal(err)
				}
				rb, err := ctrl.Configure(t.Context(), gen)
				if rb != nil || !errors.Is(err, tc.wantErr) {
					t.Fatalf("Configure = (rb=%v, %v), want %v", rb != nil, err, tc.wantErr)
				}
				if store.saveCalls != 0 || store.pending != nil {
					t.Fatalf("journal modified despite failed precheck: saveCalls=%d pending=%+v", store.saveCalls, store.pending)
				}
				if len(mutated) != 0 {
					t.Fatalf("host mutations executed despite failed precheck: %v", mutated)
				}

				// Direct Apply (used by server mode) must also fail closed with zero host mutations.
				serverPlan := Plan{
					Link:      "testvpn",
					Table:     1050,
					Addresses: []netip.Prefix{netip.MustParsePrefix("10.49.0.1/24"), netip.MustParsePrefix("fd00:49::1/64")},
					Routes:    []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16"), netip.MustParsePrefix("fd00:50::/48")},
				}
				if err := backend.Apply(t.Context(), serverPlan); !errors.Is(err, tc.wantErr) {
					t.Fatalf("direct Apply = %v, want %v", err, tc.wantErr)
				}
				if len(mutated) != 0 {
					t.Fatalf("direct Apply executed host mutations despite failed precheck: %v", mutated)
				}
			})
		}
	})

	t.Run("connected_subnet_capturing_outer_endpoint_rejected_before_precheck", func(t *testing.T) {
		var runnerCalls int
		runner := func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			runnerCalls++
			return []byte("[]"), nil
		}
		backend, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
		if err != nil {
			t.Fatal(err)
		}
		store := &countingWindowsJournal{}
		ctrl, err := New(pol, backend, store)
		if err != nil {
			t.Fatal(err)
		}
		// Outer VPN server peer 10.49.0.250 lies inside the connected subnet 10.49.0.0/24
		// that Windows netsh add address 10.49.0.2/24 would automatically install.
		capturingGen := client.TunnelGeneration{
			Number:     1,
			RemoteAddr: netip.MustParseAddr("10.49.0.250"),
			Control: client.ControlInfo{Tunnel: tunnel.Configuration{
				Topology:    tunnel.TopologySubnet,
				IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
				GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
			}},
		}
		if rb, err := ctrl.Configure(t.Context(), capturingGen); rb != nil || !errors.Is(err, ErrPolicy) {
			t.Fatalf("connected subnet capturing outer peer = (rb=%v, %v), want ErrPolicy", rb != nil, err)
		}
		if runnerCalls != 0 || store.saveCalls != 0 || store.pending != nil {
			t.Fatalf("expected zero host/journal actions, got runnerCalls=%d saveCalls=%d pending=%+v", runnerCalls, store.saveCalls, store.pending)
		}
	})

	t.Run("failed_cleanup_retains_journal_on_windows", func(t *testing.T) {
		runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			if strings.Contains(cmd, "Get-NetRoute") {
				return []byte("[]"), nil
			}
			if strings.Contains(cmd, " add route ") {
				return []byte("simulated apply failure"), errors.New("exit status 1")
			}
			if strings.Contains(cmd, " delete ") || strings.Contains(cmd, " show ") {
				return []byte("access denied"), errors.New("exit status 1")
			}
			return nil, nil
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
		backend, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
		if err != nil {
			t.Fatal(err)
		}
		ctrl, err := New(pol, backend, journal)
		if err != nil {
			t.Fatal(err)
		}
		if rb, err := ctrl.Configure(t.Context(), gen); rb != nil || !errors.Is(err, ErrApply) || !errors.Is(err, ErrCleanup) {
			t.Fatalf("Configure = (rb=%v, %v), want ErrApply+ErrCleanup", rb != nil, err)
		}
		if pending, err := journal.Load(); err != nil || pending == nil {
			t.Fatalf("journal not retained after cleanup failure: pending=%+v err=%v", pending, err)
		}
	})
}

func TestWindowsSharedHostScopeReservationRejectsDifferentTables(t *testing.T) {
	scopeDir := filepath.Join(t.TempDir(), "scopes")

	lock1, err := ReserveScope(scopeDir, 1050, 1050)
	if err != nil {
		t.Fatalf("ReserveScope(1050, 1050) = %v", err)
	}
	// On Windows, a different table and different priority MUST still fail
	// closed because Windows uses one global active routing table.
	if dup, err := ReserveScope(scopeDir, 1051, 1051); !errors.Is(err, ErrScopeConflict) {
		if dup != nil {
			_ = dup.Close()
		}
		t.Fatalf("ReserveScope(1051, 1051) while 1050 active = %v, want ErrScopeConflict", err)
	}
	// Server-style reservation (priority 0) must also fail while client holds the lock.
	if srvDup, err := ReserveScope(scopeDir, 1050, 0); !errors.Is(err, ErrScopeConflict) {
		if srvDup != nil {
			_ = srvDup.Close()
		}
		t.Fatalf("ReserveScope(1050, 0) while client active = %v, want ErrScopeConflict", err)
	}
	if err := lock1.Close(); err != nil {
		t.Fatalf("lock1.Close() = %v", err)
	}
	// Reacquisition succeeds cleanly after release.
	lock2, err := ReserveScope(scopeDir, 1051, 1051)
	if err != nil {
		t.Fatalf("ReserveScope(1051, 1051) after release = %v", err)
	}
	_ = lock2.Close()
}

func TestWindowsRealActiveRouteQueryParsesCleanly(t *testing.T) {
	b, err := WindowsBackend("testvpn", 1050, false)
	if err != nil {
		t.Fatalf("WindowsBackend: %v", err)
	}
	wb := b.(windowsBackend)
	routes, err := wb.queryActiveRoutes(t.Context())
	if err != nil {
		t.Fatalf("real Windows Get-NetRoute query failed: %v", err)
	}
	if len(routes) == 0 {
		t.Fatal("expected at least one active route from real Windows Get-NetRoute")
	}
	// Verify a non-conflicting documentation/ULA test plan passes precheck on
	// the real host active routing table (normal default routes must not block).
	plan := Plan{
		Link:      "testvpn",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("fdff:5a7c:91e2:4400::2/128")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("fdff:5a7c:91e2:4401::/64")},
	}
	if err := wb.precheck(t.Context(), plan); err != nil {
		t.Fatalf("real Windows precheck rejected non-overlapping ULA plan: %v", err)
	}
}

func TestWindowsForeignRouteConflictElevated(t *testing.T) {
	if os.Getenv("OPENVPN_TEST_HOSTNET_WINDOWS") != "1" || !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("requires an explicitly authorized elevated Windows test host (OPENVPN_TEST_HOSTNET_WINDOWS=1)")
	}
	// Live elevated Windows qualification harness: installs a temporary foreign
	// /24 route on the Loopback interface, verifies WindowsBackend.Apply fails
	// closed with ErrScopeConflict on the enclosing /16 route while leaving the
	// foreign route untouched, removes the foreign route, and verifies normal
	// host default routes do not block precheck.
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal(err)
	}
	netsh := filepath.Join(sysDir, "netsh.exe")
	const foreignPrefix = "198.51.100.128/25"
	const enclosingPrefix = "198.51.100.0/24"
	if out, err := exec.CommandContext(t.Context(), netsh, "interface", "ipv4", "add", "route",
		"prefix="+foreignPrefix, "interface=Loopback Pseudo-Interface 1", "store=active").CombinedOutput(); err != nil {
		t.Fatalf("setup foreign route failed: %v %s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command(netsh, "interface", "ipv4", "delete", "route",
			"prefix="+foreignPrefix, "interface=Loopback Pseudo-Interface 1", "store=active").Run()
	})
	b, err := WindowsBackend("testvpn", 1050, false)
	if err != nil {
		t.Fatal(err)
	}
	plan := Plan{
		Link:      "testvpn",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("fdff:5a7c:91e2:4402::2/128")},
		Routes:    []netip.Prefix{netip.MustParsePrefix(enclosingPrefix)},
	}
	if err := b.Apply(t.Context(), plan); !errors.Is(err, ErrScopeConflict) {
		t.Fatalf("Apply with foreign more-specific route = %v, want ErrScopeConflict", err)
	}
	// Confirm foreign route remains untouched in ActiveStore.
	wb := b.(windowsBackend)
	routes, err := wb.queryActiveRoutes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	wantForeign := netip.MustParsePrefix(foreignPrefix)
	for _, r := range routes {
		if r.Prefix == wantForeign {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("foreign route %s was modified or removed", foreignPrefix)
	}
}
