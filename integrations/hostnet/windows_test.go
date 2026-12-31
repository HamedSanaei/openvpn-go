//go:build windows

package hostnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
			addrs := map[string]int{} // "ipv4:10.49.0.2" -> prefixBits
			routes := map[string]bool{}
			applyIdx := 0
			runner := func(_ context.Context, path string, args ...string) ([]byte, error) {
				cmd := strings.Join(args, " ")
				if strings.Contains(cmd, "Get-NetRoute") {
					entries := []map[string]any{
						{"DestinationPrefix": "0.0.0.0/0", "InterfaceAlias": "Ethernet", "InterfaceIndex": 1, "AddressFamily": "IPv4"},
						{"DestinationPrefix": "::/0", "InterfaceAlias": "Ethernet", "InterfaceIndex": 1, "AddressFamily": "IPv6"},
					}
					for key := range routes {
						proto, pfx, _ := strings.Cut(key, ":")
						fam := "IPv6"
						if proto == "ipv4" {
							fam = "IPv4"
						}
						entries = append(entries, map[string]any{
							"DestinationPrefix": pfx,
							"InterfaceAlias":    "testvpn",
							"InterfaceIndex":    25,
							"AddressFamily":     fam,
						})
					}
					return json.Marshal(entries)
				}
				if strings.Contains(cmd, "Get-NetIPAddress") {
					entries := []map[string]any{
						{"IPAddress": "127.0.0.1", "PrefixLength": 8, "InterfaceAlias": "Loopback Pseudo-Interface 1", "InterfaceIndex": 1, "AddressFamily": "IPv4"},
					}
					for key, bits := range addrs {
						proto, ip, _ := strings.Cut(key, ":")
						fam := "IPv6"
						if proto == "ipv4" {
							fam = "IPv4"
						}
						entries = append(entries, map[string]any{
							"IPAddress":      ip,
							"PrefixLength":   bits,
							"InterfaceAlias": "testvpn",
							"InterfaceIndex": 25,
							"AddressFamily":  fam,
						})
					}
					return json.Marshal(entries)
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
								addrs["ipv4:"+v] = 24
							}
						}
					case strings.Contains(cmd, "ipv6 add address"):
						for _, a := range args {
							if v, ok := strings.CutPrefix(a, "address="); ok {
								pfx := netip.MustParsePrefix(v)
								addrs["ipv6:"+pfx.Addr().String()] = pfx.Bits()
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
					if _, exists := addrs[key]; !exists {
						return []byte("Element not found.\r\n"), errors.New("exit status 1")
					}
					delete(addrs, key)
					return nil, nil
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
			case strings.Contains(cmd, "Get-NetRoute"):
				return []byte(`[{"DestinationPrefix":"10.9.0.0/24","InterfaceAlias":"testvpn","InterfaceIndex":25,"AddressFamily":"IPv4"}]`), nil
			default:
				return nil, nil
			}
		}
		backend, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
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
			if strings.Contains(cmd, " delete address ") || strings.Contains(cmd, "Get-NetIPAddress") {
				return []byte("Access is denied.\r\n"), errors.New("exit status 1")
			}
			return nil, nil
		}
		backend, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
		if err != nil {
			t.Fatal(err)
		}
		plan := Plan{
			Link:      "testvpn",
			Table:     1050,
			Addresses: []netip.Prefix{netip.MustParsePrefix("10.49.0.2/24")},
		}
		if err := backend.Clear(t.Context(), plan); !errors.Is(err, ErrCleanup) {
			t.Fatalf("failed address query masked delete error: got %v, want ErrCleanup", err)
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
		applyFailed := false
		runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			cmd := strings.Join(args, " ")
			if strings.Contains(cmd, "Get-NetRoute") {
				if applyFailed {
					return []byte("access denied"), errors.New("exit status 1")
				}
				return []byte("[]"), nil
			}
			if strings.Contains(cmd, "Get-NetIPAddress") {
				return []byte("access denied"), errors.New("exit status 1")
			}
			if strings.Contains(cmd, " add route ") {
				applyFailed = true
				return []byte("simulated apply failure"), errors.New("exit status 1")
			}
			if strings.Contains(cmd, " delete ") {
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

func TestWindowsRealActiveAddressQueryParsesCleanly(t *testing.T) {
	b, err := WindowsBackend("testvpn", 1050, false)
	if err != nil {
		t.Fatalf("WindowsBackend: %v", err)
	}
	wb := b.(windowsBackend)
	addrs, err := wb.queryActiveAddresses(t.Context())
	if err != nil {
		t.Fatalf("real Windows Get-NetIPAddress query failed: %v", err)
	}
	if len(addrs) == 0 {
		t.Fatal("expected at least one active address from real Windows Get-NetIPAddress")
	}
	// Verify an unused ULA address on a non-existent test interface is positively absent.
	if !wb.addressAbsent(t.Context(), netip.MustParsePrefix("fdff:5a7c:91e2:4499::2/128")) {
		t.Fatal("unused ULA address falsely reported present on real host")
	}
}

func TestWindowsCleanupStructuredVerification(t *testing.T) {
	const (
		netshPath = `C:\Windows\System32\netsh.exe`
		psPath    = `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
	)

	t.Run("route_absence_verification", func(t *testing.T) {
		v4Route := netip.MustParsePrefix("10.9.0.0/24")
		v6Route := netip.MustParsePrefix("fd00:50::/48")
		cases := []struct {
			name       string
			route      netip.Prefix
			ps         string
			queryOut   string
			queryErr   error
			timeoutCtx bool
			wantAbsent bool
		}{
			{
				name:       "owned_ipv4_route_exists",
				route:      v4Route,
				ps:         psPath,
				queryOut:   `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"},{"DestinationPrefix":"10.9.0.0/24","InterfaceAlias":"testvpn","InterfaceIndex":25,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "owned_ipv6_route_exists",
				route:      v6Route,
				ps:         psPath,
				queryOut:   `[{"DestinationPrefix":"fd00:50::/48","InterfaceAlias":"TESTVPN","InterfaceIndex":25,"AddressFamily":"IPv6"}]`,
				wantAbsent: false,
			},
			{
				name:       "owned_route_absent_with_foreign_routes_present",
				route:      v4Route,
				ps:         psPath,
				queryOut:   `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"},{"DestinationPrefix":"10.9.0.0/24","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantAbsent: true,
			},
			{
				name:       "malformed_json",
				route:      v4Route,
				ps:         psPath,
				queryOut:   `[{"DestinationPrefix":`,
				wantAbsent: false,
			},
			{
				name:       "trailing_data_json",
				route:      v4Route,
				ps:         psPath,
				queryOut:   `[] trailing`,
				wantAbsent: false,
			},
			{
				name:       "null_json",
				route:      v4Route,
				ps:         psPath,
				queryOut:   `null`,
				wantAbsent: false,
			},
			{
				name:       "empty_output",
				route:      v4Route,
				ps:         psPath,
				queryOut:   ``,
				wantAbsent: false,
			},
			{
				name:       "missing_interface_alias",
				route:      v4Route,
				ps:         psPath,
				queryOut:   `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"","InterfaceIndex":4,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "missing_interface_index",
				route:      v4Route,
				ps:         psPath,
				queryOut:   `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "zero_interface_index",
				route:      v4Route,
				ps:         psPath,
				queryOut:   `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":0,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "query_failure",
				route:      v4Route,
				ps:         psPath,
				queryErr:   errors.New("Get-NetRoute failed"),
				wantAbsent: false,
			},
			{
				name:       "missing_powershell_path",
				route:      v4Route,
				ps:         "",
				queryOut:   `[]`,
				wantAbsent: false,
			},
			{
				name:       "query_timeout",
				route:      v4Route,
				ps:         psPath,
				queryErr:   context.DeadlineExceeded,
				timeoutCtx: true,
				wantAbsent: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var deleteTargets []string
				runner := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
					cmd := strings.Join(args, " ")
					if strings.Contains(cmd, " delete route ") {
						deleteTargets = append(deleteTargets, cmd)
						return []byte("Element not found.\r\n"), errors.New("exit status 1")
					}
					if strings.Contains(cmd, " delete address ") {
						return nil, nil
					}
					if strings.Contains(cmd, "Get-NetRoute") {
						if ctx.Err() != nil {
							return nil, ctx.Err()
						}
						return []byte(tc.queryOut), tc.queryErr
					}
					return nil, fmt.Errorf("unexpected command: %s", cmd)
				}
				b, err := newWindowsBackend("testvpn", 1050, false, netshPath, tc.ps, runner)
				if err != nil {
					t.Fatal(err)
				}
				wb := b.(windowsBackend)
				ctx := t.Context()
				if tc.timeoutCtx {
					var cancel context.CancelFunc
					ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
					defer cancel()
				}
				if got := wb.routeAbsent(ctx, tc.route); got != tc.wantAbsent {
					t.Fatalf("routeAbsent(%s) = %t, want %t", tc.route, got, tc.wantAbsent)
				}
				plan := Plan{
					Link:      "testvpn",
					Table:     1050,
					Addresses: []netip.Prefix{netip.MustParsePrefix("10.49.0.2/24")},
					Routes:    []netip.Prefix{tc.route},
				}
				clearErr := wb.Clear(ctx, plan)
				if tc.wantAbsent && clearErr != nil {
					t.Fatalf("Clear with verified absent route = %v, want nil", clearErr)
				}
				if !tc.wantAbsent && !errors.Is(clearErr, ErrCleanup) {
					t.Fatalf("Clear without proven route absence = %v, want ErrCleanup", clearErr)
				}
				for _, del := range deleteTargets {
					if !strings.Contains(del, "interface=testvpn") {
						t.Fatalf("foreign interface targeted for route delete: %s", del)
					}
				}
			})
		}
	})

	t.Run("address_absence_verification", func(t *testing.T) {
		v4Addr := netip.MustParsePrefix("10.49.0.2/24")
		v6Addr := netip.MustParsePrefix("fd00:49::2/64")
		cases := []struct {
			name       string
			addr       netip.Prefix
			ps         string
			queryOut   string
			queryErr   error
			timeoutCtx bool
			wantAbsent bool
		}{
			{
				name:       "owned_ipv4_address_exists",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"127.0.0.1","PrefixLength":8,"InterfaceAlias":"Loopback Pseudo-Interface 1","InterfaceIndex":1,"AddressFamily":"IPv4"},{"IPAddress":"10.49.0.2","PrefixLength":24,"InterfaceAlias":"testvpn","InterfaceIndex":25,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "owned_ipv6_address_exists",
				addr:       v6Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"fe80::1%5","PrefixLength":64,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv6"},{"IPAddress":"fd00:49::2","PrefixLength":64,"InterfaceAlias":"TESTVPN","InterfaceIndex":25,"AddressFamily":"IPv6"}]`,
				wantAbsent: false,
			},
			{
				name:       "owned_address_absent",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"fe80::1%5","PrefixLength":64,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv6"},{"IPAddress":"192.168.1.10","PrefixLength":24,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv4"}]`,
				wantAbsent: true,
			},
			{
				name:       "wrong_interface_same_ip_is_absent_on_owned_interface",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"10.49.0.2","PrefixLength":24,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv4"}]`,
				wantAbsent: true,
			},
			{
				name:       "malformed_json",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":`,
				wantAbsent: false,
			},
			{
				name:       "trailing_data_json",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[] garbage`,
				wantAbsent: false,
			},
			{
				name:       "null_json",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `null`,
				wantAbsent: false,
			},
			{
				name:       "empty_output",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   ``,
				wantAbsent: false,
			},
			{
				name:       "missing_ip_address",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"","PrefixLength":24,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "invalid_ip_address",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"not-an-ip","PrefixLength":24,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "missing_prefix_length",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"192.168.1.10","InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "out_of_range_prefix_length",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"192.168.1.10","PrefixLength":33,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "missing_interface_alias",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"192.168.1.10","PrefixLength":24,"InterfaceAlias":"","InterfaceIndex":5,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "zero_interface_index",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"192.168.1.10","PrefixLength":24,"InterfaceAlias":"Ethernet","InterfaceIndex":0,"AddressFamily":"IPv4"}]`,
				wantAbsent: false,
			},
			{
				name:       "mismatched_address_family",
				addr:       v4Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"192.168.1.10","PrefixLength":24,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv6"}]`,
				wantAbsent: false,
			},
			{
				name:       "mismatched_ipv6_zone",
				addr:       v6Addr,
				ps:         psPath,
				queryOut:   `[{"IPAddress":"fe80::1%99","PrefixLength":64,"InterfaceAlias":"Ethernet","InterfaceIndex":5,"AddressFamily":"IPv6"}]`,
				wantAbsent: false,
			},
			{
				name:       "query_failure",
				addr:       v4Addr,
				ps:         psPath,
				queryErr:   errors.New("Get-NetIPAddress failed"),
				wantAbsent: false,
			},
			{
				name:       "missing_powershell_path",
				addr:       v4Addr,
				ps:         "",
				queryOut:   `[]`,
				wantAbsent: false,
			},
			{
				name:       "query_timeout",
				addr:       v4Addr,
				ps:         psPath,
				queryErr:   context.DeadlineExceeded,
				timeoutCtx: true,
				wantAbsent: false,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var deleteTargets []string
				runner := func(ctx context.Context, _ string, args ...string) ([]byte, error) {
					cmd := strings.Join(args, " ")
					if strings.Contains(cmd, " delete address ") {
						deleteTargets = append(deleteTargets, cmd)
						return []byte("Element not found.\r\n"), errors.New("exit status 1")
					}
					if strings.Contains(cmd, "Get-NetIPAddress") {
						if ctx.Err() != nil {
							return nil, ctx.Err()
						}
						return []byte(tc.queryOut), tc.queryErr
					}
					return nil, fmt.Errorf("unexpected command: %s", cmd)
				}
				b, err := newWindowsBackend("testvpn", 1050, false, netshPath, tc.ps, runner)
				if err != nil {
					t.Fatal(err)
				}
				wb := b.(windowsBackend)
				ctx := t.Context()
				if tc.timeoutCtx {
					var cancel context.CancelFunc
					ctx, cancel = context.WithDeadline(ctx, time.Now().Add(-time.Second))
					defer cancel()
				}
				if got := wb.addressAbsent(ctx, tc.addr); got != tc.wantAbsent {
					t.Fatalf("addressAbsent(%s) = %t, want %t", tc.addr, got, tc.wantAbsent)
				}
				plan := Plan{Link: "testvpn", Table: 1050, Addresses: []netip.Prefix{tc.addr}}
				clearErr := wb.Clear(ctx, plan)
				if tc.wantAbsent && clearErr != nil {
					t.Fatalf("Clear with verified absent address = %v, want nil", clearErr)
				}
				if !tc.wantAbsent && !errors.Is(clearErr, ErrCleanup) {
					t.Fatalf("Clear without proven address absence = %v, want ErrCleanup", clearErr)
				}
				for _, del := range deleteTargets {
					if !strings.Contains(del, "testvpn") {
						t.Fatalf("foreign interface targeted for address delete: %s", del)
					}
				}
			})
		}
	})

	t.Run("transactional_cleanup_journal_retention_and_recovery", func(t *testing.T) {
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
		}.WithNetworkOptions([]tunnel.Route{{Destination: netip.MustParsePrefix("10.9.0.0/24")}}, tunnel.DNSConfig{})
		gen := client.TunnelGeneration{Number: 1, Control: client.ControlInfo{Tunnel: cfg}}

		foreignRouteJSON := `[{"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"},{"DestinationPrefix":"192.168.50.0/24","InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`
		foreignAddrJSON := `[{"IPAddress":"192.168.50.10","PrefixLength":24,"InterfaceAlias":"Ethernet","InterfaceIndex":4,"AddressFamily":"IPv4"}]`

		// 1. Failed delete + positively verified absence => idempotent cleanup removes journal, foreign untouched.
		t.Run("failed_delete_with_verified_absence_clears_journal", func(t *testing.T) {
			var deleteCmds []string
			runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
				cmd := strings.Join(args, " ")
				switch {
				case strings.Contains(cmd, "Get-NetRoute"):
					return []byte(foreignRouteJSON), nil
				case strings.Contains(cmd, "Get-NetIPAddress"):
					return []byte(foreignAddrJSON), nil
				case strings.Contains(cmd, " delete "):
					deleteCmds = append(deleteCmds, cmd)
					return []byte("Element not found."), errors.New("exit status 1")
				default:
					return nil, nil
				}
			}
			jDir := filepath.Join(t.TempDir(), "j-idempotent")
			if err := EnsureJournalDir(jDir); err != nil {
				t.Fatal(err)
			}
			j, err := OpenJournal(jDir)
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			b, err := newWindowsBackend("testvpn", 1050, false, netshPath, psPath, runner)
			if err != nil {
				t.Fatal(err)
			}
			ctrl, err := New(pol, b, j)
			if err != nil {
				t.Fatal(err)
			}
			rb, err := ctrl.Configure(t.Context(), gen)
			if err != nil || rb == nil {
				t.Fatalf("Configure = (%v, %v)", rb != nil, err)
			}
			rb()
			if ctrl.CleanupError() != nil {
				t.Fatalf("CleanupError = %v, want nil on positively verified absence", ctrl.CleanupError())
			}
			if pending, err := j.Load(); err != nil || pending != nil {
				t.Fatalf("journal not deleted after verified absent cleanup: pending=%+v err=%v", pending, err)
			}
			for _, cmd := range deleteCmds {
				if strings.Contains(cmd, "Ethernet") || strings.Contains(cmd, "192.168.50") {
					t.Fatalf("foreign resource targeted by delete: %s", cmd)
				}
			}
		})

		// 2. Failed delete + malformed query OR query failure => ErrCleanup retains journal; subsequent recovery removes journal.
		for _, mode := range []string{"malformed_query", "query_failure"} {
			t.Run("failed_delete_"+mode+"_retains_journal_until_recovery", func(t *testing.T) {
				phase := "apply"
				var deleteCmds []string
				runner := func(_ context.Context, _ string, args ...string) ([]byte, error) {
					cmd := strings.Join(args, " ")
					switch {
					case strings.Contains(cmd, "Get-NetRoute"):
						if phase == "apply" || phase == "recover" {
							return []byte(foreignRouteJSON), nil
						}
						if mode == "malformed_query" {
							return []byte(`[{"DestinationPrefix":`), nil
						}
						return nil, errors.New("PowerShell Get-NetRoute failure")
					case strings.Contains(cmd, "Get-NetIPAddress"):
						if phase == "recover" {
							return []byte(foreignAddrJSON), nil
						}
						if mode == "malformed_query" {
							return []byte(`not-json`), nil
						}
						return nil, errors.New("PowerShell Get-NetIPAddress failure")
					case strings.Contains(cmd, " delete "):
						deleteCmds = append(deleteCmds, cmd)
						if phase == "recover" {
							return nil, nil
						}
						return []byte("Access is denied."), errors.New("exit status 1")
					default:
						return nil, nil
					}
				}
				jDir := filepath.Join(t.TempDir(), "j-"+mode)
				if err := EnsureJournalDir(jDir); err != nil {
					t.Fatal(err)
				}
				j, err := OpenJournal(jDir)
				if err != nil {
					t.Fatal(err)
				}
				defer j.Close()
				b, err := newWindowsBackend("testvpn", 1050, false, netshPath, psPath, runner)
				if err != nil {
					t.Fatal(err)
				}
				ctrl, err := New(pol, b, j)
				if err != nil {
					t.Fatal(err)
				}
				rb, err := ctrl.Configure(t.Context(), gen)
				if err != nil || rb == nil {
					t.Fatalf("Configure = (%v, %v)", rb != nil, err)
				}

				// Trigger cleanup failure with unverified absence -> ErrCleanup + retained journal.
				phase = "fail_clear"
				rb()
				if !errors.Is(ctrl.CleanupError(), ErrCleanup) {
					t.Fatalf("CleanupError(%s) = %v, want ErrCleanup", mode, ctrl.CleanupError())
				}
				if pending, err := j.Load(); err != nil || pending == nil {
					t.Fatalf("journal was NOT retained after %s ErrCleanup: pending=%+v err=%v", mode, pending, err)
				}

				// Subsequent recovery succeeds and removes durable journal.
				phase = "recover"
				if err := ctrl.Recover(t.Context()); err != nil {
					t.Fatalf("Recover after %s = %v, want nil", mode, err)
				}
				if pending, err := j.Load(); err != nil || pending != nil {
					t.Fatalf("journal not removed after successful recovery: pending=%+v err=%v", pending, err)
				}
				for _, cmd := range deleteCmds {
					if strings.Contains(cmd, "Ethernet") || strings.Contains(cmd, "192.168.50") {
						t.Fatalf("foreign resource targeted by delete: %s", cmd)
					}
				}
			})
		}
	})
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
