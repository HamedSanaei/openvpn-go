//go:build linux

package main

import (
	"bytes"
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

	"github.com/hamedsanaei/openvpn-go/integrations/hostnet"
)

func TestLinuxServerGatewayPrecheckUnit(t *testing.T) {
	v4Plan := hostnet.Plan{
		Link:      "ovpnsrv0",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.64.0.1/24")},
	}
	v6Plan := hostnet.Plan{
		Link:      "ovpnsrv0",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("fd00:64::1/64")},
	}
	dualPlan := hostnet.Plan{
		Link:  "ovpnsrv0",
		Table: 1050,
		Addresses: []netip.Prefix{
			netip.MustParsePrefix("10.64.0.1/24"),
			netip.MustParsePrefix("fd00:64::1/64"),
		},
	}

	type cmdResp struct {
		out string
		err error
	}

	cases := []struct {
		name    string
		plan    hostnet.Plan
		v4      cmdResp
		v6      cmdResp
		wantErr error
	}{
		// IPv4 conflict and allow cases.
		{
			name:    "ipv4_same_prefix_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"10.64.0.0/24","dev":"eth0","protocol":"kernel","scope":"link"}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		{
			name:    "ipv4_more_specific_subnet_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"10.64.0.128/25","dev":"eth0","scope":"link"}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		{
			name:    "ipv4_more_specific_host_route_without_cidr_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"10.64.0.5","dev":"eth0","scope":"link"}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		{
			name:    "ipv4_blackhole_same_prefix_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"type":"blackhole","dst":"10.64.0.0/24","flags":[]}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		{
			name:    "ipv4_multipath_ecmp_same_prefix_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"10.64.0.0/24","flags":[],"nexthops":[{"gateway":"192.0.2.1","dev":"eth0"},{"gateway":"192.0.2.2","dev":"eth1"}]}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		{
			name: "ipv4_default_route_allowed",
			plan: v4Plan,
			v4:   cmdResp{out: `[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"}]`},
		},
		{
			name: "ipv4_less_specific_enclosing_route_allowed",
			plan: v4Plan,
			v4:   cmdResp{out: `[{"dst":"10.64.0.0/16","dev":"eth0"}]`},
		},
		{
			name: "ipv4_disjoint_route_allowed",
			plan: v4Plan,
			v4:   cmdResp{out: `[{"dst":"10.65.0.0/24","dev":"eth0"}]`},
		},
		// IPv6 conflict and allow cases.
		{
			name:    "ipv6_same_prefix_rejected",
			plan:    v6Plan,
			v6:      cmdResp{out: `[{"dst":"fd00:64::/64","dev":"eth0","protocol":"kernel"}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		{
			name:    "ipv6_more_specific_subnet_rejected",
			plan:    v6Plan,
			v6:      cmdResp{out: `[{"dst":"fd00:64::1:0/112","dev":"eth0"}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		{
			name:    "ipv6_more_specific_host_route_without_cidr_rejected",
			plan:    v6Plan,
			v6:      cmdResp{out: `[{"dst":"fd00:64::5","dev":"eth0"}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		{
			name: "ipv6_default_route_allowed",
			plan: v6Plan,
			v6:   cmdResp{out: `[{"dst":"default","gateway":"fe80::1","dev":"eth0"}]`},
		},
		{
			name: "ipv6_less_specific_enclosing_route_allowed",
			plan: v6Plan,
			v6:   cmdResp{out: `[{"dst":"fd00::/16","dev":"eth0"}]`},
		},
		{
			name: "ipv6_disjoint_route_allowed",
			plan: v6Plan,
			v6:   cmdResp{out: `[{"dst":"fd00:65::/64","dev":"eth0"}]`},
		},
		// Dual-stack: IPv4 clean, IPv6 conflicting => rejected before any mutation.
		{
			name:    "dual_stack_ipv6_conflict_blocks_before_ipv4_mutation",
			plan:    dualPlan,
			v4:      cmdResp{out: `[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"}]`},
			v6:      cmdResp{out: `[{"dst":"fd00:64::/64","dev":"eth0"}]`},
			wantErr: hostnet.ErrScopeConflict,
		},
		// Failure handling (fail closed).
		{
			name:    "malformed_json_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"10.65.0.0/24"`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "json_null_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `null`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "non_array_json_object_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `{"dst":"10.65.0.0/24","dev":"eth0"}`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "trailing_json_data_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[] []`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "empty_output_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: ``},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "whitespace_only_output_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: "  \n\t "},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "missing_dst_field_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dev":"eth0","scope":"link"}]`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "missing_target_fields_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"10.65.0.0/24"}]`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "unicast_without_dev_or_gateway_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"10.65.0.0/24","type":"unicast"}]`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "null_array_element_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[null]`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "unmasked_prefix_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"10.65.0.1/24","dev":"eth0"}]`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "wrong_address_family_in_v4_table_rejected",
			plan:    v4Plan,
			v4:      cmdResp{out: `[{"dst":"fd00:65::/64","dev":"eth0"}]`},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "iproute2_command_failure_rejected",
			plan:    v4Plan,
			v4:      cmdResp{err: errors.New("exit status 2")},
			wantErr: hostnet.ErrApply,
		},
		{
			name:    "ipv6_iproute2_command_failure_rejected",
			plan:    v6Plan,
			v6:      cmdResp{err: errors.New("exit status 2")},
			wantErr: hostnet.ErrApply,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			orig := runLinuxIPCommand
			t.Cleanup(func() { runLinuxIPCommand = orig })

			var mutatedCmds []string
			runLinuxIPCommand = func(_ context.Context, args ...string) ([]byte, []byte, error) {
				cmd := strings.Join(args, " ")
				switch cmd {
				case "-j -4 route show table main":
					if tc.v4.err != nil {
						return []byte(tc.v4.out), []byte("command failed"), tc.v4.err
					}
					return []byte(tc.v4.out), nil, nil
				case "-j -6 route show table main":
					if tc.v6.err != nil {
						return []byte(tc.v6.out), []byte("command failed"), tc.v6.err
					}
					return []byte(tc.v6.out), nil, nil
				default:
					mutatedCmds = append(mutatedCmds, cmd)
					return nil, nil, nil
				}
			}

			jDir := filepath.Join(t.TempDir(), "srv-journal")
			if err := hostnet.EnsureJournalDir(jDir); err != nil {
				t.Fatal(err)
			}
			journal, err := hostnet.OpenJournal(jDir)
			if err != nil {
				t.Fatal(err)
			}
			defer journal.Close()

			clearCalls := 0
			rb, cfgErr := configureServerInterfaceWithJournal(
				t.Context(), journal, tc.plan, 1500,
				precheckPlatformServerInterface,
				applyPlatformServerInterface,
				func(context.Context, hostnet.Plan) error {
					clearCalls++
					return nil
				},
			)
			if tc.wantErr != nil {
				if cfgErr == nil || !errors.Is(cfgErr, tc.wantErr) {
					t.Fatalf("configureServerInterfaceWithJournal = (rb=%v, %v), want %v", rb != nil, cfgErr, tc.wantErr)
				}
				if len(mutatedCmds) != 0 {
					t.Fatalf("mutating ip commands executed despite precheck failure: %v", mutatedCmds)
				}
				if clearCalls != 0 {
					t.Fatalf("clearFn called %d times on pre-journal precheck failure, want 0", clearCalls)
				}
				if pending, err := journal.Load(); err != nil || pending != nil {
					t.Fatalf("journal persisted despite precheck rejection: pending=%+v err=%v", pending, err)
				}
				// Direct applyPlatformServerInterface callers must also fail before any host mutation.
				if directErr := applyPlatformServerInterface(t.Context(), tc.plan, 1500); directErr == nil || !errors.Is(directErr, tc.wantErr) {
					t.Fatalf("direct applyPlatformServerInterface = %v, want %v", directErr, tc.wantErr)
				}
				if len(mutatedCmds) != 0 {
					t.Fatalf("direct apply executed mutating ip commands despite precheck failure: %v", mutatedCmds)
				}
				return
			}

			if cfgErr != nil || rb == nil {
				t.Fatalf("configureServerInterfaceWithJournal = (rb=%v, %v), want success", rb != nil, cfgErr)
			}
			if len(mutatedCmds) != 1+len(tc.plan.Addresses) {
				t.Fatalf("mutatedCmds = %v, want link up + %d address adds", mutatedCmds, len(tc.plan.Addresses))
			}
			if pending, err := journal.Load(); err != nil || pending == nil {
				t.Fatalf("journal missing after successful server apply: pending=%+v err=%v", pending, err)
			}
			if err := rb(); err != nil {
				t.Fatalf("rollback failed: %v", err)
			}
			if clearCalls != 1 {
				t.Fatalf("clearCalls = %d, want 1", clearCalls)
			}
			if pending, err := journal.Load(); err != nil || pending != nil {
				t.Fatalf("journal remained after rollback: pending=%+v err=%v", pending, err)
			}
		})
	}
}

// TestLinuxServerGatewayRouteConflictInNamespace validates Linux server
// connected-route conflict detection against real iproute2 main routing tables
// inside an isolated Linux network namespace.
func TestLinuxServerGatewayRouteConflictInNamespace(t *testing.T) {
	if os.Getenv("OPENVPN_TEST_HOSTNET") != "1" {
		t.Skip("requires an explicitly isolated Linux network namespace with CAP_NET_ADMIN")
	}
	ctx := t.Context()
	runIP := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, linuxIPCommand, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %v failed: %v\n%s", args, err, out)
		}
		return string(out)
	}

	runIP("link", "set", "lo", "up")
	runIP("link", "add", "uplinksrv0", "type", "dummy")
	t.Cleanup(func() { exec.Command(linuxIPCommand, "link", "delete", "uplinksrv0").Run() })
	runIP("link", "set", "uplinksrv0", "up")
	// Physical interface baseline addresses and routes:
	// - IPv4 same-prefix fixture: 10.64.0.0/24 (connected on uplinksrv0)
	// - IPv4 more-specific fixture: 10.65.0.128/25 on uplinksrv0 (inside proposed 10.65.0.0/24)
	// - IPv4 default route: default dev uplinksrv0
	// - IPv4 disjoint route: 10.66.0.0/24 on uplinksrv0 (vs proposed 10.67.0.0/24)
	// - IPv6 same-prefix fixture: fd00:64::/64 (connected on uplinksrv0)
	// - IPv6 more-specific fixture: fd00:65::1:0/112 on uplinksrv0 (inside proposed fd00:65::/64)
	// - IPv6 default route: default dev uplinksrv0
	// - IPv6 disjoint route: fd00:66::/64 on uplinksrv0 (vs proposed fd00:67::/64)
	runIP("-4", "addr", "add", "10.64.0.10/24", "dev", "uplinksrv0")
	runIP("-4", "route", "add", "10.65.0.128/25", "dev", "uplinksrv0")
	runIP("-4", "route", "add", "10.66.0.0/24", "dev", "uplinksrv0")
	runIP("-4", "route", "add", "default", "dev", "uplinksrv0")
	runIP("-6", "addr", "add", "fd00:64::10/64", "dev", "uplinksrv0", "nodad")
	runIP("-6", "route", "add", "fd00:65::1:0/112", "dev", "uplinksrv0")
	runIP("-6", "route", "add", "fd00:66::/64", "dev", "uplinksrv0")
	runIP("-6", "route", "add", "default", "dev", "uplinksrv0")

	runIP("link", "add", "ovpnsrvchk0", "type", "dummy")
	t.Cleanup(func() { exec.Command(linuxIPCommand, "link", "delete", "ovpnsrvchk0").Run() })

	openJournal := func(t *testing.T, name string) *hostnet.FileJournal {
		t.Helper()
		jDir := filepath.Join(t.TempDir(), name)
		if err := hostnet.EnsureJournalDir(jDir); err != nil {
			t.Fatal(err)
		}
		j, err := hostnet.OpenJournal(jDir)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = j.Close() })
		return j
	}

	// 1. Rejected IPv4 and IPv6 conflict cases.
	rejectCases := []struct {
		name         string
		gateway      string
		foreignCheck string
		fam          string
	}{
		{
			name:         "ipv4_existing_same_prefix",
			gateway:      "10.64.0.1/24",
			foreignCheck: "10.64.0.0/24 dev uplinksrv0",
			fam:          "-4",
		},
		{
			name:         "ipv4_existing_more_specific",
			gateway:      "10.65.0.1/24",
			foreignCheck: "10.65.0.128/25 dev uplinksrv0",
			fam:          "-4",
		},
		{
			name:         "ipv6_existing_same_prefix",
			gateway:      "fd00:64::1/64",
			foreignCheck: "fd00:64::/64 dev uplinksrv0",
			fam:          "-6",
		},
		{
			name:         "ipv6_existing_more_specific",
			gateway:      "fd00:65::1/64",
			foreignCheck: "fd00:65::1:0/112 dev uplinksrv0",
			fam:          "-6",
		},
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			mainV4Before := runIP("-4", "route", "show", "table", "main")
			mainV6Before := runIP("-6", "route", "show", "table", "main")
			srvAddrBefore := runIP(tc.fam, "addr", "show", "dev", "ovpnsrvchk0")

			j := openJournal(t, tc.name)
			plan := hostnet.Plan{
				Link:      "ovpnsrvchk0",
				Table:     1050,
				Addresses: []netip.Prefix{netip.MustParsePrefix(tc.gateway)},
			}
			rb, err := configureServerInterfaceWithJournal(
				ctx, j, plan, 1500,
				precheckPlatformServerInterface,
				applyPlatformServerInterface,
				clearPlatformServerInterface,
			)
			if rb != nil || !errors.Is(err, hostnet.ErrScopeConflict) {
				t.Fatalf("configureServerInterfaceWithJournal(%s) = (rb=%v, %v), want ErrScopeConflict", tc.name, rb != nil, err)
			}

			// Verify no gateway address was added to ovpnsrvchk0.
			if got := runIP(tc.fam, "addr", "show", "dev", "ovpnsrvchk0"); got != srvAddrBefore {
				t.Fatalf("server interface addresses changed on rejected %s:\nbefore:\n%s\nafter:\n%s", tc.name, srvAddrBefore, got)
			}
			// Verify no connected route was installed and no foreign route was deleted/modified.
			mainV4After := runIP("-4", "route", "show", "table", "main")
			mainV6After := runIP("-6", "route", "show", "table", "main")
			if mainV4After != mainV4Before {
				t.Fatalf("IPv4 main table changed on rejected %s:\nbefore:\n%s\nafter:\n%s", tc.name, mainV4Before, mainV4After)
			}
			if mainV6After != mainV6Before {
				t.Fatalf("IPv6 main table changed on rejected %s:\nbefore:\n%s\nafter:\n%s", tc.name, mainV6Before, mainV6After)
			}
			if tableOut := runIP(tc.fam, "route", "show", "table", "main"); !strings.Contains(tableOut, tc.foreignCheck) {
				t.Fatalf("foreign route %q disturbed:\n%s", tc.foreignCheck, tableOut)
			}
			// Verify journal was NOT persisted.
			if pending, err := j.Load(); err != nil || pending != nil {
				t.Fatalf("journal persisted despite precheck rejection: pending=%+v err=%v", pending, err)
			}
		})
	}

	// 2. Allowed IPv4 and IPv6 cases (existing default route + disjoint routes).
	allowCases := []struct {
		name      string
		gateway   string
		connected string
		fam       string
	}{
		{
			name:      "ipv4_allowed_with_default_and_disjoint_routes",
			gateway:   "10.67.0.1/24",
			connected: "10.67.0.0/24 dev ovpnsrvchk0",
			fam:       "-4",
		},
		{
			name:      "ipv6_allowed_with_default_and_disjoint_routes",
			gateway:   "fd00:67::1/64",
			connected: "fd00:67::/64 dev ovpnsrvchk0",
			fam:       "-6",
		},
	}

	for _, tc := range allowCases {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			mainV4Before := runIP("-4", "route", "show", "table", "main")
			mainV6Before := runIP("-6", "route", "show", "table", "main")

			j := openJournal(t, tc.name)
			plan := hostnet.Plan{
				Link:      "ovpnsrvchk0",
				Table:     1050,
				Addresses: []netip.Prefix{netip.MustParsePrefix(tc.gateway)},
			}
			rb, err := configureServerInterfaceWithJournal(
				ctx, j, plan, 1500,
				precheckPlatformServerInterface,
				applyPlatformServerInterface,
				clearPlatformServerInterface,
			)
			if err != nil || rb == nil {
				t.Fatalf("configureServerInterfaceWithJournal(%s) = (rb=%v, %v), want success", tc.name, rb != nil, err)
			}
			if out := runIP(tc.fam, "addr", "show", "dev", "ovpnsrvchk0"); !strings.Contains(out, tc.gateway) {
				t.Fatalf("gateway %s not assigned on ovpnsrvchk0: %s", tc.gateway, out)
			}
			if out := runIP(tc.fam, "route", "show", "table", "main"); !strings.Contains(out, tc.connected) {
				t.Fatalf("connected route %q not installed: %s", tc.connected, out)
			}
			if err := rb(); err != nil {
				t.Fatalf("rollback(%s) failed: %v", tc.name, err)
			}
			if out := runIP(tc.fam, "addr", "show", "dev", "ovpnsrvchk0"); strings.Contains(out, tc.gateway) {
				t.Fatalf("gateway %s leaked after rollback: %s", tc.gateway, out)
			}
			if got := runIP("-4", "route", "show", "table", "main"); got != mainV4Before {
				t.Fatalf("IPv4 main table differed after rollback:\nbefore:\n%s\nafter:\n%s", mainV4Before, got)
			}
			if got := runIP("-6", "route", "show", "table", "main"); got != mainV6Before {
				t.Fatalf("IPv6 main table differed after rollback:\nbefore:\n%s\nafter:\n%s", mainV6Before, got)
			}
			if pending, err := j.Load(); err != nil || pending != nil {
				t.Fatalf("journal remained after rollback: pending=%+v err=%v", pending, err)
			}
		})
	}

	// 3. End-to-end CLI `server run` with real /dev/net/tun must fail closed
	// before mutating host routes or persisting lease.json when the configured
	// server gateway conflicts with an existing physical route.
	t.Run("cli_server_run_real_tun_rejects_conflicting_gateway", func(t *testing.T) {
		dir := t.TempDir()
		writeTestPKI(t, dir)
		srvPort := reserveLoopbackPort(t)
		configureTrue := true
		requirePurposeFalse := false
		srvCfg := defaultServerTemplate()
		srvCfg.Network = "udp"
		srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", srvPort)
		srvCfg.RequireClientPurpose = &requirePurposeFalse
		srvCfg.Gateway = "10.64.0.1/24"
		srvCfg.TunName = "ovpnsrvfail0"
		srvCfg.ConfigureInterface = &configureTrue
		srvPath := filepath.Join(dir, "conflict-server.json")
		raw, _ := json.Marshal(srvCfg)
		if err := os.WriteFile(srvPath, raw, 0600); err != nil {
			t.Fatal(err)
		}

		mainV4Before := runIP("-4", "route", "show", "table", "main")
		jDir := filepath.Join(dir, "journal-conflict-srv")
		runCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		var stdout, stderr bytes.Buffer
		code := run(runCtx, []string{"server", "run", "--config", srvPath, "--journal-dir", jDir}, nil, &stdout, &stderr, defaultHooks())
		if code != exitRuntime {
			t.Fatalf("server run exit = %d, want %d (stdout=%s stderr=%s)", code, exitRuntime, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "conflicts with existing") {
			t.Fatalf("expected conflict diagnostic in stderr, got: %s", stderr.String())
		}
		if got := runIP("-4", "route", "show", "table", "main"); got != mainV4Before {
			t.Fatalf("IPv4 main table changed despite server precheck rejection:\nbefore:\n%s\nafter:\n%s", mainV4Before, got)
		}
		if out, err := exec.Command(linuxIPCommand, "link", "show", "dev", "ovpnsrvfail0").CombinedOutput(); err == nil {
			t.Fatalf("server TUN ovpnsrvfail0 leaked after failed startup: %s", out)
		}
		if _, err := os.Stat(filepath.Join(jDir, "lease.json")); !os.IsNotExist(err) {
			t.Fatalf("server lease.json persisted despite precheck rejection: err=%v", err)
		}
	})
}
