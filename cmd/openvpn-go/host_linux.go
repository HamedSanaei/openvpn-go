//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hamedsanaei/openvpn-go/integrations/hostnet"
)

const (
	linuxIPCommand       = "/usr/sbin/ip"
	linuxResolvedCommand = "/usr/bin/resolvectl"
)

func platformRoleSupport() map[string]string {
	return map[string]string{
		"client_tun": "supported (Linux /dev/net/tun + iproute2 policy rules)",
		"server_tun": "supported (Linux /dev/net/tun + iproute2)",
		"inspect":    "supported",
		"service":    "implemented (systemd Type=simple templates; live daemon qualification pending)",
	}
}

func collectPlatformDoctor(_ string) []doctorCheck {
	checks := []doctorCheck{}

	// Privilege / CAP_NET_ADMIN check.
	hasNetAdmin := os.Geteuid() == 0 || linuxHasCapNetAdmin()
	if hasNetAdmin {
		checks = append(checks, doctorCheck{Name: "privileges", Status: "ok", Detail: "root or CAP_NET_ADMIN available"})
	} else {
		checks = append(checks, doctorCheck{Name: "privileges", Status: "warn", Detail: "non-root without CAP_NET_ADMIN; TUN creation and interface setup require CAP_NET_ADMIN"})
	}

	// /dev/net/tun check.
	if info, err := os.Stat("/dev/net/tun"); err == nil && info.Mode()&os.ModeDevice != 0 {
		checks = append(checks, doctorCheck{Name: "tunnel_backend", Status: "ok", Detail: "/dev/net/tun device node present"})
	} else {
		checks = append(checks, doctorCheck{Name: "tunnel_backend", Status: "fail", Detail: "/dev/net/tun unavailable; load the Linux tun kernel module"})
	}

	// iproute2 check.
	if _, err := os.Stat(linuxIPCommand); err == nil {
		checks = append(checks, doctorCheck{Name: "iproute2", Status: "ok", Detail: linuxIPCommand})
	} else if p, err := exec.LookPath("ip"); err == nil {
		checks = append(checks, doctorCheck{Name: "iproute2", Status: "warn", Detail: "ip found at " + p + " (hostnet expects " + linuxIPCommand + ")"})
	} else {
		checks = append(checks, doctorCheck{Name: "iproute2", Status: "warn", Detail: "iproute2 not found; required for managed interface setup"})
	}

	// resolvectl optional check.
	if _, err := os.Stat(linuxResolvedCommand); err == nil {
		checks = append(checks, doctorCheck{Name: "dns_tool", Status: "ok", Detail: linuxResolvedCommand + " available for opt-in split DNS"})
	} else {
		checks = append(checks, doctorCheck{Name: "dns_tool", Status: "info", Detail: "resolvectl not present; opt-in split DNS unavailable"})
	}

	// systemd check.
	if _, err := exec.LookPath("systemctl"); err == nil {
		checks = append(checks, doctorCheck{Name: "service_manager", Status: "ok", Detail: "systemd (systemctl) detected"})
	} else {
		checks = append(checks, doctorCheck{Name: "service_manager", Status: "info", Detail: "systemctl not detected; foreground execution works without systemd"})
	}

	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		checks = append(checks, doctorCheck{Name: "architecture", Status: "warn", Detail: "untested release architecture " + runtime.GOARCH})
	}
	return checks
}

func linuxHasCapNetAdmin() bool {
	data, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if after, ok := strings.CutPrefix(line, "CapEff:"); ok {
			val, err := strconv.ParseUint(strings.TrimSpace(after), 16, 64)
			if err == nil {
				const capNetAdminBit = 12
				return (val & (1 << capNetAdminBit)) != 0
			}
		}
	}
	return false
}

func newPlatformHostBackend(link string, table uint32, enableDNS bool) (hostnet.Backend, error) {
	return hostnet.LinuxBackend(link, table, enableDNS)
}

func defaultPlatformStateDir() (string, error) {
	if os.Geteuid() == 0 {
		return "/var/lib/openvpn-go", nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(filepath.Clean(xdg), "openvpn-go"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" || !filepath.IsAbs(home) {
		return "", fmt.Errorf("cannot determine private state directory")
	}
	return filepath.Join(filepath.Clean(home), ".local", "state", "openvpn-go"), nil
}

func defaultPlatformJournalDir(devName string) (string, error) {
	base, err := defaultPlatformStateDir()
	if err != nil {
		return "", fmt.Errorf("%w; pass --journal-dir explicitly", err)
	}
	return filepath.Join(base, "journal-"+devName), nil
}

func defaultPlatformScopeDir() (string, error) {
	base, err := defaultPlatformStateDir()
	if err != nil {
		return "", fmt.Errorf("cannot determine shared scope reservation directory: %w", err)
	}
	return filepath.Join(base, "scopes"), nil
}

func openPlatformJournal(dir string) (*hostnet.FileJournal, error) {
	if err := hostnet.EnsureJournalDir(dir); err != nil {
		return nil, err
	}
	return hostnet.OpenJournal(dir)
}

func reservePlatformScope(dir string, table, priority uint32) (*hostnet.ScopeLock, error) {
	return hostnet.ReserveScope(dir, table, priority)
}

func setInterfaceLinkUp(ctx context.Context, link string, mtu int, ipv4, ipv6 bool) (func(), error) {
	if mtu < 68 || mtu > 16360 || (ipv6 && mtu < 1280) {
		return nil, fmt.Errorf("MTU %d out of supported range for %q", mtu, link)
	}
	if !ipv4 && !ipv6 {
		return nil, fmt.Errorf("no address family configured for %q", link)
	}
	if err := exec.CommandContext(ctx, linuxIPCommand, "link", "set", "dev", link, "mtu", strconv.Itoa(mtu), "up").Run(); err != nil {
		return nil, fmt.Errorf("bring up TUN %q with MTU %d: %w", link, mtu, err)
	}
	return func() {
		downCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(downCtx, linuxIPCommand, "link", "set", "dev", link, "down").Run()
	}, nil
}

type limitedLinuxOutput struct {
	buf *bytes.Buffer
	max int
}

func (w *limitedLinuxOutput) Write(p []byte) (int, error) {
	if len(p) > w.max-w.buf.Len() {
		return 0, errors.New("iproute2 output exceeds limit")
	}
	return w.buf.Write(p)
}

var runLinuxIPCommand = defaultRunLinuxIPCommand

func defaultRunLinuxIPCommand(ctx context.Context, args ...string) ([]byte, []byte, error) {
	cmd := exec.CommandContext(ctx, linuxIPCommand, args...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedLinuxOutput{buf: &stdout, max: 1 << 20}
	cmd.Stderr = &limitedLinuxOutput{buf: &stderr, max: 64 << 10}
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

type linuxRouteNexthopJSON struct {
	Dev     string `json:"dev"`
	Gateway string `json:"gateway"`
}

type linuxRouteJSON struct {
	Dst      string                  `json:"dst"`
	Dev      string                  `json:"dev"`
	Gateway  string                  `json:"gateway"`
	Type     string                  `json:"type"`
	Nexthops []linuxRouteNexthopJSON `json:"nexthops"`
}

func linuxRouteHasTarget(entry linuxRouteJSON) bool {
	if strings.TrimSpace(entry.Dev) != "" || strings.TrimSpace(entry.Gateway) != "" {
		return true
	}
	if rt := strings.TrimSpace(entry.Type); rt != "" && rt != "unicast" {
		return true
	}
	if len(entry.Nexthops) > 0 {
		for _, nh := range entry.Nexthops {
			if strings.TrimSpace(nh.Dev) == "" && strings.TrimSpace(nh.Gateway) == "" {
				return false
			}
		}
		return true
	}
	return false
}

func parseLinuxMainRoutes(raw []byte, isIPv6 bool) ([]netip.Prefix, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty Linux main route table output")
	}
	if trimmed[0] != '[' {
		return nil, errors.New("Linux main route table JSON must be an array")
	}
	var entries []linuxRouteJSON
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&entries); err != nil || entries == nil {
		return nil, errors.New("malformed Linux main route table JSON")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("trailing data in Linux main route table JSON")
	}
	routes := make([]netip.Prefix, 0, len(entries))
	for _, entry := range entries {
		dst := strings.TrimSpace(entry.Dst)
		if dst == "" || !linuxRouteHasTarget(entry) {
			return nil, errors.New("missing required Linux route fields")
		}
		var pfx netip.Prefix
		switch {
		case dst == "default":
			if isIPv6 {
				pfx = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
			} else {
				pfx = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
			}
		case strings.Contains(dst, "/"):
			parsed, err := netip.ParsePrefix(dst)
			if err != nil || !parsed.IsValid() || parsed.Addr().Is4In6() || parsed.Addr().Zone() != "" ||
				parsed != parsed.Masked() || parsed.Addr().Is6() != isIPv6 {
				return nil, fmt.Errorf("invalid Linux route prefix %q", dst)
			}
			pfx = parsed
		default:
			addr, err := netip.ParseAddr(dst)
			if err != nil || !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" || addr.Is6() != isIPv6 {
				return nil, fmt.Errorf("invalid Linux route destination %q", dst)
			}
			pfx = netip.PrefixFrom(addr, addr.BitLen())
		}
		routes = append(routes, pfx)
	}
	return routes, nil
}

// linuxConnectedRouteConflicts reports whether an existing main-table route has
// the same prefix or a more-specific overlapping prefix within the proposed
// connected server gateway subnet. Strictly less-specific routes (including
// IPv4/IPv6 default routes) and disjoint prefixes are allowed.
func linuxConnectedRouteConflicts(existing, proposed netip.Prefix) bool {
	if existing.Addr().Is4() != proposed.Addr().Is4() {
		return false
	}
	return existing.Bits() >= proposed.Bits() && proposed.Contains(existing.Addr())
}

func precheckLinuxMainRoutesFamily(ctx context.Context, isIPv6 bool, proposed []netip.Prefix) error {
	famFlag := "-4"
	famLabel := "IPv4"
	if isIPv6 {
		famFlag = "-6"
		famLabel = "IPv6"
	}
	out, stderr, err := runLinuxIPCommand(ctx, "-j", famFlag, "route", "show", "table", "main")
	if err != nil {
		msg := strings.TrimSpace(string(stderr))
		if msg != "" {
			return fmt.Errorf("inspect Linux %s main routing table (%s): %w", famLabel, msg, errors.Join(hostnet.ErrApply, err))
		}
		return fmt.Errorf("inspect Linux %s main routing table: %w", famLabel, errors.Join(hostnet.ErrApply, err))
	}
	existingRoutes, err := parseLinuxMainRoutes(out, isIPv6)
	if err != nil {
		return fmt.Errorf("parse Linux %s main routing table: %w", famLabel, errors.Join(hostnet.ErrApply, err))
	}
	for _, want := range proposed {
		for _, existing := range existingRoutes {
			if linuxConnectedRouteConflicts(existing, want) {
				return fmt.Errorf("server gateway connected route %s conflicts with existing %s main-table route %s: %w",
					want, famLabel, existing, hostnet.ErrScopeConflict)
			}
		}
	}
	return nil
}

func precheckPlatformServerInterface(ctx context.Context, plan hostnet.Plan) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var v4Proposed, v6Proposed []netip.Prefix
	for _, addr := range plan.Addresses {
		if !addr.IsValid() || addr.Addr().Is4In6() || addr.Addr().Zone() != "" || addr.Bits() == 0 {
			return fmt.Errorf("invalid server gateway prefix %q: %w", addr, hostnet.ErrPolicy)
		}
		masked := addr.Masked()
		if masked.Addr().Is4() {
			if !slices.Contains(v4Proposed, masked) {
				v4Proposed = append(v4Proposed, masked)
			}
		} else {
			if !slices.Contains(v6Proposed, masked) {
				v6Proposed = append(v6Proposed, masked)
			}
		}
	}
	if len(v4Proposed) > 0 {
		if err := precheckLinuxMainRoutesFamily(ctx, false, v4Proposed); err != nil {
			return err
		}
	}
	if len(v6Proposed) > 0 {
		if err := precheckLinuxMainRoutesFamily(ctx, true, v6Proposed); err != nil {
			return err
		}
	}
	return nil
}

func applyPlatformServerInterface(ctx context.Context, plan hostnet.Plan, mtu int) error {
	if err := precheckPlatformServerInterface(ctx, plan); err != nil {
		return err
	}
	if _, _, err := runLinuxIPCommand(ctx, "link", "set", "dev", plan.Link, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return fmt.Errorf("set TUN %q up: %w", plan.Link, err)
	}
	for _, prefix := range plan.Addresses {
		if !prefix.IsValid() {
			continue
		}
		args := []string{"-4", "address", "add", prefix.String(), "dev", plan.Link}
		if prefix.Addr().Is6() {
			args = []string{"-6", "address", "add", prefix.String(), "dev", plan.Link, "nodad"}
		}
		if _, _, err := runLinuxIPCommand(ctx, args...); err != nil {
			return fmt.Errorf("assign gateway %s on %q: %w", prefix, plan.Link, err)
		}
	}
	return nil
}

func clearPlatformServerInterface(ctx context.Context, plan hostnet.Plan) error {
	var firstErr error
	for i := len(plan.Addresses) - 1; i >= 0; i-- {
		addr := plan.Addresses[i]
		if !addr.IsValid() {
			continue
		}
		fam := "-4"
		if addr.Addr().Is6() {
			fam = "-6"
		}
		host := netip.PrefixFrom(addr.Addr(), addr.Addr().BitLen())
		if err := exec.CommandContext(ctx, linuxIPCommand, fam, "address", "flush", "dev", plan.Link, "to", host.String()).Run(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := exec.CommandContext(ctx, linuxIPCommand, "link", "set", "dev", plan.Link, "down").Run(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}
