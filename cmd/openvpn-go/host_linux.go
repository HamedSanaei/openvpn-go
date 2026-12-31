//go:build linux

package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

func applyPlatformServerInterface(ctx context.Context, plan hostnet.Plan, mtu int) error {
	if err := exec.CommandContext(ctx, linuxIPCommand, "link", "set", "dev", plan.Link, "mtu", strconv.Itoa(mtu), "up").Run(); err != nil {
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
		if err := exec.CommandContext(ctx, linuxIPCommand, args...).Run(); err != nil {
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
