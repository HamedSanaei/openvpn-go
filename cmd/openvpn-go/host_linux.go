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

func defaultPlatformJournalDir(devName string) (string, error) {
	if os.Geteuid() == 0 {
		return filepath.Join("/var/lib/openvpn-go", "journal-"+devName), nil
	}
	if xdg := strings.TrimSpace(os.Getenv("XDG_STATE_HOME")); xdg != "" && filepath.IsAbs(xdg) {
		return filepath.Join(filepath.Clean(xdg), "openvpn-go", "journal-"+devName), nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" || !filepath.IsAbs(home) {
		return "", fmt.Errorf("cannot determine private state directory; pass --journal-dir explicitly")
	}
	return filepath.Join(filepath.Clean(home), ".local", "state", "openvpn-go", "journal-"+devName), nil
}

func openPlatformJournal(dir string) (*hostnet.FileJournal, error) {
	if err := hostnet.EnsureJournalDir(dir); err != nil {
		return nil, err
	}
	return hostnet.OpenJournal(dir)
}

func setInterfaceLinkUp(ctx context.Context, link string, mtu int) (func(), error) {
	if err := exec.CommandContext(ctx, linuxIPCommand, "link", "set", "dev", link, "mtu", strconv.Itoa(mtu), "up").Run(); err != nil {
		return nil, fmt.Errorf("bring up TUN %q with MTU %d: %w", link, mtu, err)
	}
	return func() {
		downCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = exec.CommandContext(downCtx, linuxIPCommand, "link", "set", "dev", link, "down").Run()
	}, nil
}

func configureServerInterface(ctx context.Context, link string, mtu int, gw4, gw6 netip.Prefix) (func(), error) {
	var applied []netip.Prefix
	rollback := func() {
		downCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for i := len(applied) - 1; i >= 0; i-- {
			addr := applied[i]
			fam := "-4"
			if addr.Addr().Is6() {
				fam = "-6"
			}
			_ = exec.CommandContext(downCtx, linuxIPCommand, fam, "address", "del", addr.String(), "dev", link).Run()
		}
		_ = exec.CommandContext(downCtx, linuxIPCommand, "link", "set", "dev", link, "down").Run()
	}

	if err := exec.CommandContext(ctx, linuxIPCommand, "link", "set", "dev", link, "mtu", strconv.Itoa(mtu), "up").Run(); err != nil {
		return nil, fmt.Errorf("set TUN %q up: %w", link, err)
	}
	for _, prefix := range []netip.Prefix{gw4, gw6} {
		if !prefix.IsValid() {
			continue
		}
		args := []string{"-4", "address", "add", prefix.String(), "dev", link}
		if prefix.Addr().Is6() {
			args = []string{"-6", "address", "add", prefix.String(), "dev", link, "nodad"}
		}
		if err := exec.CommandContext(ctx, linuxIPCommand, args...).Run(); err != nil {
			rollback()
			return nil, fmt.Errorf("assign gateway %s on %q: %w", prefix, link, err)
		}
		applied = append(applied, prefix)
	}
	return rollback, nil
}
