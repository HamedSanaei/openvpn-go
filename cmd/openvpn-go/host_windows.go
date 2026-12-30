//go:build windows

package main

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/hamedsanaei/openvpn-go/integrations/hostnet"
	"github.com/hamedsanaei/openvpn-go/integrations/tun"
	"golang.org/x/sys/windows"
)

func platformRoleSupport() map[string]string {
	return map[string]string{
		"client_tun": "implemented (Windows Wintun " + tun.WintunVersion + "; elevated live runtime qualification pending)",
		"server_tun": "implemented (Windows Wintun " + tun.WintunVersion + "; elevated live runtime qualification pending)",
		"inspect":    "supported",
		"service":    "implemented (native Windows SCM; elevated live qualification pending)",
	}
}

func collectPlatformDoctor(wintunDLL string) []doctorCheck {
	checks := []doctorCheck{}

	if windows.GetCurrentProcessToken().IsElevated() {
		checks = append(checks, doctorCheck{Name: "privileges", Status: "ok", Detail: "running with Administrator elevation"})
	} else {
		checks = append(checks, doctorCheck{Name: "privileges", Status: "warn", Detail: "not elevated; Wintun adapter creation, interface configuration and service install require Administrator privileges"})
	}

	if _, ok := tun.WintunExpectedSHA256(runtime.GOARCH); !ok {
		checks = append(checks, doctorCheck{Name: "tunnel_backend", Status: "fail", Detail: "no pinned Wintun binary digest for architecture " + runtime.GOARCH})
	} else if path, err := tun.ResolveWintunDLL(wintunDLL); err != nil {
		checks = append(checks, doctorCheck{Name: "tunnel_backend", Status: "fail", Detail: "verified Wintun " + tun.WintunVersion + " DLL not found; run install.ps1 -InstallWintun or pass --wintun-dll"})
	} else if v, err := tun.VerifyWintunDLL(path); err != nil {
		checks = append(checks, doctorCheck{Name: "tunnel_backend", Status: "fail", Detail: err.Error()})
	} else {
		checks = append(checks, doctorCheck{Name: "tunnel_backend", Status: "ok", Detail: fmt.Sprintf("verified Wintun %s (%s) Authenticode+SHA-256 at %s", v.Version, v.Arch, v.Path)})
	}

	if sysDir, err := windows.GetSystemDirectory(); err == nil {
		netsh := filepath.Join(sysDir, "netsh.exe")
		if _, err := os.Stat(netsh); err == nil {
			checks = append(checks, doctorCheck{Name: "netsh", Status: "ok", Detail: netsh})
		} else {
			checks = append(checks, doctorCheck{Name: "netsh", Status: "warn", Detail: "netsh.exe not found in System32"})
		}
		sc := filepath.Join(sysDir, "sc.exe")
		if _, err := os.Stat(sc); err == nil {
			checks = append(checks, doctorCheck{Name: "service_manager", Status: "ok", Detail: "Windows Service Control Manager available"})
		}
	}
	return checks
}

func newPlatformHostBackend(link string, table uint32, enableDNS bool) (hostnet.Backend, error) {
	return hostnet.WindowsBackend(link, table, enableDNS)
}

func defaultPlatformJournalDir(devName string) (string, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
		if err != nil || strings.TrimSpace(base) == "" {
			base = strings.TrimSpace(os.Getenv("ProgramData"))
		}
		if base == "" || !filepath.IsAbs(base) {
			return "", fmt.Errorf("cannot determine protected ProgramData state directory; pass --journal-dir explicitly")
		}
		return filepath.Join(filepath.Clean(base), "openvpn-go", "state", "journal-"+devName), nil
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || strings.TrimSpace(base) == "" {
		base = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	}
	if base == "" || !filepath.IsAbs(base) {
		return "", fmt.Errorf("cannot determine private LocalAppData state directory; pass --journal-dir explicitly")
	}
	return filepath.Join(filepath.Clean(base), "openvpn-go", "state", "journal-"+devName), nil
}

func openPlatformJournal(dir string) (*hostnet.FileJournal, error) {
	if err := hostnet.EnsureJournalDir(dir); err != nil {
		return nil, err
	}
	return hostnet.OpenJournal(dir)
}

func windowsNetshPath() (string, error) {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(sysDir, "netsh.exe"), nil
}

func setInterfaceLinkUp(ctx context.Context, link string, mtu int) (func(), error) {
	netsh, err := windowsNetshPath()
	if err != nil {
		return nil, err
	}
	mtuStr := strconv.Itoa(mtu)
	if err := exec.CommandContext(ctx, netsh, "interface", "ipv4", "set", "subinterface", link, "mtu="+mtuStr, "store=active").Run(); err != nil {
		return nil, fmt.Errorf("set IPv4 MTU %d on %q: %w", mtu, link, err)
	}
	_ = exec.CommandContext(ctx, netsh, "interface", "ipv6", "set", "subinterface", link, "mtu="+mtuStr, "store=active").Run()
	return func() {}, nil
}

func configureServerInterface(ctx context.Context, link string, mtu int, gw4, gw6 netip.Prefix) (func(), error) {
	netsh, err := windowsNetshPath()
	if err != nil {
		return nil, err
	}
	var applied []netip.Prefix
	rollback := func() {
		downCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		for i := len(applied) - 1; i >= 0; i-- {
			addr := applied[i]
			if addr.Addr().Is4() {
				_ = exec.CommandContext(downCtx, netsh, "interface", "ipv4", "delete", "address", "name="+link, "addr="+addr.Addr().String(), "store=active").Run()
			} else {
				_ = exec.CommandContext(downCtx, netsh, "interface", "ipv6", "delete", "address", "interface="+link, "address="+addr.Addr().String(), "store=active").Run()
			}
		}
	}

	if _, err := setInterfaceLinkUp(ctx, link, mtu); err != nil {
		return nil, err
	}
	for _, prefix := range []netip.Prefix{gw4, gw6} {
		if !prefix.IsValid() {
			continue
		}
		var args []string
		if prefix.Addr().Is4() {
			mask := net.IP(net.CIDRMask(prefix.Bits(), 32)).String()
			args = []string{"interface", "ipv4", "add", "address", "name=" + link, "address=" + prefix.Addr().String(), "mask=" + mask, "store=active"}
		} else {
			args = []string{"interface", "ipv6", "add", "address", "interface=" + link, "address=" + prefix.String(), "store=active"}
		}
		if err := exec.CommandContext(ctx, netsh, args...).Run(); err != nil {
			rollback()
			return nil, fmt.Errorf("assign gateway %s on %q: %w", prefix, link, err)
		}
		applied = append(applied, prefix)
	}
	return rollback, nil
}
