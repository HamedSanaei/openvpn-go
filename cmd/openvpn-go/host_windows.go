//go:build windows

package main

import (
	"context"
	"fmt"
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

var (
	windowsSystemDirFn                = windows.GetSystemDirectory
	checkWindowsPowerShellRouteCmdlet = probeWindowsPowerShellRouteCmdlet
)

func probeWindowsPowerShellRouteCmdlet(psPath string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, psPath, "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; $null = Get-Command -Name Get-NetRoute -Module NetTCPIP -ErrorAction Stop")
	return cmd.Run()
}

func checkWindowsPowerShellRouting(sysDir string) doctorCheck {
	psPath := filepath.Join(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe")
	if _, err := os.Stat(psPath); err != nil {
		return doctorCheck{
			Name:   "powershell_routing",
			Status: "warn",
			Detail: "system PowerShell not found at " + psPath + "; required for managed Windows route prechecks (manual TUN mode remains available)",
		}
	}
	if err := checkWindowsPowerShellRouteCmdlet(psPath); err != nil {
		return doctorCheck{
			Name:   "powershell_routing",
			Status: "warn",
			Detail: "NetTCPIP Get-NetRoute cmdlet unavailable via " + psPath + "; required for managed Windows route prechecks (manual TUN mode remains available)",
		}
	}
	return doctorCheck{
		Name:   "powershell_routing",
		Status: "ok",
		Detail: psPath + " (NetTCPIP Get-NetRoute available)",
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

	if sysDir, err := windowsSystemDirFn(); err == nil {
		netsh := filepath.Join(sysDir, "netsh.exe")
		if _, err := os.Stat(netsh); err == nil {
			checks = append(checks, doctorCheck{Name: "netsh", Status: "ok", Detail: netsh})
		} else {
			checks = append(checks, doctorCheck{Name: "netsh", Status: "warn", Detail: "netsh.exe not found in System32"})
		}
		checks = append(checks, checkWindowsPowerShellRouting(sysDir))
		sc := filepath.Join(sysDir, "sc.exe")
		if _, err := os.Stat(sc); err == nil {
			checks = append(checks, doctorCheck{Name: "service_manager", Status: "ok", Detail: "Windows Service Control Manager available"})
		}
	} else {
		checks = append(checks, doctorCheck{
			Name:   "powershell_routing",
			Status: "warn",
			Detail: "Windows System32 directory unavailable; managed Windows route prechecks require system PowerShell and NetTCPIP Get-NetRoute (manual TUN mode remains available)",
		})
	}
	return checks
}

func newPlatformHostBackend(link string, table uint32, enableDNS bool) (hostnet.Backend, error) {
	return hostnet.WindowsBackend(link, table, enableDNS)
}

func defaultPlatformStateDir() (string, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramData, 0)
		if err != nil || strings.TrimSpace(base) == "" {
			base = strings.TrimSpace(os.Getenv("ProgramData"))
		}
		if base == "" || !filepath.IsAbs(base) {
			return "", fmt.Errorf("cannot determine protected ProgramData state directory")
		}
		return filepath.Join(filepath.Clean(base), "openvpn-go", "state"), nil
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil || strings.TrimSpace(base) == "" {
		base = strings.TrimSpace(os.Getenv("LOCALAPPDATA"))
	}
	if base == "" || !filepath.IsAbs(base) {
		return "", fmt.Errorf("cannot determine private LocalAppData state directory")
	}
	return filepath.Join(filepath.Clean(base), "openvpn-go", "state"), nil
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

type windowsCommandRunner func(ctx context.Context, path string, args ...string) error

var runWindowsNetsh windowsCommandRunner = func(ctx context.Context, path string, args ...string) error {
	return exec.CommandContext(ctx, path, args...).Run()
}

var newWindowsServerBackend = func(link string, table uint32) (hostnet.Backend, error) {
	return hostnet.WindowsBackend(link, table, false)
}

func windowsNetshPath() (string, error) {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(sysDir, "netsh.exe"), nil
}

func setInterfaceLinkUp(ctx context.Context, link string, mtu int, ipv4, ipv6 bool) (func(), error) {
	if mtu < 68 || mtu > 16360 || (ipv6 && mtu < 1280) {
		return nil, fmt.Errorf("MTU %d out of supported range for %q", mtu, link)
	}
	if !ipv4 && !ipv6 {
		return nil, fmt.Errorf("no address family configured for %q", link)
	}
	netsh, err := windowsNetshPath()
	if err != nil {
		return nil, err
	}
	mtuStr := strconv.Itoa(mtu)
	if ipv4 {
		if err := runWindowsNetsh(ctx, netsh, "interface", "ipv4", "set", "subinterface", link, "mtu="+mtuStr, "store=active"); err != nil {
			return nil, fmt.Errorf("set IPv4 MTU %d on %q: %w", mtu, link, err)
		}
	}
	if ipv6 {
		if err := runWindowsNetsh(ctx, netsh, "interface", "ipv6", "set", "subinterface", link, "mtu="+mtuStr, "store=active"); err != nil {
			return nil, fmt.Errorf("set IPv6 MTU %d on %q: %w", mtu, link, err)
		}
	}
	return func() {}, nil
}

func applyPlatformServerInterface(ctx context.Context, plan hostnet.Plan, mtu int) error {
	hasIPv4, hasIPv6 := planAddressFamilies(plan)
	backend, err := newWindowsServerBackend(plan.Link, plan.Table)
	if err != nil {
		return err
	}
	if err := backend.Apply(ctx, plan); err != nil {
		return err
	}
	if _, err := setInterfaceLinkUp(ctx, plan.Link, mtu, hasIPv4, hasIPv6); err != nil {
		return err
	}
	return nil
}

func clearPlatformServerInterface(ctx context.Context, plan hostnet.Plan) error {
	backend, err := newWindowsServerBackend(plan.Link, plan.Table)
	if err != nil {
		return err
	}
	return backend.Clear(ctx, plan)
}
