//go:build windows

package hostnet

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

type commandRunner func(ctx context.Context, path string, args ...string) error

type windowsBackend struct {
	link       string
	table      uint32
	dns        bool
	netshPath  string
	psPath     string
	runCommand commandRunner
}

// WindowsBackend manages an exclusively owned Windows Wintun interface using
// active-store netsh commands and optional link-tagged NRPT rules. It never
// modifies Windows Firewall, global routes or unrelated interfaces.
func WindowsBackend(link string, table uint32, dns bool) (Backend, error) {
	sysDir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, ErrApply
	}
	netsh := filepath.Join(sysDir, "netsh.exe")
	ps := filepath.Join(sysDir, "WindowsPowerShell", "v1.0", "powershell.exe")
	return newWindowsBackend(link, table, dns, netsh, ps, defaultWindowsCommand)
}

func newWindowsBackend(link string, table uint32, dns bool, netshPath, psPath string, run commandRunner) (Backend, error) {
	if !validScope(link, table) || netshPath == "" || run == nil {
		return nil, ErrPolicy
	}
	return windowsBackend{
		link:       link,
		table:      table,
		dns:        dns,
		netshPath:  netshPath,
		psPath:     psPath,
		runCommand: run,
	}, nil
}

func defaultWindowsCommand(ctx context.Context, path string, args ...string) error {
	return exec.CommandContext(ctx, path, args...).Run()
}

func (b windowsBackend) acceptsPolicy(policy Policy) bool {
	return b.link == policy.Link && b.table == policy.Table &&
		(b.dns || len(policy.DNSServers) == 0 && len(policy.DNSDomains) == 0)
}

func (b windowsBackend) authorized(plan Plan) bool {
	pol := Policy{
		Link:              b.link,
		Table:             b.table,
		AddressAllow:      []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)},
		RouteAllow:        []netip.Prefix{netip.PrefixFrom(netip.IPv4Unspecified(), 0), netip.PrefixFrom(netip.IPv6Unspecified(), 0)},
		DNSServers:        plan.DNSServers,
		DNSDomains:        plan.DNSDomains,
		ManagePolicyRules: len(plan.Rules) > 0,
	}
	if len(plan.Rules) > 0 {
		if !validRulePriority(plan.Rules[0].Priority) {
			return false
		}
		pol.RulePriority = plan.Rules[0].Priority
	}
	return (b.dns || len(plan.DNSServers) == 0) &&
		pol.authorizes(plan) && validWindowsDNS(plan)
}

func validWindowsDNS(plan Plan) bool {
	for _, server := range plan.DNSServers {
		if !validServer(server) {
			return false
		}
	}
	for _, domain := range plan.DNSDomains {
		if !validDomain(domain) {
			return false
		}
	}
	return true
}

func ipv4MaskString(bits int) string {
	mask := net.CIDRMask(bits, 32)
	return net.IP(mask).String()
}

func (b windowsBackend) Apply(ctx context.Context, plan Plan) error {
	if !b.authorized(plan) {
		return ErrPolicy
	}
	for _, address := range plan.Addresses {
		var args []string
		if address.Addr().Is4() {
			args = []string{
				"interface", "ipv4", "add", "address",
				"name=" + b.link,
				"address=" + address.Addr().String(),
				"mask=" + ipv4MaskString(address.Bits()),
				"store=active",
			}
		} else {
			args = []string{
				"interface", "ipv6", "add", "address",
				"interface=" + b.link,
				"address=" + address.String(),
				"store=active",
			}
		}
		if err := b.runCommand(ctx, b.netshPath, args...); err != nil {
			return ErrApply
		}
	}
	for _, route := range plan.Routes {
		proto := "ipv6"
		if route.Addr().Is4() {
			proto = "ipv4"
		}
		args := []string{
			"interface", proto, "add", "route",
			"prefix=" + route.String(),
			"interface=" + b.link,
			"store=active",
		}
		if err := b.runCommand(ctx, b.netshPath, args...); err != nil {
			return ErrApply
		}
	}
	if len(plan.DNSServers) == 0 {
		return nil
	}
	var v4Servers, v6Servers []string
	for _, srv := range plan.DNSServers {
		if srv.Is4() {
			v4Servers = append(v4Servers, srv.String())
		} else {
			v6Servers = append(v6Servers, srv.String())
		}
	}
	if err := b.applyInterfaceDNS(ctx, "ipv4", v4Servers); err != nil {
		return ErrApply
	}
	if err := b.applyInterfaceDNS(ctx, "ipv6", v6Servers); err != nil {
		return ErrApply
	}
	if len(plan.DNSDomains) > 0 && b.psPath != "" {
		if err := b.applyNRPT(ctx, plan.DNSDomains, plan.DNSServers); err != nil {
			return ErrApply
		}
	}
	return nil
}

func (b windowsBackend) applyInterfaceDNS(ctx context.Context, proto string, servers []string) error {
	for i, srv := range servers {
		var args []string
		if i == 0 {
			args = []string{
				"interface", proto, "set", "dnsservers",
				"name=" + b.link, "source=static", "address=" + srv,
				"register=none", "validate=no",
			}
		} else {
			args = []string{
				"interface", proto, "add", "dnsservers",
				"name=" + b.link, "address=" + srv, "validate=no",
			}
		}
		if err := b.runCommand(ctx, b.netshPath, args...); err != nil {
			return err
		}
	}
	return nil
}

func (b windowsBackend) nrptTag() string {
	return "openvpn-go:" + b.link
}

func (b windowsBackend) applyNRPT(ctx context.Context, domains []string, servers []netip.Addr) error {
	quotedServers := make([]string, len(servers))
	for i, s := range servers {
		quotedServers[i] = "'" + s.String() + "'"
	}
	serverList := "@(" + strings.Join(quotedServers, ",") + ")"
	var cmds []string
	cmds = append(cmds, "$ErrorActionPreference='Stop'")
	for _, domain := range domains {
		cmds = append(cmds, fmt.Sprintf(
			"Add-DnsClientNrptRule -Namespace '.%s' -NameServers %s -Comment '%s' | Out-Null",
			domain, serverList, b.nrptTag(),
		))
	}
	return b.runCommand(ctx, b.psPath, "-NoProfile", "-NonInteractive", "-Command", strings.Join(cmds, "; "))
}

func (b windowsBackend) Clear(ctx context.Context, plan Plan) error {
	if !b.authorized(plan) {
		return ErrPolicy
	}
	failed := false
	if len(plan.DNSDomains) > 0 && b.psPath != "" {
		script := fmt.Sprintf(
			"$ErrorActionPreference='Stop'; Get-DnsClientNrptRule | Where-Object { $_.Comment -eq '%s' } | Remove-DnsClientNrptRule -Force",
			b.nrptTag(),
		)
		if err := b.runCommand(ctx, b.psPath, "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
			failed = true
		}
	}
	if len(plan.DNSServers) > 0 {
		var hasV4, hasV6 bool
		for _, srv := range plan.DNSServers {
			if srv.Is4() {
				hasV4 = true
			} else {
				hasV6 = true
			}
		}
		if hasV4 {
			if err := b.runCommand(ctx, b.netshPath, "interface", "ipv4", "set", "dnsservers", "name="+b.link, "source=dhcp"); err != nil {
				failed = true
			}
		}
		if hasV6 {
			if err := b.runCommand(ctx, b.netshPath, "interface", "ipv6", "set", "dnsservers", "name="+b.link, "source=dhcp"); err != nil {
				failed = true
			}
		}
	}
	for _, route := range plan.Routes {
		proto := "ipv6"
		if route.Addr().Is4() {
			proto = "ipv4"
		}
		if err := b.runCommand(ctx, b.netshPath, "interface", proto, "delete", "route",
			"prefix="+route.String(), "interface="+b.link, "store=active"); err != nil {
			failed = true
		}
	}
	for _, address := range plan.Addresses {
		var args []string
		if address.Addr().Is4() {
			args = []string{
				"interface", "ipv4", "delete", "address",
				"name=" + b.link, "addr=" + address.Addr().String(), "store=active",
			}
		} else {
			args = []string{
				"interface", "ipv6", "delete", "address",
				"interface=" + b.link, "address=" + address.Addr().String(), "store=active",
			}
		}
		if err := b.runCommand(ctx, b.netshPath, args...); err != nil {
			failed = true
		}
	}
	if failed {
		return ErrCleanup
	}
	return nil
}
