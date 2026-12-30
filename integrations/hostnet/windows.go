//go:build windows

package hostnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

type commandRunner func(ctx context.Context, path string, args ...string) ([]byte, error)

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

type windowsBoundedOutput struct{ out *bytes.Buffer }

func (w *windowsBoundedOutput) Write(p []byte) (int, error) {
	const limit = 1 << 20
	if len(p) > limit-w.out.Len() {
		return 0, errors.New("command output exceeds limit")
	}
	return w.out.Write(p)
}

func defaultWindowsCommand(ctx context.Context, path string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	var combined bytes.Buffer
	w := &windowsBoundedOutput{out: &combined}
	cmd.Stdout = w
	cmd.Stderr = w
	err := cmd.Run()
	return combined.Bytes(), err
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
		if _, err := b.runCommand(ctx, b.netshPath, args...); err != nil {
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
		if _, err := b.runCommand(ctx, b.netshPath, args...); err != nil {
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
		if _, err := b.runCommand(ctx, b.netshPath, args...); err != nil {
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
	_, err := b.runCommand(ctx, b.psPath, "-NoProfile", "-NonInteractive", "-Command", strings.Join(cmds, "; "))
	return err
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
		if _, err := b.runCommand(ctx, b.psPath, "-NoProfile", "-NonInteractive", "-Command", script); err != nil {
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
			if _, err := b.runCommand(ctx, b.netshPath, "interface", "ipv4", "set", "dnsservers", "name="+b.link, "source=dhcp"); err != nil {
				failed = true
			}
		}
		if hasV6 {
			if _, err := b.runCommand(ctx, b.netshPath, "interface", "ipv6", "set", "dnsservers", "name="+b.link, "source=dhcp"); err != nil {
				failed = true
			}
		}
	}
	for _, route := range plan.Routes {
		proto := "ipv6"
		if route.Addr().Is4() {
			proto = "ipv4"
		}
		if _, err := b.runCommand(ctx, b.netshPath, "interface", proto, "delete", "route",
			"prefix="+route.String(), "interface="+b.link, "store=active"); err != nil && !b.routeAbsent(ctx, route) {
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
		if _, err := b.runCommand(ctx, b.netshPath, args...); err != nil && !b.addressAbsent(ctx, address) {
			failed = true
		}
	}
	if failed {
		return ErrCleanup
	}
	return nil
}

func (b windowsBackend) routeAbsent(ctx context.Context, route netip.Prefix) bool {
	if ctx.Err() != nil {
		return false
	}
	proto := "ipv6"
	if route.Addr().Is4() {
		proto = "ipv4"
	}
	out, err := b.runCommand(ctx, b.netshPath, "interface", proto, "show", "route", "store=active")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		if !lineEndsWithLink(trimmed, b.link) {
			continue
		}
		for _, field := range strings.Fields(trimmed) {
			pfx, perr := netip.ParsePrefix(field)
			if perr == nil && pfx.IsValid() && pfx.Masked() == route {
				return false
			}
		}
	}
	return true
}

func (b windowsBackend) addressAbsent(ctx context.Context, address netip.Prefix) bool {
	if ctx.Err() != nil {
		return false
	}
	var args []string
	if address.Addr().Is4() {
		args = []string{"interface", "ipv4", "show", "addresses", "name=" + b.link}
	} else {
		args = []string{"interface", "ipv6", "show", "addresses", "interface=" + b.link}
	}
	out, err := b.runCommand(ctx, b.netshPath, args...)
	if err != nil {
		return false
	}
	want := address.Addr().Unmap()
	for _, line := range strings.Split(string(out), "\n") {
		for _, field := range strings.Fields(line) {
			cleaned := strings.Trim(field, ",;:()")
			if addr, perr := netip.ParseAddr(cleaned); perr == nil && addr.IsValid() && addr.Unmap() == want {
				return false
			}
		}
	}
	return true
}

func lineEndsWithLink(trimmed, link string) bool {
	if !strings.HasSuffix(trimmed, link) {
		return false
	}
	if len(trimmed) == len(link) {
		return true
	}
	prev := trimmed[len(trimmed)-len(link)-1]
	return prev == ' ' || prev == '\t'
}
