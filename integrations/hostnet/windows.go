//go:build windows

package hostnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
)

const windowsActiveRoutesScript = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " +
	"$routes = @(Get-NetRoute -PolicyStore ActiveStore | ForEach-Object { " +
	"[pscustomobject]@{ DestinationPrefix=[string]$_.DestinationPrefix; InterfaceAlias=[string]$_.InterfaceAlias; InterfaceIndex=[int]$_.InterfaceIndex; AddressFamily=[string]$_.AddressFamily } " +
	"}); ConvertTo-Json -Compress -Depth 3 -InputObject $routes"

const windowsActiveAddressesScript = "$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'; " +
	"$addrs = @(Get-NetIPAddress -PolicyStore ActiveStore | ForEach-Object { " +
	"[pscustomobject]@{ IPAddress=[string]$_.IPAddress; PrefixLength=[int]$_.PrefixLength; InterfaceAlias=[string]$_.InterfaceAlias; InterfaceIndex=[int]$_.InterfaceIndex; AddressFamily=[string]$_.AddressFamily } " +
	"}); ConvertTo-Json -Compress -Depth 3 -InputObject $addrs"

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
// active-store netsh commands, PowerShell Get-NetRoute prechecks, and optional
// link-tagged NRPT rules. Windows uses the host's global ActiveStore routing
// table; the backend modifies only explicitly planned routes and its
// exclusively owned Wintun interface, and never modifies unrelated routes,
// unrelated interfaces, or Windows Firewall.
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

func (b windowsBackend) createsConnectedAddressRoutes() bool {
	return true
}

func (b windowsBackend) authorized(plan Plan) bool {
	for _, addr := range plan.Addresses {
		if !addr.IsValid() || addr.Bits() == 0 {
			return false
		}
	}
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

type windowsNetRouteJSON struct {
	DestinationPrefix string `json:"DestinationPrefix"`
	InterfaceAlias    string `json:"InterfaceAlias"`
	InterfaceIndex    *int   `json:"InterfaceIndex"`
	AddressFamily     string `json:"AddressFamily"`
}

type windowsActiveRoute struct {
	Prefix         netip.Prefix
	InterfaceAlias string
	InterfaceIndex int
}

type windowsNetIPAddressJSON struct {
	IPAddress      string `json:"IPAddress"`
	PrefixLength   *int   `json:"PrefixLength"`
	InterfaceAlias string `json:"InterfaceAlias"`
	InterfaceIndex *int   `json:"InterfaceIndex"`
	AddressFamily  string `json:"AddressFamily"`
}

type windowsActiveAddress struct {
	Addr           netip.Addr
	PrefixLength   int
	InterfaceAlias string
	InterfaceIndex int
}

// windowsProposedPrefixes returns every prefix that windowsBackend.Apply will
// place into the host active routing table: both explicit plan.Routes and the
// connected subnet routes automatically created by Windows netsh add address
// (Windows has no Linux noprefixroute equivalent).
func windowsProposedPrefixes(plan Plan) []netip.Prefix {
	proposed := make([]netip.Prefix, 0, len(plan.Addresses)+len(plan.Routes))
	for _, addr := range plan.Addresses {
		if addr.IsValid() {
			masked := addr.Masked()
			if !slices.Contains(proposed, masked) {
				proposed = append(proposed, masked)
			}
		}
	}
	for _, route := range plan.Routes {
		if route.IsValid() {
			masked := route.Masked()
			if !slices.Contains(proposed, masked) {
				proposed = append(proposed, masked)
			}
		}
	}
	return proposed
}

// existingConflictsWithProposed reports whether existing has the same prefix or
// a more-specific overlapping prefix that would win or compete under Windows
// longest-prefix route selection. Strictly less-specific routes (including
// 0.0.0.0/0 and ::/0 default routes) and disjoint prefixes are allowed.
func existingConflictsWithProposed(existing, proposed netip.Prefix) bool {
	if existing.Addr().Is4() != proposed.Addr().Is4() {
		return false
	}
	return existing.Bits() >= proposed.Bits() && proposed.Contains(existing.Addr())
}

func parseWindowsRoutes(raw []byte) ([]windowsActiveRoute, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty Windows route query output")
	}
	var entries []windowsNetRouteJSON
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&entries); err != nil || entries == nil {
		return nil, errors.New("malformed Windows route query JSON")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing data in Windows route query JSON")
	}
	routes := make([]windowsActiveRoute, 0, len(entries))
	for _, entry := range entries {
		prefixRaw := strings.TrimSpace(entry.DestinationPrefix)
		alias := strings.TrimSpace(entry.InterfaceAlias)
		if prefixRaw == "" || alias == "" || entry.InterfaceIndex == nil || *entry.InterfaceIndex <= 0 {
			return nil, errors.New("missing required Windows route fields")
		}
		pfx, err := netip.ParsePrefix(prefixRaw)
		if err != nil || !pfx.IsValid() || pfx.Addr().Is4In6() || pfx.Addr().Zone() != "" || pfx != pfx.Masked() {
			return nil, errors.New("invalid Windows route destination prefix")
		}
		fam := strings.TrimSpace(entry.AddressFamily)
		switch {
		case pfx.Addr().Is4() && fam == "IPv4":
		case pfx.Addr().Is6() && fam == "IPv6":
		default:
			return nil, errors.New("missing or mismatched Windows route address family")
		}
		routes = append(routes, windowsActiveRoute{
			Prefix:         pfx,
			InterfaceAlias: alias,
			InterfaceIndex: *entry.InterfaceIndex,
		})
	}
	return routes, nil
}

func (b windowsBackend) queryActiveRoutes(ctx context.Context) ([]windowsActiveRoute, error) {
	if b.psPath == "" {
		return nil, errors.New("PowerShell path unavailable for Windows route precheck")
	}
	out, err := b.runCommand(ctx, b.psPath, "-NoProfile", "-NonInteractive", "-Command", windowsActiveRoutesScript)
	if err != nil {
		return nil, err
	}
	return parseWindowsRoutes(out)
}

func parseWindowsAddresses(raw []byte) ([]windowsActiveAddress, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, errors.New("empty Windows address query output")
	}
	var entries []windowsNetIPAddressJSON
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&entries); err != nil || entries == nil {
		return nil, errors.New("malformed Windows address query JSON")
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, errors.New("trailing data in Windows address query JSON")
	}
	addrs := make([]windowsActiveAddress, 0, len(entries))
	for _, entry := range entries {
		ipRaw := strings.TrimSpace(entry.IPAddress)
		alias := strings.TrimSpace(entry.InterfaceAlias)
		if ipRaw == "" || alias == "" || entry.PrefixLength == nil || entry.InterfaceIndex == nil || *entry.InterfaceIndex <= 0 {
			return nil, errors.New("missing required Windows address fields")
		}
		addr, err := netip.ParseAddr(ipRaw)
		if err != nil || !addr.IsValid() || addr.Is4In6() {
			return nil, errors.New("invalid Windows IP address")
		}
		if zone := addr.Zone(); zone != "" {
			// Get-NetIPAddress formats link-local IPv6 addresses with a numeric
			// InterfaceIndex zone suffix (e.g. fe80::1%5).
			if !addr.Is6() || !addr.IsLinkLocalUnicast() || zone != strconv.Itoa(*entry.InterfaceIndex) {
				return nil, errors.New("invalid Windows IP address zone")
			}
			addr = addr.WithZone("")
		}
		fam := strings.TrimSpace(entry.AddressFamily)
		maxBits := 128
		switch {
		case addr.Is4() && fam == "IPv4":
			maxBits = 32
		case addr.Is6() && fam == "IPv6":
			maxBits = 128
		default:
			return nil, errors.New("missing or mismatched Windows address family")
		}
		if *entry.PrefixLength < 0 || *entry.PrefixLength > maxBits {
			return nil, errors.New("invalid Windows address prefix length")
		}
		addrs = append(addrs, windowsActiveAddress{
			Addr:           addr.Unmap(),
			PrefixLength:   *entry.PrefixLength,
			InterfaceAlias: alias,
			InterfaceIndex: *entry.InterfaceIndex,
		})
	}
	return addrs, nil
}

func (b windowsBackend) queryActiveAddresses(ctx context.Context) ([]windowsActiveAddress, error) {
	if b.psPath == "" {
		return nil, errors.New("PowerShell path unavailable for Windows address verification")
	}
	out, err := b.runCommand(ctx, b.psPath, "-NoProfile", "-NonInteractive", "-Command", windowsActiveAddressesScript)
	if err != nil {
		return nil, err
	}
	return parseWindowsAddresses(out)
}

func (b windowsBackend) precheck(ctx context.Context, plan Plan) error {
	if !b.authorized(plan) {
		return ErrPolicy
	}
	proposed := windowsProposedPrefixes(plan)
	if len(proposed) == 0 {
		return nil
	}
	activeRoutes, err := b.queryActiveRoutes(ctx)
	if err != nil {
		return ErrApply
	}
	for _, existing := range activeRoutes {
		for _, target := range proposed {
			if existingConflictsWithProposed(existing.Prefix, target) {
				return ErrScopeConflict
			}
		}
	}
	return nil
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
	if err := b.precheck(ctx, plan); err != nil {
		return err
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
	if ctx.Err() != nil || !route.IsValid() {
		return false
	}
	routes, err := b.queryActiveRoutes(ctx)
	if err != nil {
		return false
	}
	want := route.Masked()
	for _, existing := range routes {
		if strings.EqualFold(existing.InterfaceAlias, b.link) && existing.Prefix == want {
			return false
		}
	}
	return true
}

func (b windowsBackend) addressAbsent(ctx context.Context, address netip.Prefix) bool {
	if ctx.Err() != nil || !address.IsValid() {
		return false
	}
	addrs, err := b.queryActiveAddresses(ctx)
	if err != nil {
		return false
	}
	want := address.Addr().Unmap()
	for _, existing := range addrs {
		if strings.EqualFold(existing.InterfaceAlias, b.link) && existing.Addr == want {
			return false
		}
	}
	return true
}
