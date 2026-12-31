//go:build linux

package hostnet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
)

const ipCommand = "/usr/sbin/ip"
const resolvedCommand = "/usr/bin/resolvectl"
const routeProtocol = "222"

type linuxCommandRunner func(ctx context.Context, path string, args ...string) (stdout, stderr []byte, exitCode int, err error)

type linuxBackend struct {
	link     string
	table    uint32
	resolved bool
	runCmd   linuxCommandRunner
}

// LinuxBackend manages an exclusively provisioned link and routing table
// using iproute2. resolved enables explicitly allowlisted per-link DNS.
func LinuxBackend(link string, table uint32, resolved bool) (Backend, error) {
	return newLinuxBackend(link, table, resolved, defaultLinuxCommand)
}

func newLinuxBackend(link string, table uint32, resolved bool, run linuxCommandRunner) (Backend, error) {
	if !validScope(link, table) || run == nil {
		return nil, ErrPolicy
	}
	return linuxBackend{link: link, table: table, resolved: resolved, runCmd: run}, nil
}

func (b linuxBackend) acceptsPolicy(policy Policy) bool {
	return b.link == policy.Link && b.table == policy.Table &&
		(b.resolved || len(policy.DNSServers) == 0 && len(policy.DNSDomains) == 0)
}

func (b linuxBackend) authorized(plan Plan) bool {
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
	return (b.resolved || len(plan.DNSServers) == 0) &&
		pol.authorizes(plan) &&
		validDNS(plan)
}

func validDNS(plan Plan) bool {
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

func (b linuxBackend) precheck(ctx context.Context, plan Plan) error {
	if !b.authorized(plan) {
		return ErrPolicy
	}
	busyTable, err := b.tableHasRoutes(ctx)
	if err != nil {
		return ErrApply
	}
	if busyTable {
		return ErrScopeConflict
	}
	checked := make(map[uint32]struct{}, 1)
	for _, rule := range plan.Rules {
		if _, done := checked[rule.Priority]; done {
			continue
		}
		checked[rule.Priority] = struct{}{}
		busy, err := b.priorityHasRules(ctx, rule.Priority)
		if err != nil {
			return ErrApply
		}
		if busy {
			return ErrScopeConflict
		}
	}
	return nil
}

func (b linuxBackend) tableHasRoutes(ctx context.Context) (bool, error) {
	tableStr := strconv.FormatUint(uint64(b.table), 10)
	for _, fam := range []string{"-4", "-6"} {
		out, stderr, exitCode, err := b.runCmd(ctx, ipCommand, "-j", fam, "route", "show", "table", tableStr)
		if err != nil {
			if isUnallocatedTableError(ctx, out, stderr, exitCode) {
				continue
			}
			return false, err
		}
		var entries []json.RawMessage
		if err := json.Unmarshal(out, &entries); err != nil || entries == nil {
			return false, errors.New("malformed route table JSON")
		}
		if len(entries) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (b linuxBackend) priorityHasRules(ctx context.Context, priority uint32) (bool, error) {
	prioStr := strconv.FormatUint(uint64(priority), 10)
	for _, fam := range []string{"-4", "-6"} {
		out, _, _, err := b.runCmd(ctx, ipCommand, "-j", fam, "rule", "show", "pref", prioStr)
		if err != nil {
			return false, err
		}
		var entries []ipRuleJSON
		if err := json.Unmarshal(out, &entries); err != nil || entries == nil {
			return false, errors.New("malformed rule JSON")
		}
		if len(entries) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (b linuxBackend) Apply(ctx context.Context, plan Plan) error {
	if err := b.precheck(ctx, plan); err != nil {
		return err
	}
	tableStr := strconv.FormatUint(uint64(b.table), 10)
	for _, address := range plan.Addresses {
		args := []string{family(address), "address", "add", address.String(), "dev", b.link, "noprefixroute"}
		if address.Addr().Is6() {
			args = append(args, "nodad")
		}
		if err := b.exec(ctx, ipCommand, args...); err != nil {
			return ErrApply
		}
	}
	for _, route := range plan.Routes {
		if err := b.exec(ctx, ipCommand, family(route), "route", "add", route.String(), "dev", b.link, "table", tableStr, "proto", routeProtocol); err != nil {
			return ErrApply
		}
	}
	for _, rule := range plan.Rules {
		if err := b.exec(ctx, ipCommand, family(rule.Prefix), "rule", "add", "to", rule.Prefix.String(), "lookup", tableStr, "pref", strconv.FormatUint(uint64(rule.Priority), 10)); err != nil {
			return ErrApply
		}
	}
	if len(plan.DNSServers) == 0 {
		return nil
	}
	domains := []string{"domain", b.link}
	for _, domain := range plan.DNSDomains {
		domains = append(domains, "~"+domain)
	}
	servers := []string{"dns", b.link}
	for _, server := range plan.DNSServers {
		servers = append(servers, server.String())
	}
	for _, args := range [][]string{{"default-route", b.link, "no"}, domains, servers} {
		if err := b.exec(ctx, resolvedCommand, args...); err != nil {
			return ErrApply
		}
	}
	return nil
}

func (b linuxBackend) Clear(ctx context.Context, plan Plan) error {
	if !b.authorized(plan) {
		return ErrPolicy
	}
	tableStr := strconv.FormatUint(uint64(b.table), 10)
	failed := false
	if len(plan.DNSServers) != 0 && b.exec(ctx, resolvedCommand, "revert", b.link) != nil {
		failed = true
	}
	for _, rule := range plan.Rules {
		if err := b.exec(ctx, ipCommand, family(rule.Prefix), "rule", "del", "to", rule.Prefix.String(), "lookup", tableStr, "pref", strconv.FormatUint(uint64(rule.Priority), 10)); err != nil &&
			!b.ruleAbsent(ctx, rule) {
			failed = true
		}
	}
	for _, route := range plan.Routes {
		if err := b.exec(ctx, ipCommand, family(route), "route", "del", route.String(), "dev", b.link, "table", tableStr, "proto", routeProtocol); err != nil &&
			!b.routeAbsent(ctx, route) {
			failed = true
		}
	}
	for _, address := range plan.Addresses {
		host := netip.PrefixFrom(address.Addr(), address.Addr().BitLen())
		if err := b.exec(ctx, ipCommand, family(address), "address", "flush", "dev", b.link, "to", host.String()); err != nil {
			failed = true
		}
	}
	if failed {
		return ErrCleanup
	}
	return nil
}

type ipRuleJSON struct {
	Priority *uint32 `json:"priority"`
	Dst      string  `json:"dst"`
	DstLen   *int    `json:"dstlen"`
	Table    string  `json:"table"`
}

func (b linuxBackend) ruleAbsent(ctx context.Context, rule PolicyRule) bool {
	if ctx.Err() != nil || !rule.Prefix.IsValid() || rule.Prefix.Addr().Is4In6() || rule.Prefix.Addr().Zone() != "" {
		return false
	}
	out, _, _, err := b.runCmd(ctx, ipCommand, "-j", family(rule.Prefix), "rule", "show", "pref", strconv.FormatUint(uint64(rule.Priority), 10))
	if err != nil || ctx.Err() != nil {
		return false
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return false
	}
	var entries []ipRuleJSON
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&entries); err != nil || entries == nil {
		return false
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return false
	}
	wantTable := strconv.FormatUint(uint64(b.table), 10)
	wantIPv4 := rule.Prefix.Addr().Is4()
	for _, e := range entries {
		if e.Priority == nil || e.Table == "" || strings.TrimSpace(e.Table) != e.Table {
			return false
		}
		dst := strings.TrimSpace(e.Dst)
		if dst == "" || dst == "all" {
			return false
		}
		addr, err := netip.ParseAddr(dst)
		if err != nil || !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" || addr.Is4() != wantIPv4 {
			return false
		}
		if e.DstLen == nil || *e.DstLen < 1 || *e.DstLen > addr.BitLen() {
			return false
		}
		if *e.Priority == rule.Priority && e.Table == wantTable &&
			netip.PrefixFrom(addr, *e.DstLen).Masked() == rule.Prefix {
			return false
		}
	}
	return true
}

func isUnallocatedTableError(ctx context.Context, out, stderr []byte, exitCode int) bool {
	if ctx.Err() != nil || exitCode != 2 {
		return false
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) != 0 && !bytes.Equal(trimmed, []byte("[]")) {
		return false
	}
	diagnostic := string(stderr)
	return diagnostic == "Error: ipv4: FIB table does not exist.\nDump terminated\n" ||
		diagnostic == "Error: ipv6: FIB table does not exist.\nDump terminated\n" ||
		diagnostic == "RTNETLINK answers: No such file or directory\nDump terminated\n"
}

func (b linuxBackend) routeAbsent(ctx context.Context, route netip.Prefix) bool {
	out, stderr, exitCode, err := b.runCmd(ctx, ipCommand, "-j", family(route), "route", "show", "table",
		strconv.FormatUint(uint64(b.table), 10), "exact", route.String(), "dev", b.link, "proto", routeProtocol)
	if err != nil {
		// iproute2 reports ENOENT on the dump of an unallocated table.
		return isUnallocatedTableError(ctx, out, stderr, exitCode)
	}
	var entries []json.RawMessage
	return json.Unmarshal(out, &entries) == nil && entries != nil && len(entries) == 0
}

type boundedOutput struct{ out *bytes.Buffer }

func (w *boundedOutput) Write(p []byte) (int, error) {
	if len(p) > 32768-w.out.Len() {
		return 0, errors.New("netlink response exceeds limit")
	}
	return w.out.Write(p)
}

func (b linuxBackend) exec(ctx context.Context, path string, args ...string) error {
	_, _, _, err := b.runCmd(ctx, path, args...)
	return err
}

func defaultLinuxCommand(ctx context.Context, path string, args ...string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = append(cmd.Environ(), "LC_ALL=C")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &boundedOutput{out: &stdout}
	cmd.Stderr = &boundedOutput{out: &stderr}
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			exitCode = exit.ExitCode()
		} else {
			exitCode = -1
		}
	}
	return stdout.Bytes(), stderr.Bytes(), exitCode, err
}

func family(prefix netip.Prefix) string {
	if prefix.Addr().Is4() {
		return "-4"
	}
	return "-6"
}
