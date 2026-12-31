// Package hostnet applies authenticated tunnel settings in an owned host scope.
package hostnet

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

var (
	ErrPolicy        = errors.New("host network settings exceed lease policy")
	ErrPending       = errors.New("host network lease requires cleanup")
	ErrJournal       = errors.New("host network journal unavailable")
	ErrApply         = errors.New("host network setup failed")
	ErrCleanup       = errors.New("host network cleanup failed")
	ErrScopeConflict = errors.New("host network routing table or rule priority is already in use")
)

type setupCleanupError struct{ error }

func (e setupCleanupError) Unwrap() error           { return e.error }
func (setupCleanupError) TunnelCleanupFailed() bool { return true }

// PolicyRule is one narrowly scoped destination policy rule selecting a
// dedicated routing table at a deterministic priority.
type PolicyRule struct {
	Prefix   netip.Prefix
	Priority uint32
}

// Policy is trusted host configuration, independent of the remote profile.
// It assigns one dedicated link and routing table to one controller.
type Policy struct {
	Link                     string
	Table                    uint32
	AddressAllow, RouteAllow []netip.Prefix
	DNSServers               []netip.Addr
	DNSDomains               []string
	// ExcludeEndpoints lists outer transport endpoint IPs that must never be
	// captured by any derived or pushed tunnel route or policy rule.
	ExcludeEndpoints []netip.Addr
	// ManagePolicyRules enables deriving minimal peer/gateway host routes and
	// narrowly scoped destination policy rules selecting Table.
	ManagePolicyRules bool
	// RulePriority optionally sets the policy rule priority in 1000..30000 when
	// ManagePolicyRules is true. Zero uses Table directly (injective mapping
	// requiring Table in 1000..30000); tables above 30000 must set RulePriority
	// explicitly so distinct tables never collide modulo a smaller range.
	RulePriority uint32
}

// Plan contains only normalized, authorized arguments. Backends must own
// the link's provisioned namespace, the route table and its DNS scope.
type Plan struct {
	Link       string
	Table      uint32
	Addresses  []netip.Prefix
	Routes     []netip.Prefix
	Rules      []PolicyRule `json:",omitempty"`
	DNSServers []netip.Addr
	DNSDomains []string
}

// Backend applies a plan and clears all of its resources, even if only
// part of Apply succeeded. Clear must be idempotent.
type Backend interface {
	Apply(context.Context, Plan) error
	Clear(context.Context, Plan) error
}

// Journal records a plan durably before its first side effect. A nil plan
// from Load means there is no visible lease. Delete must idempotently
// confirm durable absence, including after a failed prior deletion.
type Journal interface {
	Load() (*Plan, error)
	Save(Plan) error
	Delete() error
}

type Controller struct {
	mu         sync.Mutex
	policy     Policy
	backend    Backend
	journal    Journal
	active     *Plan
	cleanup    error
	intentOnly bool
}

func New(policy Policy, backend Backend, journal Journal) (*Controller, error) {
	if backend == nil || journal == nil || !validScope(policy.Link, policy.Table) ||
		len(policy.AddressAllow) > 64 || len(policy.RouteAllow) > 64 ||
		len(policy.DNSServers) > 8 || len(policy.DNSDomains) > 16 ||
		len(policy.ExcludeEndpoints) > 64 {
		return nil, ErrPolicy
	}
	if !policy.ManagePolicyRules && policy.RulePriority != 0 {
		return nil, ErrPolicy
	}
	if policy.RulePriority != 0 && !validRulePriority(policy.RulePriority) {
		return nil, ErrPolicy
	}
	if policy.ManagePolicyRules && !validRulePriority(policy.effectiveRulePriority()) {
		return nil, ErrPolicy
	}
	if validator, ok := backend.(interface{ acceptsPolicy(Policy) bool }); ok && !validator.acceptsPolicy(policy) {
		return nil, ErrPolicy
	}
	for _, prefixes := range [][]netip.Prefix{policy.AddressAllow, policy.RouteAllow} {
		for _, prefix := range prefixes {
			if !prefix.IsValid() || prefix != prefix.Masked() || prefix.Addr().Is4In6() {
				return nil, ErrPolicy
			}
		}
	}
	for _, ep := range policy.ExcludeEndpoints {
		if !ep.IsValid() || ep.Is4In6() || ep.Zone() != "" {
			return nil, ErrPolicy
		}
	}
	for _, server := range policy.DNSServers {
		if !validServer(server) {
			return nil, ErrPolicy
		}
	}
	for _, domain := range policy.DNSDomains {
		if !validDomain(domain) {
			return nil, ErrPolicy
		}
	}
	policy.AddressAllow = slices.Clone(policy.AddressAllow)
	policy.RouteAllow = slices.Clone(policy.RouteAllow)
	policy.DNSServers = slices.Clone(policy.DNSServers)
	policy.DNSDomains = slices.Clone(policy.DNSDomains)
	policy.ExcludeEndpoints = slices.Clone(policy.ExcludeEndpoints)
	return &Controller{policy: policy, backend: backend, journal: journal}, nil
}

// Configure implements client.TunnelConfigurer. Recovery must precede a
// new generation when the journal contains a previous lease.
func (c *Controller) Configure(ctx context.Context, gen client.TunnelGeneration) (func(), error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil || c.cleanup != nil {
		return nil, ErrPending
	}
	previous, err := c.journal.Load()
	if err != nil {
		return nil, ErrJournal
	}
	if previous != nil {
		return nil, ErrPending
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var endpointAddr netip.Addr
	if gen.RemoteAddr.IsValid() && !gen.RemoteAddr.Is4In6() && gen.RemoteAddr.Zone() == "" {
		endpointAddr = gen.RemoteAddr.Unmap()
	}
	endpointHost := strings.TrimSpace(gen.Endpoint.Host)
	if !endpointAddr.IsValid() && endpointHost != "" {
		if parsed, err := netip.ParseAddr(endpointHost); err == nil && parsed.IsValid() && parsed.Zone() == "" {
			endpointAddr = parsed.Unmap()
		}
	}
	plan, err := c.policy.planWithEndpoint(gen.Control.Tunnel, endpointAddr, endpointHost)
	if err != nil {
		return nil, err
	}
	if connChecker, ok := c.backend.(interface {
		createsConnectedAddressRoutes() bool
	}); ok && connChecker.createsConnectedAddressRoutes() {
		if !c.policy.authorizesConnectedAddressRoutes(plan, endpointAddr, endpointHost) {
			return nil, ErrPolicy
		}
	}
	if prechecker, ok := c.backend.(interface {
		precheck(context.Context, Plan) error
	}); ok {
		preCtx, stopPre := context.WithTimeout(ctx, 5*time.Second)
		preErr := prechecker.precheck(preCtx, plan)
		stopPre()
		if preErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, preErr
		}
	}
	if err := c.journal.Save(plan); err != nil {
		c.cleanup, c.intentOnly = ErrJournal, true
		return nil, ErrJournal
	}
	c.active = &plan
	applyCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	err = c.backend.Apply(applyCtx, plan)
	timedOut := applyCtx.Err()
	stop()
	if err != nil || timedOut != nil {
		c.rollback()
		cause := ctx.Err()
		if cause == nil {
			if errors.Is(err, ErrScopeConflict) {
				cause = errors.Join(ErrApply, ErrScopeConflict)
			} else {
				cause = ErrApply
			}
		}
		if c.cleanup != nil {
			cause = errors.Join(cause, setupCleanupError{c.cleanup})
		}
		return nil, cause
	}
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.active == &plan {
			c.rollback()
		}
	}, nil
}

func (c *Controller) rollback() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.cleanup = c.clear(ctx, *c.active)
	c.active = nil
}

// Recover removes any previous lease described by the journal. Recovery
// validates the saved plan against this controller's current host policy.
// In-process journal failures remain pending until deletion is durably
// confirmed. On restart, a retained authorized intent is recovered as
// possibly applied and an absent record follows the journal's durability contract.
func (c *Controller) Recover(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.active != nil {
		return ErrPending
	}
	plan, err := c.journal.Load()
	if err != nil {
		return ErrJournal
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if plan == nil && c.cleanup == nil {
		return nil
	}
	if plan != nil && !c.policy.authorizes(*plan) {
		return ErrPolicy
	}
	if plan == nil && errors.Is(c.cleanup, ErrCleanup) {
		return c.cleanup
	}
	if plan == nil || c.intentOnly {
		c.cleanup = c.deleteIntent()
	} else {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		c.cleanup = c.clear(ctx, *plan)
	}
	if c.cleanup == nil {
		c.intentOnly = false
	}
	return c.cleanup
}

// CleanupError reports a rollback failure that requires Recover.
func (c *Controller) CleanupError() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cleanup
}

func (c *Controller) clear(ctx context.Context, plan Plan) error {
	if err := c.backend.Clear(ctx, plan); err != nil {
		return ErrCleanup
	}
	return c.deleteIntent()
}

func (c *Controller) deleteIntent() error {
	if err := c.journal.Delete(); err != nil {
		return ErrJournal
	}
	return nil
}

func (p Policy) effectiveRulePriority() uint32 {
	if p.RulePriority != 0 {
		return p.RulePriority
	}
	return p.Table
}

// EffectiveRulePriority returns the policy rule priority selected for Policy
// when ManagePolicyRules is enabled (injectively Table in 1000..30000 unless
// RulePriority is explicitly configured). Returns 0 when invalid or unmanaged.
func (p Policy) EffectiveRulePriority() uint32 {
	if !p.ManagePolicyRules {
		return 0
	}
	prio := p.effectiveRulePriority()
	if !validRulePriority(prio) {
		return 0
	}
	return prio
}

func (p Policy) plan(cfg tunnel.Configuration) (Plan, error) {
	return p.planWithEndpoint(cfg, netip.Addr{}, "")
}

func (p Policy) planWithEndpoint(cfg tunnel.Configuration, endpointAddr netip.Addr, endpointHost string) (Plan, error) {
	// Applying only the enclosing route could capture an excluded destination.
	if len(cfg.ExcludedRoutes()) != 0 || cfg.BlockOutsideDNS || cfg.Redirect != (tunnel.Redirect{}) {
		return Plan{}, ErrPolicy
	}
	if cfg.BlockIPv6 && (cfg.IPv6.IsValid() || cfg.IPv6Peer.IsValid() || cfg.GatewayIPv6.IsValid()) {
		return Plan{}, ErrPolicy
	}
	if (cfg.IPv4Peer.IsValid() || cfg.GatewayIPv4.IsValid()) && !cfg.IPv4.IsValid() {
		return Plan{}, ErrPolicy
	}
	if (cfg.IPv6Peer.IsValid() || cfg.GatewayIPv6.IsValid()) && !cfg.IPv6.IsValid() {
		return Plan{}, ErrPolicy
	}

	excluded := p.ExcludeEndpoints
	if endpointAddr.IsValid() && !slices.Contains(excluded, endpointAddr) {
		excluded = append(slices.Clone(excluded), endpointAddr)
	}

	plan := Plan{Link: p.Link, Table: p.Table}
	for _, addr := range []netip.Prefix{cfg.IPv4, cfg.IPv6} {
		if addr.IsValid() {
			plan.Addresses = append(plan.Addresses, addr)
		}
	}

	addRoute := func(prefix netip.Prefix) {
		if !slices.Contains(plan.Routes, prefix) {
			plan.Routes = append(plan.Routes, prefix)
		}
	}

	if p.ManagePolicyRules {
		// Derive only the minimum /32 and /128 host routes needed for tunnel
		// peer/gateway reachability without installing implicit default or
		// unrequested subnet routes.
		for _, peer := range []struct {
			addr   netip.Addr
			local  netip.Prefix
			isIPv4 bool
		}{
			{cfg.IPv4Peer, cfg.IPv4, true},
			{cfg.GatewayIPv4, cfg.IPv4, true},
			{cfg.IPv6Peer, cfg.IPv6, false},
			{cfg.GatewayIPv6, cfg.IPv6, false},
		} {
			if !peer.addr.IsValid() {
				continue
			}
			if peer.addr.Is4() != peer.isIPv4 || !validServer(peer.addr) {
				return Plan{}, ErrPolicy
			}
			if peer.addr == peer.local.Addr() {
				continue
			}
			host := netip.PrefixFrom(peer.addr, peer.addr.BitLen())
			if routeCapturesAny(host, excluded) {
				return Plan{}, ErrPolicy
			}
			if !allowedPrefix(p.AddressAllow, host) && !allowedPrefix(p.RouteAllow, host) {
				return Plan{}, ErrPolicy
			}
			addRoute(host)
		}
	}

	for _, route := range cfg.Routes() {
		if route.Gateway.IsValid() || route.HasMetric {
			return Plan{}, ErrPolicy
		}
		dest := route.Destination
		if !dest.IsValid() || dest != dest.Masked() || dest.Bits() == 0 || dest.Addr().Is4In6() {
			return Plan{}, ErrPolicy
		}
		if cfg.BlockIPv6 && dest.Addr().Is6() {
			return Plan{}, ErrPolicy
		}
		if !allowedPrefix(p.RouteAllow, dest) || routeCapturesAny(dest, excluded) {
			return Plan{}, ErrPolicy
		}
		addRoute(dest)
	}

	if p.ManagePolicyRules && len(plan.Routes) > 0 {
		// Fail closed if a hostname endpoint is active and its resolved socket
		// IP could not be identified, so proposed tunnel routes can never
		// silently capture an unknown outer transport peer.
		if endpointHost != "" && !endpointAddr.IsValid() && len(p.ExcludeEndpoints) == 0 {
			return Plan{}, ErrPolicy
		}
		prio := p.effectiveRulePriority()
		plan.Rules = make([]PolicyRule, 0, len(plan.Routes))
		for _, route := range plan.Routes {
			plan.Rules = append(plan.Rules, PolicyRule{Prefix: route, Priority: prio})
		}
	}

	dns := cfg.DNS()
	if dns.Domain != "" || len(dns.SearchDomains) != 0 || len(dns.Servers) > 1 {
		return Plan{}, ErrPolicy
	}
	for _, group := range dns.Servers {
		if group.Transport != "" && group.Transport != tunnel.DNSPlain ||
			group.DNSSEC != "" || group.ServerName != "" || len(group.ResolveDomains) == 0 {
			return Plan{}, ErrPolicy
		}
		for _, server := range group.Addresses {
			if server.Port() != 53 {
				return Plan{}, ErrPolicy
			}
			plan.DNSServers = append(plan.DNSServers, server.Addr())
		}
		plan.DNSDomains = slices.Clone(group.ResolveDomains)
	}
	if !p.authorizes(plan) {
		return Plan{}, ErrPolicy
	}
	return plan, nil
}

func (p Policy) authorizes(plan Plan) bool {
	if plan.Link != p.Link || plan.Table != p.Table || len(plan.Addresses) == 0 ||
		len(plan.Addresses) > 2 || len(plan.Routes) > 64 || len(plan.Rules) > 64 ||
		len(plan.DNSServers) > 8 || len(plan.DNSDomains) > 16 ||
		(len(plan.DNSServers) == 0) != (len(plan.DNSDomains) == 0) {
		return false
	}
	for _, address := range plan.Addresses {
		if !address.IsValid() || !validServer(address.Addr()) || !allowedPrefix(p.AddressAllow, address) {
			return false
		}
	}
	seenRoutes := make(map[netip.Prefix]struct{}, len(plan.Routes))
	for _, route := range plan.Routes {
		if !route.IsValid() || route != route.Masked() || route.Bits() == 0 || route.Addr().Is4In6() {
			return false
		}
		if _, dup := seenRoutes[route]; dup {
			return false
		}
		seenRoutes[route] = struct{}{}
		if routeCapturesAny(route, p.ExcludeEndpoints) {
			return false
		}
		routeOK := allowedPrefix(p.RouteAllow, route) ||
			(p.ManagePolicyRules && route.IsSingleIP() && allowedPrefix(p.AddressAllow, route))
		if !routeOK {
			return false
		}
	}
	if !p.ManagePolicyRules {
		if len(plan.Rules) != 0 {
			return false
		}
	} else {
		if len(plan.Rules) != len(plan.Routes) {
			return false
		}
		wantPrio := p.effectiveRulePriority()
		if !validRulePriority(wantPrio) {
			return false
		}
		seenRules := make(map[netip.Prefix]struct{}, len(plan.Rules))
		for _, rule := range plan.Rules {
			if !rule.Prefix.IsValid() || rule.Prefix != rule.Prefix.Masked() || rule.Prefix.Bits() == 0 ||
				rule.Prefix.Addr().Is4In6() || rule.Priority != wantPrio {
				return false
			}
			if _, ok := seenRoutes[rule.Prefix]; !ok {
				return false
			}
			if _, dup := seenRules[rule.Prefix]; dup {
				return false
			}
			seenRules[rule.Prefix] = struct{}{}
			if routeCapturesAny(rule.Prefix, p.ExcludeEndpoints) {
				return false
			}
		}
	}
	for _, address := range plan.DNSServers {
		if !slices.Contains(p.DNSServers, address) {
			return false
		}
	}
	for _, domain := range plan.DNSDomains {
		if !slices.Contains(p.DNSDomains, domain) {
			return false
		}
	}
	return true
}

func (p Policy) authorizesConnectedAddressRoutes(plan Plan, endpointAddr netip.Addr, endpointHost string) bool {
	excluded := p.ExcludeEndpoints
	if endpointAddr.IsValid() && !slices.Contains(excluded, endpointAddr) {
		excluded = append(slices.Clone(excluded), endpointAddr)
	}
	// Backends without noprefixroute (e.g. Windows netsh add address) install an
	// on-link connected subnet route for every assigned address prefix. Fail
	// closed if an active hostname endpoint is unidentified or if any connected
	// subnet route is a /0 prefix or would capture an excluded transport peer.
	if p.ManagePolicyRules && len(plan.Addresses) > 0 && endpointHost != "" && !endpointAddr.IsValid() && len(p.ExcludeEndpoints) == 0 {
		return false
	}
	for _, addr := range plan.Addresses {
		if !addr.IsValid() || addr.Bits() == 0 || addr.Addr().Is4In6() {
			return false
		}
		subnet := addr.Masked()
		if !allowedPrefix(p.AddressAllow, addr) || routeCapturesAny(subnet, excluded) {
			return false
		}
	}
	return true
}

func routeCapturesAny(prefix netip.Prefix, endpoints []netip.Addr) bool {
	for _, ep := range endpoints {
		if ep.IsValid() && prefix.Contains(ep) {
			return true
		}
	}
	return false
}

func validRulePriority(prio uint32) bool {
	return prio >= 1000 && prio <= 30000
}

func allowedPrefix(allowed []netip.Prefix, value netip.Prefix) bool {
	return slices.ContainsFunc(allowed, func(a netip.Prefix) bool {
		return a.Bits() <= value.Bits() && a.Contains(value.Addr())
	})
}

func validScope(link string, table uint32) bool {
	if len(link) == 0 || len(link) > 15 || link[0] < 'a' || link[0] > 'z' ||
		table < 1000 || table > 2147483647 {
		return false
	}
	for _, ch := range link {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}

func validServer(addr netip.Addr) bool {
	return addr.IsGlobalUnicast() && !addr.Is4In6() && addr.Zone() == ""
}

func validDomain(domain string) bool {
	if len(domain) > 253 {
		return false
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return false
			}
		}
	}
	return true
}
