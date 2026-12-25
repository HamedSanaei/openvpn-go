package tlscontrol

import (
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	// OpenVPN Community uses PUSH_BUNDLE_SIZE=1024 for one pushed control
	// message. Reserve one byte for the NUL terminator as well.
	maxServerPushMessageBytes = 1024
	maxServerPushParts        = 16
	maxServerPushRoutes       = 128
)

// ValidateServerPushOptions validates, normalizes and detaches typed route
// and DNS metadata for one server instance. The returned values are safe to
// snapshot and are owned by the caller.
func ValidateServerPushOptions(routes []tunnel.Route, dns tunnel.DNSConfig, hasIPv4, hasIPv6 bool) ([]tunnel.Route, tunnel.DNSConfig, error) {
	if len(routes) > maxServerPushRoutes {
		return nil, tunnel.DNSConfig{}, ErrConfig
	}
	seenRoutes := make(map[netip.Prefix]struct{}, len(routes))
	normalizedRoutes := make([]tunnel.Route, 0, len(routes))
	for _, route := range routes {
		if !canonicalRoutePrefix(route.Destination) {
			return nil, tunnel.DNSConfig{}, ErrConfig
		}
		ipv4 := route.Destination.Addr().Is4()
		if ipv4 && !hasIPv4 || !ipv4 && !hasIPv6 {
			return nil, tunnel.DNSConfig{}, ErrConfig
		}
		if route.Gateway.IsValid() {
			if !vpnAddress(route.Gateway, ipv4) {
				return nil, tunnel.DNSConfig{}, ErrConfig
			}
		}
		if !route.HasMetric && route.Metric != 0 || route.HasMetric && route.Metric > math.MaxInt32 {
			return nil, tunnel.DNSConfig{}, ErrConfig
		}
		destination := route.Destination.Masked()
		if _, duplicate := seenRoutes[destination]; duplicate {
			return nil, tunnel.DNSConfig{}, ErrConfig
		}
		seenRoutes[destination] = struct{}{}
		normalizedRoutes = append(normalizedRoutes, tunnel.Route{
			Destination: destination,
			Gateway:     route.Gateway,
			Metric:      route.Metric,
			HasMetric:   route.HasMetric,
		})
	}

	normalizedDNS, err := validateServerDNSConfig(dns)
	if err != nil {
		return nil, tunnel.DNSConfig{}, err
	}
	return normalizedRoutes, normalizedDNS, nil
}

// NormalizeServerPushRoutes resolves an implicit gateway on a metric-bearing
// IPv6 route to the assigned numeric IPv6 gateway. Stock OpenVPN IPv6 route
// initialization does not understand the IPv4-only vpn_gateway token. Routes
// without a metric keep an omitted gateway, IPv6 explicit gateways are
// preserved, and IPv4 vpn_gateway encoding is unchanged.
func NormalizeServerPushRoutes(routes []tunnel.Route, gatewayIPv6 netip.Addr) ([]tunnel.Route, error) {
	normalized, _, err := normalizeServerPushRoutes(routes, gatewayIPv6)
	return normalized, err
}

func normalizeServerPushRoutes(routes []tunnel.Route, gatewayIPv6 netip.Addr) ([]tunnel.Route, bool, error) {
	var normalized []tunnel.Route
	for i, route := range routes {
		if route.Destination.Addr().Is4() || !route.HasMetric || route.Gateway.IsValid() {
			continue
		}
		if !vpnAddress(gatewayIPv6, false) {
			return nil, false, ErrConfig
		}
		if normalized == nil {
			normalized = slices.Clone(routes)
		}
		normalized[i].Gateway = gatewayIPv6
	}
	if normalized == nil {
		return routes, false, nil
	}
	return normalized, true, nil
}

func canonicalRoutePrefix(prefix netip.Prefix) bool {
	if !prefix.IsValid() || prefix.Addr().Is4In6() || prefix.Addr().Zone() != "" {
		return false
	}
	if !prefix.Addr().Is4() && !prefix.Addr().Is6() {
		return false
	}
	return prefix == prefix.Masked()
}

func validateServerDNSConfig(dns tunnel.DNSConfig) (tunnel.DNSConfig, error) {
	if len(dns.SearchDomains) > maxDNSDomains || len(dns.Servers) > maxDNSGroups {
		return tunnel.DNSConfig{}, ErrConfig
	}
	var out tunnel.DNSConfig
	if dns.Domain != "" {
		domain, ok := dnsDomain(dns.Domain)
		if !ok {
			return tunnel.DNSConfig{}, ErrConfig
		}
		out.Domain = domain
	}
	for _, value := range dns.SearchDomains {
		domain, ok := dnsDomain(value)
		if !ok || slices.Contains(out.SearchDomains, domain) {
			return tunnel.DNSConfig{}, ErrConfig
		}
		out.SearchDomains = append(out.SearchDomains, domain)
	}

	seenIndex := make(map[uint8]struct{}, len(dns.Servers))
	out.Servers = make([]tunnel.DNSServer, 0, len(dns.Servers))
	for _, server := range dns.Servers {
		if server.Index > 127 {
			return tunnel.DNSConfig{}, ErrConfig
		}
		if _, duplicate := seenIndex[server.Index]; duplicate {
			return tunnel.DNSConfig{}, ErrConfig
		}
		seenIndex[server.Index] = struct{}{}
		if len(server.Addresses) == 0 || len(server.Addresses) > maxDNSAddresses ||
			len(server.ResolveDomains) > maxDNSDomains {
			return tunnel.DNSConfig{}, ErrConfig
		}
		normalized := tunnel.DNSServer{
			Index:     server.Index,
			Transport: server.Transport,
			DNSSEC:    server.DNSSEC,
		}
		seenAddresses := make(map[netip.AddrPort]struct{}, len(server.Addresses))
		for _, endpoint := range server.Addresses {
			if !endpoint.IsValid() || endpoint.Port() == 0 {
				return tunnel.DNSConfig{}, ErrConfig
			}
			addr := endpoint.Addr()
			if !vpnAddress(addr, addr.Is4()) {
				return tunnel.DNSConfig{}, ErrConfig
			}
			if _, duplicate := seenAddresses[endpoint]; duplicate {
				return tunnel.DNSConfig{}, ErrConfig
			}
			seenAddresses[endpoint] = struct{}{}
			normalized.Addresses = append(normalized.Addresses, endpoint)
		}
		switch server.Transport {
		case "", tunnel.DNSPlain, tunnel.DNSDoT, tunnel.DNSDoH:
		default:
			return tunnel.DNSConfig{}, ErrConfig
		}
		switch server.DNSSEC {
		case "", tunnel.DNSSECRequired, tunnel.DNSSECOptional, tunnel.DNSSECDisabled:
		default:
			return tunnel.DNSConfig{}, ErrConfig
		}
		if server.ServerName != "" {
			name, ok := dnsDomain(server.ServerName)
			if !ok || server.Transport == "" || server.Transport == tunnel.DNSPlain {
				return tunnel.DNSConfig{}, ErrConfig
			}
			normalized.ServerName = name
		}
		for _, value := range server.ResolveDomains {
			domain, ok := dnsDomain(value)
			if !ok || slices.Contains(normalized.ResolveDomains, domain) {
				return tunnel.DNSConfig{}, ErrConfig
			}
			normalized.ResolveDomains = append(normalized.ResolveDomains, domain)
		}
		out.Servers = append(out.Servers, normalized)
	}
	slices.SortFunc(out.Servers, func(a, b tunnel.DNSServer) int {
		switch {
		case a.Index < b.Index:
			return -1
		case a.Index > b.Index:
			return 1
		default:
			return 0
		}
	})
	return out, nil
}

func serverRedirectDirective(hasIPv4, hasIPv6, redirectIPv4, redirectIPv6 bool) (string, error) {
	if redirectIPv4 && !hasIPv4 || redirectIPv6 && !hasIPv6 {
		return "", ErrConfig
	}
	switch {
	case redirectIPv4 && redirectIPv6:
		return "redirect-gateway def1 ipv6", nil
	case redirectIPv4:
		return "redirect-gateway def1", nil
	case redirectIPv6:
		return "redirect-gateway ipv6 !ipv4", nil
	default:
		return "", nil
	}
}

func serverRouteDirective(route tunnel.Route) (string, error) {
	if route.Destination.Addr().Is4() {
		mask := net.IP(net.CIDRMask(route.Destination.Bits(), 32)).String()
		parts := []string{"route", route.Destination.Addr().String(), mask}
		switch {
		case route.Gateway.IsValid():
			parts = append(parts, route.Gateway.String())
		case route.HasMetric:
			parts = append(parts, "vpn_gateway")
		}
		if route.HasMetric {
			parts = append(parts, strconv.FormatUint(uint64(route.Metric), 10))
		}
		return strings.Join(parts, " "), nil
	}
	parts := []string{"route-ipv6", route.Destination.String()}
	switch {
	case route.Gateway.IsValid():
		parts = append(parts, route.Gateway.String())
	case route.HasMetric:
		// Metric-bearing IPv6 routes require an explicit numeric gateway for
		// stock OpenVPN. Callers must normalize via NormalizeServerPushRoutes.
		return "", ErrConfig
	}
	if route.HasMetric {
		parts = append(parts, strconv.FormatUint(uint64(route.Metric), 10))
	}
	return strings.Join(parts, " "), nil
}

func serverDNSDirectives(dns tunnel.DNSConfig) []string {
	modern := len(dns.Servers) > 1
	if len(dns.Servers) == 1 {
		server := dns.Servers[0]
		legacy := server.Index == 0 && server.Transport == "" && server.DNSSEC == "" &&
			server.ServerName == "" && len(server.ResolveDomains) == 0
		if legacy {
			for _, endpoint := range server.Addresses {
				if endpoint.Port() != 53 {
					legacy = false
					break
				}
			}
		}
		modern = !legacy
	}
	var directives []string
	if modern {
		for _, server := range dns.Servers {
			index := strconv.Itoa(int(server.Index))
			addresses := make([]string, 0, len(server.Addresses))
			for _, endpoint := range server.Addresses {
				addresses = append(addresses, endpoint.String())
			}
			directives = append(directives, "dns server "+index+" address "+strings.Join(addresses, " "))
			if server.Transport != "" {
				directives = append(directives, "dns server "+index+" transport "+string(server.Transport))
			}
			if server.DNSSEC != "" {
				directives = append(directives, "dns server "+index+" dnssec "+string(server.DNSSEC))
			}
			if server.ServerName != "" {
				directives = append(directives, "dns server "+index+" sni "+server.ServerName)
			}
			if len(server.ResolveDomains) != 0 {
				directives = append(directives, "dns server "+index+" resolve-domains "+strings.Join(server.ResolveDomains, " "))
			}
		}
		if len(dns.SearchDomains) != 0 {
			directives = append(directives, "dns search-domains "+strings.Join(dns.SearchDomains, " "))
		}
		if dns.Domain != "" {
			directives = append(directives, "dhcp-option DOMAIN "+dns.Domain)
		}
		return directives
	}
	if len(dns.Servers) == 1 {
		for _, endpoint := range dns.Servers[0].Addresses {
			if endpoint.Addr().Is4() {
				directives = append(directives, "dhcp-option DNS "+endpoint.Addr().String())
			} else {
				directives = append(directives, "dhcp-option DNS6 "+endpoint.Addr().String())
			}
		}
	}
	if dns.Domain != "" {
		directives = append(directives, "dhcp-option DOMAIN "+dns.Domain)
	}
	for _, domain := range dns.SearchDomains {
		directives = append(directives, "dhcp-option DOMAIN-SEARCH "+domain)
	}
	return directives
}

func encodeServerPushMessages(options []string) ([]byte, error) {
	single := "PUSH_REPLY," + strings.Join(options, ",")
	if len(single)+1 <= maxServerPushMessageBytes {
		return append([]byte(single), 0), nil
	}
	const (
		continueMarker = ",push-continuation 2"
		finalMarker    = ",push-continuation 1"
	)
	if len(continueMarker) != len(finalMarker) {
		return nil, ErrConfig
	}
	markerReserve := len(continueMarker)
	var messages []string
	current := "PUSH_REPLY"
	for _, option := range options {
		addition := "," + option
		if len(current)+len(addition)+markerReserve+1 > maxServerPushMessageBytes {
			if current == "PUSH_REPLY" {
				return nil, ErrNegotiation
			}
			messages = append(messages, current)
			current = "PUSH_REPLY"
			if len(current)+len(addition)+markerReserve+1 > maxServerPushMessageBytes {
				return nil, ErrNegotiation
			}
		}
		current += addition
	}
	messages = append(messages, current)
	if len(messages) > maxServerPushParts {
		return nil, ErrNegotiation
	}
	encoded := make([]byte, 0, min(maxCommand, len(single)+len(messages)))
	total := 0
	for i, message := range messages {
		marker := continueMarker
		if i == len(messages)-1 {
			marker = finalMarker
		}
		part := message + marker
		if len(part)+1 > maxServerPushMessageBytes {
			return nil, ErrNegotiation
		}
		total += len(part)
		if total > maxCommand {
			return nil, ErrNegotiation
		}
		encoded = append(encoded, part...)
		encoded = append(encoded, 0)
	}
	return encoded, nil
}

// ValidateServerPushBudget verifies that validated route/DNS metadata plus
// redirect directives fit the continuation and aggregate bounds for the worst
// case of the resolved server timer, MTU and address text sizes. It lets
// constructors reject impossible configurations before taking transport
// ownership; the exact per-session push is still validated before sending.
func ValidateServerPushBudget(routes []tunnel.Route, dns tunnel.DNSConfig, hasIPv4, hasIPv6, redirectIPv4, redirectIPv6 bool, pingInterval, pingTimeout time.Duration, mtu int) error {
	routes, dns, err := ValidateServerPushOptions(routes, dns, hasIPv4, hasIPv6)
	if err != nil {
		return err
	}
	if redirectIPv4 && !hasIPv4 || redirectIPv6 && !hasIPv6 {
		return ErrConfig
	}
	synthetic := tunnel.Configuration{Topology: tunnel.TopologySubnet}
	if hasIPv4 {
		synthetic.IPv4 = netip.MustParsePrefix("255.255.255.255/32")
		synthetic.IPv4Peer = netip.MustParseAddr("255.255.255.254")
		synthetic.GatewayIPv4 = netip.MustParseAddr("255.255.255.253")
	} else {
		synthetic.IPv4 = netip.Prefix{}
	}
	if hasIPv6 {
		synthetic.IPv6 = netip.MustParsePrefix("fdfd:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
		synthetic.IPv6Peer = netip.MustParseAddr("fdfd:ffff:ffff:ffff:ffff:ffff:ffff:fffe")
		synthetic.GatewayIPv6 = netip.MustParseAddr("fdfd:ffff:ffff:ffff:ffff:ffff:ffff:fffd")
	} else {
		synthetic.IPv6 = netip.Prefix{}
	}
	routes, err = NormalizeServerPushRoutes(routes, synthetic.GatewayIPv6)
	if err != nil {
		return err
	}
	synthetic = synthetic.WithNetworkOptions(routes, dns)
	assignment := ServerAssignment{
		PeerID: 0xfffffe, Tunnel: synthetic,
		RedirectIPv4: redirectIPv4, RedirectIPv6: redirectIPv6,
	}
	opts := ServerOptions{PingInterval: pingInterval, PingTimeout: pingTimeout, TunnelMTU: mtu}
	directives, err := buildServerPushDirectives(assignment, opts, "CHACHA20-POLY1305")
	if err != nil {
		return err
	}
	if _, err := encodeServerPushMessages(directives); err != nil {
		return err
	}
	return nil
}

func buildServerPushDirectives(assignment ServerAssignment, opts ServerOptions, cipher string) ([]string, error) {
	mtu := effectiveServerMTU(opts.TunnelMTU, assignment.Tunnel.MTU)
	t := assignment.Tunnel
	routes, dns, err := ValidateServerPushOptions(t.Routes(), t.DNS(), t.IPv4.IsValid(), t.IPv6.IsValid())
	if err != nil {
		return nil, err
	}
	routes, err = NormalizeServerPushRoutes(routes, t.GatewayIPv6)
	if err != nil {
		return nil, err
	}
	redirect, err := serverRedirectDirective(t.IPv4.IsValid(), t.IPv6.IsValid(), assignment.RedirectIPv4, assignment.RedirectIPv6)
	if err != nil {
		return nil, err
	}
	var directives []string
	if t.IPv4.IsValid() {
		top := t.Topology
		if top == "" {
			top = tunnel.TopologySubnet
		}
		directives = append(directives, "route-gateway "+t.GatewayIPv4.String())
		directives = append(directives, "topology "+string(top))
		switch top {
		case tunnel.TopologySubnet:
			mask := net.CIDRMask(t.IPv4.Bits(), 32)
			directives = append(directives, "ifconfig "+t.IPv4.Addr().String()+" "+net.IP(mask).String())
		case tunnel.TopologyNet30, tunnel.TopologyP2P:
			directives = append(directives, "ifconfig "+t.IPv4.Addr().String()+" "+t.IPv4Peer.String())
		default:
			return nil, ErrConfig
		}
	}
	if t.IPv6.IsValid() {
		directives = append(directives,
			"tun-ipv6",
			"ifconfig-ipv6 "+t.IPv6.String()+" "+t.IPv6Peer.String(),
			"route-ipv6-gateway "+t.GatewayIPv6.String(),
		)
	}
	directives = append(directives,
		"ping "+strconv.FormatInt(int64(opts.PingInterval/time.Second), 10),
		"ping-restart "+strconv.FormatInt(int64(opts.PingTimeout/time.Second), 10),
		"peer-id "+strconv.FormatUint(uint64(assignment.PeerID), 10),
		"cipher "+cipher,
		"protocol-flags tls-ekm",
		"tun-mtu "+strconv.Itoa(mtu),
	)
	if redirect != "" {
		directives = append(directives, redirect)
	}
	for _, route := range routes {
		directive, err := serverRouteDirective(route)
		if err != nil {
			return nil, err
		}
		directives = append(directives, directive)
	}
	directives = append(directives, serverDNSDirectives(dns)...)
	return directives, nil
}
