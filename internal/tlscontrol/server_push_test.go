package tlscontrol

import (
	"bytes"
	"errors"
	"math"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func testServerPushOptions(assignment ServerAssignment) ServerOptions {
	return ServerOptions{
		Network: "tcp", TunnelMTU: 1500,
		PingInterval: 10 * time.Second, PingTimeout: 60 * time.Second,
	}
}

func testPushAssignment(routes []tunnel.Route, dns tunnel.DNSConfig, redirects ...bool) ServerAssignment {
	t := tunnel.Configuration{
		IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		IPv6:        netip.MustParsePrefix("fd00:49::2/64"),
		IPv6Peer:    netip.MustParseAddr("fd00:49::1"),
		GatewayIPv6: netip.MustParseAddr("fd00:49::1"),
		Topology:    tunnel.TopologySubnet,
		MTU:         1500,
	}.WithNetworkOptions(routes, dns)
	assignment := ServerAssignment{PeerID: 7, Tunnel: t}
	if len(redirects) > 0 {
		assignment.RedirectIPv4 = redirects[0]
	}
	if len(redirects) > 1 {
		assignment.RedirectIPv6 = redirects[1]
	}
	return assignment
}

func parseServerPushReply(t *testing.T, reply []byte) ([]string, pushState) {
	t.Helper()
	allowed, err := crypt.DataCiphers(nil)
	if err != nil {
		t.Fatal(err)
	}
	var parts []string
	remaining := reply
	for len(remaining) != 0 {
		index := bytes.IndexByte(remaining, 0)
		if index < 0 {
			t.Fatal("push reply is not NUL terminated")
		}
		parts = append(parts, string(remaining[:index]))
		remaining = remaining[index+1:]
	}
	state := pushState{allowed: allowed}
	for i, part := range parts {
		complete, err := state.add([]byte(part))
		if err != nil {
			t.Fatalf("part %d rejected by existing push parser: %v", i, err)
		}
		if complete != (i == len(parts)-1) {
			t.Fatalf("part %d complete=%t for %d parts", i, complete, len(parts))
		}
	}
	return parts, state
}

func TestServerPushEmptyConfigKeepsSingleLegacyReply(t *testing.T) {
	assignment := testPushAssignment(nil, tunnel.DNSConfig{})
	reply, err := buildServerPushReplyForAssignment(assignment, testServerPushOptions(assignment), crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	parts, state := parseServerPushReply(t, reply)
	if len(parts) != 1 || strings.Contains(parts[0], "push-continuation") ||
		strings.Contains(parts[0], "route ") || strings.Contains(parts[0], "route-ipv6 ") ||
		strings.Contains(parts[0], "dhcp-option") || strings.Contains(parts[0], "dns ") ||
		strings.Contains(parts[0], "redirect-gateway") {
		t.Fatalf("empty config produced unexpected directives: %q", parts)
	}
	if len(state.Tunnel.Routes()) != 0 || !reflect.DeepEqual(state.Tunnel.DNS(), tunnel.DNSConfig{}) ||
		state.PeerID != assignment.PeerID || state.Cipher != crypt.AES256GCM {
		t.Fatalf("empty configuration parsed as %+v", state.Tunnel)
	}
}

func TestServerPushTypedRoutesDNSAndLegacyDirectivesRoundTrip(t *testing.T) {
	routes, dns, err := ValidateServerPushOptions([]tunnel.Route{
		{Destination: netip.MustParsePrefix("10.20.0.0/16"), Metric: 12, HasMetric: true},
		{Destination: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("10.49.0.1"), Metric: 5, HasMetric: true},
		{Destination: netip.MustParsePrefix("0.0.0.0/0")},
		{Destination: netip.MustParsePrefix("fd55::/48"), Gateway: netip.MustParseAddr("fd00:49::1"), Metric: 7, HasMetric: true},
		{Destination: netip.MustParsePrefix("fd56::/48"), Metric: 8, HasMetric: true},
		{Destination: netip.MustParsePrefix("::/0")},
	}, tunnel.DNSConfig{
		Domain:        "Example.NET.",
		SearchDomains: []string{"Corp.Example.", "example.net"},
		Servers: []tunnel.DNSServer{{
			Addresses: []netip.AddrPort{
				netip.MustParseAddrPort("1.1.1.1:53"),
				netip.MustParseAddrPort("[2606:4700:4700::1111]:53"),
			},
		}},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if dns.Domain != "example.net" || dns.SearchDomains[0] != "corp.example" {
		t.Fatalf("DNS snapshot not normalized: %+v", dns)
	}
	wireRoutes, err := NormalizeServerPushRoutes(routes, netip.MustParseAddr("fd00:49::1"))
	if err != nil {
		t.Fatal(err)
	}
	assignment := testPushAssignment(routes, dns)
	reply, err := buildServerPushReplyForAssignment(assignment, testServerPushOptions(assignment), crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	parts, state := parseServerPushReply(t, reply)
	if len(parts) != 1 {
		t.Fatalf("small config split into %d parts", len(parts))
	}
	raw := parts[0]
	for _, want := range []string{
		"route 10.20.0.0 255.255.0.0 vpn_gateway 12",
		"route 192.0.2.0 255.255.255.0 10.49.0.1 5",
		"route 0.0.0.0 0.0.0.0",
		"route-ipv6 fd55::/48 fd00:49::1 7",
		"route-ipv6 fd56::/48 fd00:49::1 8",
		"route-ipv6 ::/0",
		"dhcp-option DNS 1.1.1.1",
		"dhcp-option DNS6 2606:4700:4700::1111",
		"dhcp-option DOMAIN example.net",
		"dhcp-option DOMAIN-SEARCH corp.example",
		"dhcp-option DOMAIN-SEARCH example.net",
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("push missing %q: %s", want, raw)
		}
	}
	if strings.Contains(raw, "route-ipv6 fd56::/48 vpn_gateway") {
		t.Fatalf("IPv6 metric route emitted invalid vpn_gateway token: %s", raw)
	}
	if !reflect.DeepEqual(state.Tunnel.Routes(), wireRoutes) || !reflect.DeepEqual(state.Tunnel.DNS(), dns) {
		t.Fatalf("round-trip metadata mismatch:\nroutes=%+v\nwant=%+v\ndns=%+v\nwant=%+v",
			state.Tunnel.Routes(), wireRoutes, state.Tunnel.DNS(), dns)
	}
}

func TestServerPushRouteGatewayAndMetricSemantics(t *testing.T) {
	gatewayIPv6 := netip.MustParseAddr("fd00:49::1")
	for _, tc := range []struct {
		name          string
		route         tunnel.Route
		wantDirective string
	}{
		{
			name:          "ipv4_implicit_metric",
			route:         tunnel.Route{Destination: netip.MustParsePrefix("10.20.0.0/16"), Metric: 10, HasMetric: true},
			wantDirective: "route 10.20.0.0 255.255.0.0 vpn_gateway 10",
		},
		{
			name: "ipv4_explicit_metric",
			route: tunnel.Route{
				Destination: netip.MustParsePrefix("192.0.2.0/24"),
				Gateway:     netip.MustParseAddr("10.49.0.1"), Metric: 5, HasMetric: true,
			},
			wantDirective: "route 192.0.2.0 255.255.255.0 10.49.0.1 5",
		},
		{
			name:          "ipv4_implicit_zero_metric",
			route:         tunnel.Route{Destination: netip.MustParsePrefix("10.21.0.0/16"), Metric: 0, HasMetric: true},
			wantDirective: "route 10.21.0.0 255.255.0.0 vpn_gateway 0",
		},
		{
			name:          "ipv4_max_metric",
			route:         tunnel.Route{Destination: netip.MustParsePrefix("10.22.0.0/16"), Metric: math.MaxInt32, HasMetric: true},
			wantDirective: "route 10.22.0.0 255.255.0.0 vpn_gateway 2147483647",
		},
		{
			name:          "ipv6_implicit_no_metric",
			route:         tunnel.Route{Destination: netip.MustParsePrefix("fd55::/48")},
			wantDirective: "route-ipv6 fd55::/48",
		},
		{
			name:          "ipv6_implicit_metric",
			route:         tunnel.Route{Destination: netip.MustParsePrefix("fd55::/48"), Metric: 10, HasMetric: true},
			wantDirective: "route-ipv6 fd55::/48 fd00:49::1 10",
		},
		{
			name:          "ipv6_implicit_zero_metric",
			route:         tunnel.Route{Destination: netip.MustParsePrefix("fd56::/48"), Metric: 0, HasMetric: true},
			wantDirective: "route-ipv6 fd56::/48 fd00:49::1 0",
		},
		{
			name:          "ipv6_implicit_max_metric",
			route:         tunnel.Route{Destination: netip.MustParsePrefix("fd57::/48"), Metric: math.MaxInt32, HasMetric: true},
			wantDirective: "route-ipv6 fd57::/48 fd00:49::1 2147483647",
		},
		{
			name: "ipv6_explicit_metric",
			route: tunnel.Route{
				Destination: netip.MustParsePrefix("fd58::/48"),
				Gateway:     netip.MustParseAddr("fd00:49::2"), Metric: 10, HasMetric: true,
			},
			wantDirective: "route-ipv6 fd58::/48 fd00:49::2 10",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wantRoutes, err := NormalizeServerPushRoutes([]tunnel.Route{tc.route}, gatewayIPv6)
			if err != nil {
				t.Fatal(err)
			}
			assignment := testPushAssignment([]tunnel.Route{tc.route}, tunnel.DNSConfig{})
			reply, err := buildServerPushReplyForAssignment(assignment, testServerPushOptions(assignment), crypt.AES256GCM)
			if err != nil {
				t.Fatal(err)
			}
			parts, state := parseServerPushReply(t, reply)
			raw := strings.Join(parts, "\n")
			if !strings.Contains(raw, tc.wantDirective) {
				t.Fatalf("push missing %q: %s", tc.wantDirective, raw)
			}
			if !strings.Contains(tc.wantDirective, "vpn_gateway") && strings.Contains(raw, "route-ipv6") &&
				strings.Contains(raw, "vpn_gateway") {
				t.Fatalf("IPv6 route emitted vpn_gateway: %s", raw)
			}
			if !reflect.DeepEqual(state.Tunnel.Routes(), wantRoutes) {
				t.Fatalf("parsed routes = %+v, want normalized %+v", state.Tunnel.Routes(), wantRoutes)
			}
		})
	}

	if _, _, err := ValidateServerPushOptions([]tunnel.Route{{
		Destination: netip.MustParsePrefix("fd55::/48"), Metric: math.MaxInt32, HasMetric: true,
	}}, tunnel.DNSConfig{}, true, true); err != nil {
		t.Fatalf("MaxInt32 metric rejected: %v", err)
	}
	if _, _, err := ValidateServerPushOptions([]tunnel.Route{{
		Destination: netip.MustParsePrefix("10.20.0.0/16"), Metric: math.MaxInt32, HasMetric: true,
	}}, tunnel.DNSConfig{}, true, true); err != nil {
		t.Fatalf("IPv4 MaxInt32 metric rejected: %v", err)
	}
	if _, err := serverRouteDirective(tunnel.Route{
		Destination: netip.MustParsePrefix("fd55::/48"), Metric: 10, HasMetric: true,
	}); !errors.Is(err, ErrConfig) {
		t.Fatalf("unnormalized IPv6 metric directive error = %v, want ErrConfig", err)
	}
}

func TestServerPushModernDNSAndRedirectCombinations(t *testing.T) {
	_, dns, err := ValidateServerPushOptions(nil, tunnel.DNSConfig{
		Domain:        "Example.NET.",
		SearchDomains: []string{"Corp.Example."},
		Servers: []tunnel.DNSServer{
			{
				Index: 3,
				Addresses: []netip.AddrPort{
					netip.MustParseAddrPort("[fd00:49::9]:8443"),
					netip.MustParseAddrPort("9.9.9.9:443"),
				},
				Transport:  tunnel.DNSDoH,
				DNSSEC:     tunnel.DNSSECOptional,
				ServerName: "Resolver.Example.",
			},
			{
				Index: 1,
				Addresses: []netip.AddrPort{
					netip.MustParseAddrPort("10.49.0.53:853"),
				},
				Transport:      tunnel.DNSDoT,
				DNSSEC:         tunnel.DNSSECRequired,
				ServerName:     "dot.example",
				ResolveDomains: []string{"Corp.Example."},
			},
		},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if dns.Servers[0].Index != 1 || dns.Servers[1].Index != 3 ||
		dns.Servers[1].ServerName != "resolver.example" ||
		dns.Servers[0].ResolveDomains[0] != "corp.example" {
		t.Fatalf("modern DNS snapshot not normalized/sorted: %+v", dns)
	}
	for _, tc := range []struct {
		name             string
		redirectV4       bool
		redirectV6       bool
		wantDirective    string
		unexpectedDirect string
	}{
		{"none", false, false, "", "redirect-gateway"},
		{"v4", true, false, "redirect-gateway def1", "redirect-gateway ipv6"},
		{"v6", false, true, "redirect-gateway ipv6 !ipv4", "redirect-gateway def1"},
		{"dual", true, true, "redirect-gateway def1 ipv6", "!ipv4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assignment := testPushAssignment(nil, dns, tc.redirectV4, tc.redirectV6)
			reply, err := buildServerPushReplyForAssignment(assignment, testServerPushOptions(assignment), crypt.AES256GCM)
			if err != nil {
				t.Fatal(err)
			}
			parts, state := parseServerPushReply(t, reply)
			raw := strings.Join(parts, "\n")
			if !strings.Contains(raw, "dns server 1 address 10.49.0.53:853") ||
				!strings.Contains(raw, "dns server 1 transport DoT") ||
				!strings.Contains(raw, "dns server 1 dnssec yes") ||
				!strings.Contains(raw, "dns server 1 sni dot.example") ||
				!strings.Contains(raw, "dns server 1 resolve-domains corp.example") ||
				!strings.Contains(raw, "dns server 3 address [fd00:49::9]:8443 9.9.9.9:443") ||
				!strings.Contains(raw, "dns server 3 dnssec optional") ||
				!strings.Contains(raw, "dns search-domains corp.example") ||
				!strings.Contains(raw, "dhcp-option DOMAIN example.net") {
				t.Fatalf("modern DNS directives missing:\n%s", raw)
			}
			if strings.Index(raw, "dns server 1 address") > strings.Index(raw, "dns server 3 address") {
				t.Fatalf("DNS groups not deterministically sorted by index:\n%s", raw)
			}
			if tc.wantDirective == "" {
				if strings.Contains(raw, tc.unexpectedDirect) {
					t.Fatalf("unexpected redirect directive:\n%s", raw)
				}
			} else if !strings.Contains(raw, tc.wantDirective) || strings.Contains(raw, tc.unexpectedDirect) {
				t.Fatalf("redirect directive missing/contradictory (%q):\n%s", tc.wantDirective, raw)
			}
			if !reflect.DeepEqual(state.Tunnel.DNS(), dns) {
				t.Fatalf("modern DNS round-trip = %+v, want %+v", state.Tunnel.DNS(), dns)
			}
			if len(state.Tunnel.Routes()) != 0 {
				t.Fatal("redirect directive expanded route metadata")
			}
		})
	}
}

func TestServerPushValidationRejectsInvalidRoutesDNSAndRedirects(t *testing.T) {
	validRoute := tunnel.Route{Destination: netip.MustParsePrefix("10.20.0.0/16")}
	for _, tc := range []struct {
		name       string
		routes     []tunnel.Route
		dns        tunnel.DNSConfig
		hasV4      bool
		hasV6      bool
		wantConfig bool
	}{
		{"noncanonical_route", []tunnel.Route{{Destination: netip.MustParsePrefix("10.20.0.1/16")}}, tunnel.DNSConfig{}, true, false, true},
		{"ipv4_mapped_route", []tunnel.Route{{Destination: netip.MustParsePrefix("::ffff:10.0.0.0/120")}}, tunnel.DNSConfig{}, true, true, true},
		{"zoned_route", []tunnel.Route{{Destination: netip.PrefixFrom(netip.MustParseAddr("fe80::1").WithZone("eth0"), 64)}}, tunnel.DNSConfig{}, true, true, true},
		{"disabled_family_route", []tunnel.Route{validRoute}, tunnel.DNSConfig{}, false, true, true},
		{"route_gateway_family", []tunnel.Route{{Destination: validRoute.Destination, Gateway: netip.MustParseAddr("fd00::1")}}, tunnel.DNSConfig{}, true, true, true},
		{"route_gateway_loopback", []tunnel.Route{{Destination: validRoute.Destination, Gateway: netip.MustParseAddr("127.0.0.1")}}, tunnel.DNSConfig{}, true, false, true},
		{"route_gateway_zoned", []tunnel.Route{{Destination: netip.MustParsePrefix("fd55::/48"), Gateway: netip.MustParseAddr("fe80::1").WithZone("eth0")}}, tunnel.DNSConfig{}, true, true, true},
		{"route_metric_without_flag", []tunnel.Route{{Destination: validRoute.Destination, Metric: 4}}, tunnel.DNSConfig{}, true, false, true},
		{"route_metric_over_int32_v4", []tunnel.Route{{Destination: validRoute.Destination, Metric: math.MaxInt32 + 1, HasMetric: true}}, tunnel.DNSConfig{}, true, false, true},
		{"route_metric_max_uint32_v4", []tunnel.Route{{Destination: validRoute.Destination, Metric: math.MaxUint32, HasMetric: true}}, tunnel.DNSConfig{}, true, false, true},
		{"route_metric_over_int32_v6", []tunnel.Route{{Destination: netip.MustParsePrefix("fd55::/48"), Metric: math.MaxInt32 + 1, HasMetric: true}}, tunnel.DNSConfig{}, true, true, true},
		{"route_metric_max_uint32_v6", []tunnel.Route{{Destination: netip.MustParsePrefix("fd55::/48"), Metric: math.MaxUint32, HasMetric: true}}, tunnel.DNSConfig{}, true, true, true},
		{"duplicate_routes", []tunnel.Route{validRoute, validRoute}, tunnel.DNSConfig{}, true, false, true},
		{"too_many_routes", func() []tunnel.Route {
			out := make([]tunnel.Route, 129)
			for i := range out {
				out[i].Destination = netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}), 32)
			}
			return out
		}(), tunnel.DNSConfig{}, true, false, true},
		{"too_many_dns_groups", nil, tunnel.DNSConfig{Servers: make([]tunnel.DNSServer, 17)}, true, true, true},
		{"dns_index_over_127", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Index: 128, Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}}}}, true, true, true},
		{"dns_duplicate_index", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{
			{Index: 1, Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}},
			{Index: 1, Addresses: []netip.AddrPort{netip.MustParseAddrPort("8.8.8.8:53")}},
		}}, true, true, true},
		{"dns_no_addresses", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Index: 1}}}, true, true, true},
		{"dns_too_many_addresses", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: func() []netip.AddrPort {
			out := make([]netip.AddrPort, 9)
			for i := range out {
				out[i] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{1, 1, 1, byte(i + 1)}), 53)
			}
			return out
		}()}}}, true, true, true},
		{"dns_zero_port", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("1.1.1.1"), 0)}}}}, true, true, true},
		{"dns_loopback_address", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")}}}}, true, true, true},
		{"dns_duplicate_address", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53"), netip.MustParseAddrPort("1.1.1.1:53")}}}}, true, true, true},
		{"dns_bad_transport", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}, Transport: tunnel.DNSTransport("tcp")}}}, true, true, true},
		{"dns_bad_dnssec", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}, DNSSEC: tunnel.DNSSECMode("maybe")}}}, true, true, true},
		{"dns_sni_without_transport", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}, ServerName: "resolver.example"}}}, true, true, true},
		{"dns_sni_plain", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}, Transport: tunnel.DNSPlain, ServerName: "resolver.example"}}}, true, true, true},
		{"dns_invalid_domain", nil, tunnel.DNSConfig{Domain: "bad_domain"}, true, true, true},
		{"dns_domain_nul", nil, tunnel.DNSConfig{Domain: "example.test\x00evil"}, true, true, true},
		{"dns_domain_comma", nil, tunnel.DNSConfig{Domain: "example.test,x"}, true, true, true},
		{"dns_domain_space", nil, tunnel.DNSConfig{Domain: "example test"}, true, true, true},
		{"dns_domain_quote", nil, tunnel.DNSConfig{Domain: "\"example.test\""}, true, true, true},
		{"dns_search_too_many", nil, tunnel.DNSConfig{SearchDomains: func() []string {
			out := make([]string, 11)
			for i := range out {
				out[i] = "d" + string(rune('a'+i)) + ".example"
			}
			return out
		}()}, true, true, true},
		{"dns_search_duplicate", nil, tunnel.DNSConfig{SearchDomains: []string{"example.test", "EXAMPLE.test."}}, true, true, true},
		{"dns_resolve_too_many", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}, ResolveDomains: func() []string {
			out := make([]string, 11)
			for i := range out {
				out[i] = "d" + string(rune('a'+i)) + ".example"
			}
			return out
		}()}}}, true, true, true},
		{"dns_resolve_duplicate", nil, tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}, ResolveDomains: []string{"a.example", "A.example."}}}}, true, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "redirect_family_unavailable" {
				err := ValidateServerPushBudget(nil, tunnel.DNSConfig{}, true, false, true, false, 10*time.Second, 60*time.Second, 1500)
				if !errors.Is(err, ErrConfig) {
					t.Fatalf("redirect validation = %v, want ErrConfig", err)
				}
				return
			}
			_, _, err := ValidateServerPushOptions(tc.routes, tc.dns, tc.hasV4, tc.hasV6)
			if (err != nil) != tc.wantConfig || (err != nil && !errors.Is(err, ErrConfig)) {
				t.Fatalf("validation = %v, want ErrConfig", err)
			}
		})
	}
}

func TestServerPushContinuationRoundTripAndBounds(t *testing.T) {
	routes := make([]tunnel.Route, 0, 64)
	for i := 0; i < 64; i++ {
		if i%2 == 0 {
			routes = append(routes, tunnel.Route{
				Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 20, byte(i), 0}), 24),
				Gateway:     netip.MustParseAddr("10.49.0.1"),
				Metric:      uint32(i + 1), HasMetric: true,
			})
		} else {
			routes = append(routes, tunnel.Route{
				Destination: netip.PrefixFrom(netip.MustParseAddr("fd55::"), 48),
				// Replace below with distinct IPv6 destinations.
				Gateway: netip.MustParseAddr("fd00:49::1"), Metric: uint32(i + 1), HasMetric: true,
			})
		}
	}
	// Make every IPv6 destination unique and leave half of the metric-bearing
	// routes without an explicit gateway to exercise implicit normalization.
	for i := 1; i < len(routes); i += 2 {
		var raw [16]byte
		raw[0], raw[1], raw[7] = 0xfd, 0x55, byte(i)
		routes[i].Destination = netip.PrefixFrom(netip.AddrFrom16(raw), 64)
		if i%4 == 1 {
			routes[i].Gateway = netip.Addr{}
		}
	}
	routes, dns, err := ValidateServerPushOptions(routes, tunnel.DNSConfig{
		Domain: "example.test", SearchDomains: []string{"corp.example"},
		Servers: []tunnel.DNSServer{{Index: 2, Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:53")}, DNSSEC: tunnel.DNSSECRequired}},
	}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	wireRoutes, err := NormalizeServerPushRoutes(routes, netip.MustParseAddr("fd00:49::1"))
	if err != nil {
		t.Fatal(err)
	}
	assignment := testPushAssignment(routes, dns)
	reply, err := buildServerPushReplyForAssignment(assignment, testServerPushOptions(assignment), crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	parts, state := parseServerPushReply(t, reply)
	if len(parts) < 2 || len(parts) > maxServerPushParts {
		t.Fatalf("continuation part count = %d, want 2..%d", len(parts), maxServerPushParts)
	}
	for i, part := range parts {
		if len(part)+1 > maxServerPushMessageBytes {
			t.Fatalf("part %d length %d + NUL exceeds %d", i, len(part), maxServerPushMessageBytes)
		}
		if strings.Contains(part, "route-ipv6") && strings.Contains(part, "vpn_gateway") {
			t.Fatalf("continued IPv6 route emitted invalid vpn_gateway: %q", part)
		}
		if i == len(parts)-1 {
			if !strings.HasSuffix(part, ",push-continuation 1") || strings.Contains(part, "push-continuation 2") {
				t.Fatalf("final part marker incorrect: %q", part)
			}
		} else if !strings.HasSuffix(part, ",push-continuation 2") {
			t.Fatalf("intermediate part %d marker incorrect: %q", i, part)
		}
	}
	if !reflect.DeepEqual(state.Tunnel.Routes(), wireRoutes) || !reflect.DeepEqual(state.Tunnel.DNS(), dns) {
		t.Fatalf("continued push metadata mismatch")
	}

	// Single-message exact boundary including NUL terminator.
	base := "PUSH_REPLY,"
	exact := strings.Repeat("x", maxServerPushMessageBytes-1-len(base))
	out, err := encodeServerPushMessages([]string{exact})
	if err != nil || bytes.Count(out, []byte{0}) != 1 || strings.Contains(string(out), "push-continuation") {
		t.Fatalf("exact single-message boundary failed: err=%v parts=%d", err, bytes.Count(out, []byte{0}))
	}
	if _, err := encodeServerPushMessages([]string{exact + "y"}); !errors.Is(err, ErrNegotiation) {
		t.Fatalf("one-byte-over single option error = %v, want ErrNegotiation", err)
	}

	// Maximum 16 continuation parts and rejection on the 17th part.
	longOption := strings.Repeat("r", 900)
	options := make([]string, maxServerPushParts)
	for i := range options {
		options[i] = longOption
	}
	out, err = encodeServerPushMessages(options)
	if err != nil || bytes.Count(out, []byte{0}) != maxServerPushParts {
		t.Fatalf("max continuation boundary failed: err=%v parts=%d", err, bytes.Count(out, []byte{0}))
	}
	options = append(options, longOption)
	if _, err := encodeServerPushMessages(options); !errors.Is(err, ErrNegotiation) {
		t.Fatalf("17-part continuation error = %v, want ErrNegotiation", err)
	}
}
