package tlscontrol

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestTunnelMetadataContinuation(t *testing.T) {
	p := pushState{allowed: []string{"AES-256-GCM"}}
	first := pushBase + ",ifconfig-ipv6 fd42::7/64,route 10.42.7.2 255.255.255.0 net_gateway default" +
		",route 10.42.0.5 255.255.0.0 vpn_gateway,redirect-private autolocal block-local,push-continuation 2"
	if done, err := p.add([]byte(first)); done || err != nil || len(p.Tunnel.ExcludedRoutes()) != 0 {
		t.Fatalf("first fragment: done=%v, err=%v", done, err)
	}
	last := "PUSH_REPLY,ifconfig 10.41.0.7 255.255.255.0,route-gateway 10.41.0.1,route-ipv6-gateway fd42::1" +
		",route-ipv6 fd43::3/48 fd42::4 9,route 192.0.2.8 default net_gateway 0" +
		",route-metric 31,block-outside-dns,push-continuation 1"
	if done, err := p.add([]byte(last)); !done || err != nil {
		t.Fatalf("last fragment: done=%v, err=%v", done, err)
	}
	cfg := p.Tunnel
	wantAddresses := []netip.Prefix{netip.MustParsePrefix("10.41.0.7/24"), netip.MustParsePrefix("fd42::7/64")}
	if !slices.Equal(cfg.Addresses(), wantAddresses) || cfg.IPv4 != wantAddresses[0] || cfg.IPv6 != wantAddresses[1] ||
		cfg.IPv6Peer.IsValid() || cfg.GatewayIPv4.String() != "10.41.0.1" || cfg.GatewayIPv6.String() != "fd42::1" ||
		!cfg.BlockOutsideDNS || cfg.Redirect != (tunnel.Redirect{Mode: tunnel.RedirectPrivate, AutoLocal: true, BlockLocal: true}) {
		t.Fatalf("unexpected configuration: %+v", cfg)
	}
	wantRoutes := []tunnel.Route{
		{Destination: netip.MustParsePrefix("10.42.0.0/16"), HasMetric: true, Metric: 31},
		{Destination: netip.MustParsePrefix("fd43::/48"), Gateway: netip.MustParseAddr("fd42::4"), HasMetric: true, Metric: 9},
	}
	wantExcluded := []tunnel.ExcludedRoute{
		{Destination: netip.MustParsePrefix("10.42.7.0/24"), HasMetric: true, Metric: 31},
		{Destination: netip.MustParsePrefix("192.0.2.8/32"), HasMetric: true},
	}
	if !slices.Equal(cfg.Routes(), wantRoutes) || !slices.Equal(cfg.ExcludedRoutes(), wantExcluded) {
		t.Fatalf("VPN routes %v, exclusions %v", cfg.Routes(), cfg.ExcludedRoutes())
	}
	cfg.ExcludedRoutes()[0] = tunnel.ExcludedRoute{}
	cfg.Addresses()[0] = netip.Prefix{}
	if !slices.Equal(cfg.ExcludedRoutes(), wantExcluded) || !slices.Equal(cfg.Addresses(), wantAddresses) {
		t.Fatal("adapter mutation changed authenticated snapshot")
	}
}

func TestTunnelMetadataConflicts(t *testing.T) {
	for _, options := range []string{
		"redirect-private,redirect-private",
		"redirect-private,redirect-gateway",
		"redirect-gateway def1,redirect-private",
		"redirect-gateway,redirect-gateway ipv6",
		"redirect-private local autolocal",
		"redirect-private ipv6 ipv6",
		"redirect-private !ipv4",
		"redirect-private unknown",
		"block-outside-dns,block-outside-dns",
		"block-outside-dns private-marker",
		"redirect-private bypass-dns,block-outside-dns",
		"block-outside-dns,redirect-gateway bypass-dns",
		"ifconfig 10.41.0.2 255.255.255.0,ifconfig 10.41.0.3 255.255.255.0",
		"ifconfig-ipv6 fd42::2/64 fd42::1,ifconfig-ipv6 fd42::3/64",
		"ifconfig-ipv6 fd42::2/64 10.41.0.1",
		"ifconfig-ipv6 fd42::2/64 fd42::2",
		"ifconfig-ipv6 ::ffff:192.0.2.2/120",
		"ifconfig-ipv6 fd42::2/64,tun-mtu 1279",
		"route-ipv6 fd42::/64 net_gateway",
		"route-ipv6-gateway 192.0.2.1",
		"route-gateway fd42::1",
		"route 0.0.0.0 0.0.0.0 net_gateway",
		"route 192.0.2.1 default net_gateway 4294967296",
		"route 192.0.2.1 default net_gateway,route 192.0.2.1",
		"route 192.0.2.1 255.255.255.0,route 192.0.2.4 255.255.255.0 net_gateway",
		"route 192.0.2.1 default net_gateway 1,route 192.0.2.1 default net_gateway 2",
	} {
		p := pushState{allowed: []string{"AES-256-GCM"}}
		first, last, continued := strings.Cut(options, ",")
		reply := pushBase + "," + first
		if continued {
			if done, err := p.add([]byte(reply + ",push-continuation 2")); done || err != nil {
				t.Fatalf("unexpected first fragment rejection for %q: %v", first, err)
			}
			reply = "PUSH_REPLY," + last + ",push-continuation 1"
		}
		if done, err := p.add([]byte(reply)); done || err != ErrNegotiation || len(p.Tunnel.ExcludedRoutes()) != 0 {
			t.Errorf("invalid metadata %q: done=%t err=%v", options, done, err)
		}
	}
}

func TestTunnelMetadataCombinedRouteLimit(t *testing.T) {
	var reply strings.Builder
	reply.WriteString(pushBase)
	for i := range 64 {
		fmt.Fprintf(&reply, ",route 10.2.0.%d,route 192.0.2.%d default net_gateway", i+1, i+1)
	}
	for _, extra := range []string{"", ",route-ipv6 fd42::/64", ",route 192.0.2.65 default net_gateway"} {
		p := pushState{allowed: []string{"AES-256-GCM"}}
		done, err := p.add([]byte(reply.String() + extra))
		if extra == "" {
			if !done || err != nil || len(p.Tunnel.Routes()) != 64 || len(p.Tunnel.ExcludedRoutes()) != 64 {
				t.Fatal("rejected 128 routes within the combined limit")
			}
		} else if done || err != ErrNegotiation {
			t.Errorf("accepted 129th route: %s", extra)
		}
	}
}

func TestTunnelMetadataPolicy(t *testing.T) {
	const reply = pushBase + ",route 192.0.2.3 default net_gateway,redirect-private,block-outside-dns"
	filter := addPullRule(t, tunnel.PushPolicy{}, tunnel.PushIgnore, "redirect-private")
	filter = addPullRule(t, filter, tunnel.PushIgnore, "route ")
	for _, tc := range []struct {
		policy            tunnel.PushPolicy
		routes, dns, fail bool
	}{
		{tunnel.PushPolicy{}, true, true, false},
		{filter, false, true, false},
		{tunnel.PushPolicy{RouteNoPull: true}, false, false, false},
		{tunnel.PushPolicy{Routes: tunnel.PushIgnore}, false, true, false},
		{tunnel.PushPolicy{DNS: tunnel.PushIgnore}, true, false, false},
		{tunnel.PushPolicy{DNS: tunnel.PushReject, RouteNoPull: true}, false, false, true},
		{tunnel.PushPolicy{Routes: tunnel.PushReject}, false, false, true},
	} {
		p := pushState{allowed: []string{"AES-256-GCM"}, policy: tc.policy}
		done, err := p.add([]byte(reply))
		if tc.fail {
			if done || err != ErrNegotiation {
				t.Error("policy rejection was bypassed")
			}
			continue
		}
		cfg := p.Tunnel
		if !done || err != nil || (len(cfg.ExcludedRoutes()) == 1) != tc.routes ||
			(cfg.Redirect.Mode == tunnel.RedirectPrivate) != tc.routes || cfg.BlockOutsideDNS != tc.dns {
			t.Errorf("wrong policy outcome: configuration=%+v err=%v", cfg, err)
		}
	}
}
