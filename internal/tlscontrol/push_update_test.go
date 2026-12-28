package tlscontrol

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func newUpdatePush(t testing.TB, policy tunnel.PushPolicy, extra string) *pushState {
	t.Helper()
	p := &pushState{allowed: []string{"AES-256-GCM"}, policy: policy}
	p.updates = newPushUpdates()
	if ok, err := p.add([]byte(pushBase + ",ifconfig 10.6.0.2 255.255.255.0,tun-mtu 1380" + extra)); !ok || err != nil {
		t.Fatalf("initial push = %v, %v", ok, err)
	}
	return p
}

func TestPushUpdateKeepsRoutingRestrictions(t *testing.T) {
	p := newUpdatePush(t, tunnel.PushPolicy{}, ",route 10.7.0.8 default net_gateway,redirect-private local,block-outside-dns")
	for _, change := range []string{"redirect-gateway", "-block-outside-dns", "inactive 10", "compress stub-v2",
		"route 10.1.1.1\\,-dns", "dhcp-option DNS 10.6.0.1\\,route 10.2.0.1"} {
		if err := p.updates.stage(p.Tunnel, []byte(change), p.policy); err != ErrNegotiation {
			t.Fatalf("accepted %s: %v", change, err)
		}
	}
	if err := p.updates.stage(p.Tunnel, []byte("dhcp-option DNS 10.6.0.3"), p.policy); err != nil {
		t.Fatal(err)
	}
	next := <-p.TunnelUpdates()
	if next.Redirect != p.Tunnel.Redirect || !next.BlockOutsideDNS || len(next.ExcludedRoutes()) != 1 || !slices.Equal(next.ExcludedRoutes(), p.Tunnel.ExcludedRoutes()) {
		t.Fatal("DNS update lost routing restrictions")
	}
	if err := p.updates.stage(p.Tunnel, []byte("-route"), p.policy); err != nil {
		t.Fatal(err)
	}
	if last := <-p.TunnelUpdates(); len(last.ExcludedRoutes()) != 0 || len(next.ExcludedRoutes()) != 1 || !last.BlockOutsideDNS {
		t.Fatal("route removal did not isolate snapshots")
	}
}

func TestPushUpdateReplacementAndRemoval(t *testing.T) {
	p := newUpdatePush(t, tunnel.PushPolicy{}, ",route 10.10.0.1,route 10.10.0.2,route-ipv6 fd05::/64,route-metric 9,route-gateway 10.6.0.1"+
		",dhcp-option DNS 10.6.0.3,dhcp-option DOMAIN-SEARCH fallback.test,dns server 1 address 10.6.0.4,dns search-domains modern.test")
	first := p.Tunnel
	if err := p.updates.stage(first, []byte("?route 10.22.0.1,route 10.22.0.2,-?dns,-route-gateway"), p.policy); err != nil {
		t.Fatal(err)
	}
	next := <-p.TunnelUpdates()
	routes, dns := next.Routes(), next.DNS()
	if next.MTU != first.MTU || next.IPv4 != first.IPv4 || next.GatewayIPv4.IsValid() ||
		len(routes) != 3 || routes[0].Destination.String() != "fd05::/64" ||
		routes[1].Destination.String() != "10.22.0.1/32" || routes[2].Destination.String() != "10.22.0.2/32" ||
		routes[1].Metric != 9 || dns.Servers[0].Addresses[0].String() != "10.6.0.3:53" || dns.SearchDomains[0] != "fallback.test" {
		t.Fatal("replacement failed to preserve independent routes, metrics or legacy DNS")
	}
	routes[0].Destination = netip.Prefix{}
	dns.Servers[0].Addresses[0] = netip.AddrPort{}
	if err := p.updates.stage(first, []byte("-route-ipv6,-route-metric,-dhcp-option"), p.policy); err != nil {
		t.Fatal(err)
	}
	last := <-p.TunnelUpdates()
	if len(last.Routes()) != 2 || last.Routes()[0].HasMetric || len(last.DNS().Servers) > 0 ||
		!next.Routes()[0].Destination.IsValid() || !next.DNS().Servers[0].Addresses[0].IsValid() ||
		first.DNS().SearchDomains[0] != "modern.test" || !first.GatewayIPv4.IsValid() ||
		first.Routes()[0].Destination.String() != "10.10.0.1/32" {
		t.Fatal("removal altered an earlier snapshot or exposed stale settings")
	}
}

func TestPushUpdatePolicyAndBounds(t *testing.T) {
	policy := addPullRule(t, tunnel.PushPolicy{}, tunnel.PushIgnore, "route 10.1.")
	policy = addPullRule(t, policy, tunnel.PushReject, "dns")
	p := newUpdatePush(t, policy, ",route 10.2.0.1")
	for _, bad := range []string{
		"", "route", "-route ", "-route 10.1.0.1", "-route,-route", "route 10.7.0.2,-route",
		"route 10.7.0.2,route 10.7.0.2", ",-route", "-route,", "??route 10.0.1.1", "?-route",
		"route 10.7.0.2,dhcp-option DNS malformed", "route 10.7.0.2,?dns server 1 address 10.6.0.3",
		"-?dns", "dhcp-option WINS 10.6.0.7", "route 10.6.0.2\n", "route-gateway vpn_gateway",
		"dhcp-option DNS 10.6.0.3,dhcp-option DNS 10.6.0.3", "route-metric 4294967296",
		"auth-token sensitive", "-auth-token-user", "?peer-id 1", "-cipher", "?key-derivation tls-ekm",
		"protocol-flags tls-ekm", "up cmd", "comp-lzo no", "ping 5", "tun-mtu 1300", "-ifconfig",
		"redirect-gateway def1", "-?block-ipv6", "push-continuation 2", "unknown value",
		"route " + strings.Repeat("x", 1025), strings.Repeat("route 10.1.0.2,", 1100) + "-route",
	} {
		prior := slices.Clone(p.updates.options)
		if err := p.updates.stage(p.Tunnel, []byte(bad), policy); err != ErrNegotiation ||
			len(p.TunnelUpdates()) != 0 || !slices.Equal(prior, p.updates.options) {
			t.Fatalf("invalid update changed state or wasn't rejected: %.40q", bad)
		}
	}
	if err := p.updates.stage(p.Tunnel, []byte("?route 10.1.0.1"), policy); err != nil || len(p.TunnelUpdates()) != 0 {
		t.Fatal("ignored update replaced existing routes")
	}
	for _, policy := range []tunnel.PushPolicy{{RouteNoPull: true}, {DNS: tunnel.PushIgnore, Routes: tunnel.PushIgnore}} {
		p := newUpdatePush(t, policy, "")
		if err := p.updates.stage(p.Tunnel, []byte("route 10.7.0.2,dns server 1 address 10.6.0.3"), policy); err != nil || len(p.TunnelUpdates()) != 0 {
			t.Fatal("suppressed route or DNS update escaped policy")
		}
	}
	for _, policy := range []tunnel.PushPolicy{{DNS: tunnel.PushReject, RouteNoPull: true}, {Routes: tunnel.PushReject}} {
		p := newUpdatePush(t, policy, "")
		if err := p.updates.stage(p.Tunnel, []byte("-route,-dns"), policy); err != ErrNegotiation {
			t.Fatal("class rejection bypassed by removal")
		}
	}
	for i := 0; i <= cap(p.TunnelUpdates()); i++ {
		err := p.updates.stage(p.Tunnel, []byte(fmt.Sprintf("route 10.7.0.%d", i+1)), policy)
		if i < cap(p.TunnelUpdates()) && err != nil || i == cap(p.TunnelUpdates()) && err != ErrNegotiation {
			t.Fatalf("queue admission %d: %v", i, err)
		}
	}
	// Both commands fit individually. The retained groups together exceed 16 KiB.
	padded := strings.Repeat(" ", 940)
	var old, replacement strings.Builder
	for i := range 9 {
		fmt.Fprintf(&old, ",route %s10.7.0.%d", padded, i+1)
		fmt.Fprintf(&replacement, ",dns server %d address %s10.6.0.3", i, padded)
	}
	p = newUpdatePush(t, tunnel.PushPolicy{}, old.String())
	if err := p.updates.stage(p.Tunnel, []byte(replacement.String()[1:]), p.policy); err != ErrNegotiation {
		t.Fatal("cumulative option bound bypassed")
	}
}

func TestPushUpdateControlAuthority(t *testing.T) {
	for _, tc := range []struct {
		enabled, retired bool
		want             error
		queued           int
	}{
		{false, false, ErrNegotiation, 0}, {true, true, nil, 0}, {true, false, ErrPeerStopped, 1},
	} {
		p := newUpdatePush(t, tunnel.PushPolicy{}, "")
		if !tc.enabled {
			p.updates = nil
		}
		link := Link{Info: p.Negotiation, reader: bufio.NewReader(strings.NewReader("PUSH_UPDATE,route 10.1.0.1\x00HALT\x00"))}
		if tc.retired {
			link.RetireControl()
		}
		if err := link.ReadUntilClosed(); err != tc.want || link.RetireControl() != tc.want || len(p.TunnelUpdates()) != tc.queued {
			t.Fatalf("control authority enabled %v retired %v: %v", tc.enabled, tc.retired, err)
		}
	}
	var wire bytes.Buffer
	if err := writeKeyMethodOptions(&wire, "tcp", "", []string{"AES-256-GCM"}, Credentials{}, Options{}, nil); err != nil || !bytes.Contains(wire.Bytes(), []byte("IV_PROTO=10\n")) {
		t.Fatal("default client advertised updates")
	}
}

func FuzzPushUpdate(f *testing.F) {
	for _, seed := range []string{"route 10.8.0.1,-dns", "?dns server 0 address 10.0.0.1", "-?route", "-cipher", "tun-mtu 1480", "route 10.7.0.1,dns server 1 transport DoT"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		p := newUpdatePush(t, tunnel.PushPolicy{}, ",route 10.6.0.3")
		err := p.updates.stage(p.Tunnel, b, p.policy)
		select {
		case update := <-p.TunnelUpdates():
			if err != nil || update.IPv4 != p.Tunnel.IPv4 || update.MTU != 1380 || update.BlockIPv6 || len(update.Routes()) > 128 {
				t.Fatal("update breached the tunnel contract")
			}
		default:
			if err != nil && err != ErrNegotiation {
				t.Fatal("unexpected error")
			}
		}
	})
}
