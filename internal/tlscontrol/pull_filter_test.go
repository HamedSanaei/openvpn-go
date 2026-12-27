package tlscontrol

import (
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func addPullRule(t testing.TB, policy tunnel.PushPolicy, action tunnel.PushAction, prefix string) tunnel.PushPolicy {
	t.Helper()
	p, err := policy.WithPullFilter(action, prefix)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPullFilterPrecedence(t *testing.T) {
	const options = ",route 10.42.1.2,route 10.43.1.2,route-gateway 10.49.0.1,route-ipv6 fd55::/64"
	for _, tc := range []struct {
		name           string
		first          tunnel.PushAction
		prefix         string
		second, class  tunnel.PushAction
		noPull, reject bool
		routes         string
		gateway        bool
	}{
		{"allow-specific", tunnel.PushAccept, "route 10.42.", tunnel.PushIgnore, tunnel.PushAccept, false, false, "10.42.1.2/32", false},
		{"ignore-specific", tunnel.PushIgnore, "route 10.42.", tunnel.PushAccept, tunnel.PushAccept, false, false, "10.43.1.2/32,fd55::/64", true},
		{"literal-space", tunnel.PushIgnore, "route ", tunnel.PushAccept, tunnel.PushAccept, false, false, "fd55::/64", true},
		{"case-sensitive", tunnel.PushReject, "Route", tunnel.PushAccept, tunnel.PushAccept, false, false, "10.42.1.2/32,10.43.1.2/32,fd55::/64", true},
		{"first-accept", tunnel.PushAccept, "route", tunnel.PushReject, tunnel.PushAccept, false, false, "10.42.1.2/32,10.43.1.2/32,fd55::/64", true},
		{"first-ignore", tunnel.PushIgnore, "route", tunnel.PushReject, tunnel.PushAccept, false, false, "", false},
		{"first-reject", tunnel.PushReject, "route 10.", tunnel.PushIgnore, tunnel.PushAccept, false, true, "", false},
		{"class-ignore", tunnel.PushAccept, "route", tunnel.PushAccept, tunnel.PushIgnore, false, false, "", false},
		{"class-reject", tunnel.PushIgnore, "route", tunnel.PushAccept, tunnel.PushReject, false, true, "", false},
		{"reject-over-ignore", tunnel.PushReject, "route", tunnel.PushAccept, tunnel.PushIgnore, false, true, "", false},
		{"reject-over-nopull", tunnel.PushReject, "route", tunnel.PushAccept, tunnel.PushAccept, true, true, "", false},
		{"nopull-over-accept", tunnel.PushAccept, "route", tunnel.PushAccept, tunnel.PushAccept, true, false, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := tunnel.PushPolicy{Routes: tc.class, RouteNoPull: tc.noPull}
			policy = addPullRule(t, policy, tc.first, tc.prefix)
			policy = addPullRule(t, policy, tc.second, "route")
			p := pushState{allowed: []string{"AES-256-GCM"}, policy: policy}
			done, err := p.add([]byte(pushBase + options))
			if tc.reject {
				if done || err != ErrNegotiation {
					t.Fatalf("expected rejection, got %t, %v", done, err)
				}
				return
			}
			var routes []string
			for _, route := range p.Tunnel.Routes() {
				routes = append(routes, route.Destination.String())
			}
			if err != nil || !done || strings.Join(routes, ",") != tc.routes || p.Tunnel.GatewayIPv4.IsValid() != tc.gateway {
				t.Fatalf("routes=%v gateway=%v done=%t err=%v", routes, p.Tunnel.GatewayIPv4, done, err)
			}
		})
	}
}

func TestPullFilterContinuation(t *testing.T) {
	policy := addPullRule(t, tunnel.PushPolicy{}, tunnel.PushIgnore, "route 10.")
	policy = addPullRule(t, policy, tunnel.PushIgnore, "dhcp-option DNS ")
	policy = addPullRule(t, policy, tunnel.PushReject, "dns server 5")
	policy = addPullRule(t, policy, tunnel.PushIgnore, "ping ")
	for _, reject := range []bool{false, true} {
		p := pushState{allowed: []string{"AES-256-GCM"}, policy: policy}
		first := pushBase + ",route 10.42.1.2,route 192.0.2.1,ping 10,dhcp-option DNS 10.49.0.53,push-continuation 2"
		if done, err := p.add([]byte(first)); err != nil || done || len(p.Tunnel.Routes()) != 0 {
			t.Fatalf("incomplete reply: %t, %v", done, err)
		}
		server := "dns server 2 address 10.49.0.54"
		if reject {
			server = "dns server 5 address sensitive-marker"
		}
		last := "PUSH_REPLY,route 10.43.1.2,ping-restart 30," + server + ",push-continuation 1"
		done, err := p.add([]byte(last))
		if reject {
			if done || err != ErrNegotiation || len(p.Tunnel.Routes()) != 0 {
				t.Fatalf("late filter rejection: %t, %v", done, err)
			}
			continue
		}
		routes, servers := p.Tunnel.Routes(), p.Tunnel.DNS().Servers
		if err != nil || !done || len(routes) != 1 || routes[0].Destination.String() != "192.0.2.1/32" ||
			len(servers) != 1 || servers[0].Index != 2 || p.PingInterval != 0 || p.PingTimeout != 30*time.Second {
			t.Fatalf("filtered continuation: routes=%v servers=%v err=%v", routes, servers, err)
		}
	}
}

func TestRouteNoPull(t *testing.T) {
	policy := addPullRule(t, tunnel.PushPolicy{RouteNoPull: true}, tunnel.PushAccept, "dns")
	p := pushState{allowed: []string{"AES-256-GCM"}, policy: policy}
	reply := pushBase + ",topology subnet,ifconfig 10.49.0.2 255.255.255.0,ifconfig-ipv6 fd49::2/64 fd49::1,tun-mtu 1380,block-ipv6" +
		",route 10.42.1.2,route-ipv6 fd55::/48,route-gateway 10.49.0.1,route-ipv6-gateway fd49::1,route-metric 17,redirect-gateway def1" +
		",dhcp-option DNS 10.49.0.53,dhcp-option DOMAIN corp.example,dns server 2 address 10.49.0.54,dns search-domains corp.example,block-outside-dns"
	if done, err := p.add([]byte(reply)); !done || err != nil {
		t.Fatalf("route-nopull failed: %t, %v", done, err)
	}
	cfg, dns := p.Tunnel, p.Tunnel.DNS()
	if !cfg.IPv4.IsValid() || !cfg.IPv6.IsValid() || !cfg.BlockIPv6 || cfg.MTU != 1380 ||
		cfg.GatewayIPv4.IsValid() || cfg.GatewayIPv6.IsValid() || len(cfg.Routes()) != 0 || p.haveRouteMetric ||
		cfg.Redirect.Mode != "" || cfg.BlockOutsideDNS || len(cfg.ExcludedRoutes()) != 0 ||
		len(dns.Servers) != 0 || len(dns.SearchDomains) != 0 || dns.Domain != "" {
		t.Fatal("route-nopull changed address policy or published route/DNS data")
	}
}

func TestPullFilterNegotiationGuards(t *testing.T) {
	for _, mode := range []Framing{Stub, StubV2} {
		p := pushState{allowed: []string{"AES-256-GCM"}, framing: mode,
			policy: addPullRule(t, tunnel.PushPolicy{}, tunnel.PushIgnore, "compress ")}
		if done, err := p.add([]byte(pushBase + ",compress " + string(mode))); done || err != ErrNegotiation {
			t.Errorf("ignored matching framing %s: %t, %v", mode, done, err)
		}
	}
	for _, option := range []string{
		"peer-id 5", "key-derivation tls-ekm", "cipher AES-256-GCM", "protocol-flags cc-exit",
		"auth-token synthetic", "auth-token-user YQ==", "comp-lzo no", "compress lz4", "block-ipv6",
		"push-continuation 2", "up synthetic", "unknown synthetic",
		"ping invalid", "socket-flags unsupported", "sndbuf -1",
		"route " + strings.Repeat("x", 1025), "dhcp-option DNS x\r", "tun-mtu \xff",
	} {
		prefix, _, _ := strings.Cut(option, " ")
		p := pushState{allowed: []string{"AES-256-GCM"}, allowExit: true, framing: LZOStub,
			policy: addPullRule(t, tunnel.PushPolicy{}, tunnel.PushIgnore, prefix)}
		reply := pushBase
		if !strings.Contains(reply, ","+option) {
			reply += "," + option
		}
		if done, err := p.add([]byte(reply)); done || err != ErrNegotiation {
			t.Errorf("ignore %s bypassed negotiation: %t, %v", prefix, done, err)
		}
	}
	for _, option := range []string{"cipher AES-128-CBC", "peer-id 1", "protocol-flags unsupported", "route malformed", "compress lz4"} {
		policy := addPullRule(t, tunnel.PushPolicy{}, tunnel.PushAccept, option)
		p := pushState{allowed: []string{"AES-256-GCM"}, policy: policy}
		if done, err := p.add([]byte(pushBase + "," + option)); done || err != ErrNegotiation {
			t.Errorf("accept %q bypassed validation", option)
		}
	}
}
