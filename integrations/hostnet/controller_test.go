package hostnet

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type memoryJournal struct{ pending *Plan }

func (j *memoryJournal) Load() (*Plan, error) { return j.pending, nil }
func (j *memoryJournal) Save(plan Plan) error { j.pending = &plan; return nil }
func (j *memoryJournal) Delete() error        { j.pending = nil; return nil }

type simulatedHost struct {
	journal              *memoryJournal
	applied              []string
	steps                []string
	failApply, failClear bool
}

func (b *simulatedHost) Apply(ctx context.Context, plan Plan) error {
	if b.journal.pending == nil {
		return errors.New("missing intent")
	}
	b.steps = append(b.steps, "address", "route", "dns")
	b.applied = append(b.applied, "address", "route")
	if b.failApply {
		return errors.New("partial host failure")
	}
	b.applied = append(b.applied, "dns")
	return nil
}
func (b *simulatedHost) Clear(ctx context.Context, plan Plan) error {
	b.steps = append(b.steps, "clear_dns", "clear_route", "clear_address")
	if b.failClear {
		return errors.New("host cleanup failure")
	}
	b.applied = nil
	return nil
}

func samplePolicy() Policy {
	return Policy{Link: "testvpn", Table: 1050,
		AddressAllow: []netip.Prefix{netip.MustParsePrefix("10.8.0.0/24")},
		RouteAllow:   []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")},
		DNSServers:   []netip.Addr{netip.MustParseAddr("10.9.0.53")}, DNSDomains: []string{"corp.test"}}
}

func generation() client.TunnelGeneration {
	cfg := tunnel.Configuration{IPv4: netip.MustParsePrefix("10.8.0.9/24")}
	cfg = cfg.WithNetworkOptions([]tunnel.Route{{Destination: netip.MustParsePrefix("10.9.0.0/24")}},
		tunnel.DNSConfig{Servers: []tunnel.DNSServer{{Addresses: []netip.AddrPort{netip.MustParseAddrPort("10.9.0.53:53")},
			ResolveDomains: []string{"corp.test"}}}})
	return client.TunnelGeneration{Number: 1, Control: client.ControlInfo{Tunnel: cfg}}
}

func TestUnsupportedNetworkPolicyHasNoSideEffects(t *testing.T) {
	for _, option := range []string{"exclusion", "redirect-private", "redirect-gateway", "block-outside-dns"} {
		t.Run(option, func(t *testing.T) {
			vpn := generation()
			cfg := &vpn.Control.Tunnel
			switch option {
			case "exclusion":
				*cfg = cfg.WithExcludedRoutes([]tunnel.ExcludedRoute{{Destination: netip.MustParsePrefix("10.9.0.7/32")}})
			case "block-outside-dns":
				cfg.BlockOutsideDNS = true
			default:
				cfg.Redirect.Mode = tunnel.RedirectMode(option)
			}
			store := new(memoryJournal)
			backend := &simulatedHost{journal: store}
			c, err := New(samplePolicy(), backend, store)
			if err != nil {
				t.Fatal(err)
			}
			rollback, err := c.Configure(t.Context(), vpn)
			if !errors.Is(err, ErrPolicy) || rollback != nil || store.pending != nil || len(backend.steps) != 0 {
				t.Fatalf("unsupported policy reached host configuration: err=%v pending=%v steps=%v", err, store.pending, backend.steps)
			}
		})
	}
}

func TestPartialFailureAndRecovery(t *testing.T) {
	policy := samplePolicy()
	vpn := generation()
	store := new(memoryJournal)
	backend := &simulatedHost{journal: store, failApply: true, failClear: true}
	c, err := New(policy, backend, store)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := c.Configure(t.Context(), vpn)
	if rollback != nil || !errors.Is(err, ErrApply) || !errors.Is(err, ErrCleanup) || store.pending == nil {
		t.Fatalf("failed setup lost its journal: %v", err)
	}
	if _, err := c.Configure(t.Context(), vpn); !errors.Is(err, ErrPending) {
		t.Fatalf("pending recovery allowed reuse: %v", err)
	}
	if !slices.Equal(backend.steps, []string{"address", "route", "dns", "clear_dns", "clear_route", "clear_address"}) {
		t.Fatalf("steps = %v", backend.steps)
	}
	restarted, err := New(policy, backend, store)
	if err != nil {
		t.Fatal(err)
	}
	backend.failApply, backend.failClear = false, false
	if err := restarted.Recover(t.Context()); err != nil || store.pending != nil || len(backend.applied) != 0 {
		t.Fatalf("recovery failed: %v", err)
	}
	vpn.Control.Tunnel.IPv4 = netip.MustParsePrefix("192.0.2.1/24")
	if _, err := restarted.Configure(t.Context(), vpn); !errors.Is(err, ErrPolicy) || store.pending != nil {
		t.Fatalf("unauthorized plan reached backend: %v", err)
	}
	vpn = generation()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	rollback, err = restarted.Configure(ctx, vpn)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	rollback()
	rollback()
	if len(backend.applied) != 0 || restarted.CleanupError() != nil || store.pending != nil {
		t.Fatal("rollback did not clear its owned resources")
	}
}

type uncertainJournal struct {
	memoryJournal
	saveFails, deleteFails bool
}

type canceledApply struct {
	*simulatedHost
	stop func(context.Context)
}

func (b canceledApply) Apply(ctx context.Context, plan Plan) error {
	_ = b.simulatedHost.Apply(ctx, plan)
	b.stop(ctx)
	return ctx.Err()
}

func TestCanceledApplyPreservesRollbackOutcome(t *testing.T) {
	for _, tc := range []struct {
		name     string
		deadline bool
		failure  error
	}{
		{"clean_cancel", false, nil},
		{"clean_deadline", true, nil},
		{"clear_failed", false, ErrCleanup},
		{"journal_failed", true, ErrJournal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				stop := func(context.Context) { cancel() }
				cause := error(context.Canceled)
				if tc.deadline {
					var cancelDeadline context.CancelFunc
					ctx, cancelDeadline = context.WithTimeout(ctx, time.Millisecond)
					defer cancelDeadline()
					stop = func(ctx context.Context) { <-ctx.Done() }
					cause = context.DeadlineExceeded
				}
				journal := &uncertainJournal{deleteFails: tc.failure == ErrJournal}
				host := &simulatedHost{journal: &journal.memoryJournal, failClear: tc.failure == ErrCleanup}
				controller, err := New(samplePolicy(), canceledApply{host, stop}, journal)
				if err != nil {
					t.Fatal(err)
				}
				rollback, err := controller.Configure(ctx, generation())
				if rollback != nil || !errors.Is(err, cause) {
					t.Fatalf("lost Apply cancellation: %v", err)
				}
				if tc.failure == nil {
					if err != cause || controller.CleanupError() != nil || journal.pending != nil {
						t.Fatalf("successful rollback changed cancellation: %v", err)
					}
					return
				}
				if !errors.Is(err, tc.failure) || !errors.Is(controller.CleanupError(), tc.failure) ||
					(tc.failure == ErrCleanup && journal.pending == nil) ||
					!errors.As(err, new(setupCleanupError)) {
					t.Fatalf("lost independent rollback failure: %v", err)
				}
				if _, err := controller.Configure(t.Context(), generation()); !errors.Is(err, ErrPending) {
					t.Fatalf("unresolved lease allowed admission: %v", err)
				}
				host.failClear, journal.deleteFails = false, false
				if err := controller.Recover(t.Context()); err != nil || journal.pending != nil || controller.CleanupError() != nil {
					t.Fatalf("rollback recovery failed: %v", err)
				}
			})
		})
	}
}

func (j *uncertainJournal) Save(plan Plan) error {
	j.memoryJournal.Save(plan)
	if j.saveFails {
		return ErrJournal
	}
	return nil
}

func (j *uncertainJournal) Delete() error {
	j.memoryJournal.Delete()
	if j.deleteFails {
		return ErrJournal
	}
	return nil
}

func TestJournalDurabilityBlocksAdmission(t *testing.T) {
	for _, failSave := range []bool{false, true} {
		store := &uncertainJournal{saveFails: failSave, deleteFails: true}
		backend := &simulatedHost{journal: &store.memoryJournal}
		c, err := New(samplePolicy(), backend, store)
		if err != nil {
			t.Fatal(err)
		}
		rollback, err := c.Configure(t.Context(), generation())
		if failSave {
			if !errors.Is(err, ErrJournal) || rollback != nil || len(backend.steps) != 0 {
				t.Fatal("a failed journal save applied host resources")
			}
		} else {
			if err != nil || rollback == nil {
				t.Fatal(err)
			}
			rollback()
			rollback()
		}
		if !errors.Is(c.CleanupError(), ErrJournal) {
			t.Fatal("journal error was lost")
		}
		for range 2 {
			if _, err := c.Configure(t.Context(), generation()); !errors.Is(err, ErrPending) {
				t.Fatal("lease was admitted before journal durability was confirmed")
			}
			if err := c.Recover(t.Context()); !errors.Is(err, ErrJournal) || store.pending != nil {
				t.Fatal("a missing entry was treated as durable cleanup")
			}
		}
		if failSave && len(backend.steps) != 0 {
			t.Fatal("recovering an unapplied save touched host resources")
		}
		store.saveFails, store.deleteFails = false, false
		if err := c.Recover(t.Context()); err != nil {
			t.Fatal(err)
		}
		rollback, err = c.Configure(t.Context(), generation())
		if err != nil {
			t.Fatal(err)
		}
		rollback()
	}
}

func TestManagedPolicyRulesPeerGatewayAndEndpointExclusion(t *testing.T) {
	managedPolicy := func() Policy {
		return Policy{
			Link:              "testvpn",
			Table:             1050,
			AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24"), netip.MustParsePrefix("fd00:49::/64")},
			RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16"), netip.MustParsePrefix("fd00:50::/48")},
			ExcludeEndpoints:  []netip.Addr{netip.MustParseAddr("198.51.100.10"), netip.MustParseAddr("2001:db8::10")},
			ManagePolicyRules: true,
		}
	}

	t.Run("derives_minimal_dual_stack_gateway_peer_routes_and_rules", func(t *testing.T) {
		cfg := tunnel.Configuration{
			Topology:    tunnel.TopologySubnet,
			IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
			GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
			IPv6:        netip.MustParsePrefix("fd00:49::2/64"),
			IPv6Peer:    netip.MustParseAddr("fd00:49::1"),
			GatewayIPv6: netip.MustParseAddr("fd00:49::1"),
		}
		cfg = cfg.WithNetworkOptions([]tunnel.Route{
			{Destination: netip.MustParsePrefix("10.9.0.0/24")},
			{Destination: netip.MustParsePrefix("fd00:50::/48")},
		}, tunnel.DNSConfig{})

		plan, err := managedPolicy().plan(cfg)
		if err != nil {
			t.Fatalf("plan failed: %v", err)
		}
		wantRoutes := []netip.Prefix{
			netip.MustParsePrefix("10.49.0.1/32"),
			netip.MustParsePrefix("fd00:49::1/128"),
			netip.MustParsePrefix("10.9.0.0/24"),
			netip.MustParsePrefix("fd00:50::/48"),
		}
		if !slices.Equal(plan.Routes, wantRoutes) {
			t.Fatalf("Routes = %v, want %v", plan.Routes, wantRoutes)
		}
		wantRules := []PolicyRule{
			{Prefix: netip.MustParsePrefix("10.49.0.1/32"), Priority: 1050},
			{Prefix: netip.MustParsePrefix("fd00:49::1/128"), Priority: 1050},
			{Prefix: netip.MustParsePrefix("10.9.0.0/24"), Priority: 1050},
			{Prefix: netip.MustParsePrefix("fd00:50::/48"), Priority: 1050},
		}
		if !slices.Equal(plan.Rules, wantRules) {
			t.Fatalf("Rules = %v, want %v", plan.Rules, wantRules)
		}
	})

	t.Run("p2p_peer_route_works_without_pushed_routes", func(t *testing.T) {
		pol := managedPolicy()
		pol.RouteAllow = nil
		cfg := tunnel.Configuration{
			Topology: tunnel.TopologyP2P,
			IPv4:     netip.MustParsePrefix("10.49.0.2/32"),
			IPv4Peer: netip.MustParseAddr("10.49.0.1"),
		}
		plan, err := pol.plan(cfg)
		if err != nil {
			t.Fatalf("p2p plan failed: %v", err)
		}
		if !slices.Equal(plan.Routes, []netip.Prefix{netip.MustParsePrefix("10.49.0.1/32")}) ||
			!slices.Equal(plan.Rules, []PolicyRule{{Prefix: netip.MustParsePrefix("10.49.0.1/32"), Priority: 1050}}) {
			t.Fatalf("unexpected p2p plan: routes=%v rules=%v", plan.Routes, plan.Rules)
		}
	})

	t.Run("rejects_default_route_even_if_route_allow_broad", func(t *testing.T) {
		pol := managedPolicy()
		pol.RouteAllow = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}
		for _, def := range []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")} {
			cfg := tunnel.Configuration{
				IPv4: netip.MustParsePrefix("10.49.0.2/24"),
				IPv6: netip.MustParsePrefix("fd00:49::2/64"),
			}.WithNetworkOptions([]tunnel.Route{{Destination: def}}, tunnel.DNSConfig{})
			if _, err := pol.plan(cfg); !errors.Is(err, ErrPolicy) {
				t.Fatalf("default route %s should be rejected with ErrPolicy, got %v", def, err)
			}
		}
	})

	t.Run("rejects_pushed_route_capturing_physical_endpoint", func(t *testing.T) {
		pol := managedPolicy()
		pol.ExcludeEndpoints = []netip.Addr{netip.MustParseAddr("10.9.0.10")}
		cfg := tunnel.Configuration{
			IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
			GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		}.WithNetworkOptions([]tunnel.Route{{Destination: netip.MustParsePrefix("10.9.0.0/24")}}, tunnel.DNSConfig{})
		if _, err := pol.plan(cfg); !errors.Is(err, ErrPolicy) {
			t.Fatalf("route overlapping ExcludeEndpoints should fail with ErrPolicy, got %v", err)
		}
	})

	t.Run("rejects_route_capturing_generation_remote_addr", func(t *testing.T) {
		store := new(memoryJournal)
		backend := &simulatedHost{journal: store}
		c, err := New(managedPolicy(), backend, store)
		if err != nil {
			t.Fatal(err)
		}
		cfg := tunnel.Configuration{
			IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
			GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		}.WithNetworkOptions([]tunnel.Route{{Destination: netip.MustParsePrefix("10.9.0.0/24")}}, tunnel.DNSConfig{})
		gen := client.TunnelGeneration{
			Number:     1,
			Endpoint:   client.Endpoint{Host: "10.9.0.99", Port: 1194},
			RemoteAddr: netip.MustParseAddr("10.9.0.99"),
			Control:    client.ControlInfo{Tunnel: cfg},
		}
		if rb, err := c.Configure(t.Context(), gen); !errors.Is(err, ErrPolicy) || rb != nil || store.pending != nil {
			t.Fatalf("route capturing active RemoteAddr was not rejected: rb=%v err=%v pending=%v", rb != nil, err, store.pending)
		}
	})

	t.Run("rejects_unauthorized_gateway_and_pushed_route_inside_address_allow", func(t *testing.T) {
		pol := managedPolicy()
		pol.RouteAllow = nil
		// Unauthorized gateway outside AddressAllow/RouteAllow must fail.
		cfgBadGW := tunnel.Configuration{
			IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
			GatewayIPv4: netip.MustParseAddr("203.0.113.1"),
		}
		if _, err := pol.plan(cfgBadGW); !errors.Is(err, ErrPolicy) {
			t.Fatalf("unauthorized gateway should fail with ErrPolicy, got %v", err)
		}
		// Pushed route inside AddressAllow must still require explicit RouteAllow.
		cfgUnallowedPush := tunnel.Configuration{
			IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
			GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		}.WithNetworkOptions([]tunnel.Route{{Destination: netip.MustParsePrefix("10.49.0.55/32")}}, tunnel.DNSConfig{})
		if _, err := pol.plan(cfgUnallowedPush); !errors.Is(err, ErrPolicy) {
			t.Fatalf("pushed route without RouteAllow should fail with ErrPolicy, got %v", err)
		}
	})

	t.Run("rejects_invalid_rule_priority_and_unmanaged_rules", func(t *testing.T) {
		pol := managedPolicy()
		pol.RulePriority = 32766 // collides with Linux main table
		if _, err := New(pol, &simulatedHost{}, new(memoryJournal)); !errors.Is(err, ErrPolicy) {
			t.Fatalf("RulePriority=32766 should fail with ErrPolicy, got %v", err)
		}
		pol = managedPolicy()
		pol.ManagePolicyRules = false
		pol.RulePriority = 1050
		if _, err := New(pol, &simulatedHost{}, new(memoryJournal)); !errors.Is(err, ErrPolicy) {
			t.Fatalf("RulePriority without ManagePolicyRules should fail with ErrPolicy, got %v", err)
		}
		// Distinct tables 1050 and 11050 must map injectively without modulo collision.
		polA := managedPolicy()
		polA.Table = 1050
		polB := managedPolicy()
		polB.Table = 11050
		if polA.EffectiveRulePriority() == polB.EffectiveRulePriority() {
			t.Fatalf("tables 1050 and 11050 collided at priority %d", polA.EffectiveRulePriority())
		}
		if polA.EffectiveRulePriority() != 1050 || polB.EffectiveRulePriority() != 11050 {
			t.Fatalf("expected injective priorities 1050 and 11050, got %d and %d", polA.EffectiveRulePriority(), polB.EffectiveRulePriority())
		}
		// Table above 30000 without explicit RulePriority must fail closed.
		polHigh := managedPolicy()
		polHigh.Table = 40000
		if _, err := New(polHigh, &simulatedHost{}, new(memoryJournal)); !errors.Is(err, ErrPolicy) {
			t.Fatalf("Table=40000 without explicit RulePriority should fail with ErrPolicy, got %v", err)
		}
		polHigh.RulePriority = 25000
		if _, err := New(polHigh, &simulatedHost{}, new(memoryJournal)); err != nil {
			t.Fatalf("Table=40000 with explicit RulePriority=25000 failed: %v", err)
		}
	})

	t.Run("uses_generation_remote_addr_for_hostname_and_fails_closed_when_unresolved", func(t *testing.T) {
		pol := managedPolicy()
		pol.ExcludeEndpoints = nil
		store := new(memoryJournal)
		backend := &simulatedHost{journal: store}
		c, err := New(pol, backend, store)
		if err != nil {
			t.Fatal(err)
		}
		cfg := tunnel.Configuration{
			IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
			GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		}.WithNetworkOptions([]tunnel.Route{{Destination: netip.MustParsePrefix("10.9.0.0/24")}}, tunnel.DNSConfig{})

		// Active socket resolved hostname to 10.9.0.42 -> route 10.9.0.0/24 must be rejected.
		genCaptured := client.TunnelGeneration{
			Number:     1,
			Endpoint:   client.Endpoint{Host: "vpn.example.test", Port: 1194},
			RemoteAddr: netip.MustParseAddr("10.9.0.42"),
			Control:    client.ControlInfo{Tunnel: cfg},
		}
		if rb, err := c.Configure(t.Context(), genCaptured); !errors.Is(err, ErrPolicy) || rb != nil || store.pending != nil {
			t.Fatalf("route capturing active RemoteAddr was not rejected: rb=%v err=%v", rb != nil, err)
		}

		// Hostname endpoint with unknown RemoteAddr and no ExcludeEndpoints must fail closed when routes exist.
		genUnknown := client.TunnelGeneration{
			Number:   1,
			Endpoint: client.Endpoint{Host: "vpn.example.test", Port: 1194},
			Control:  client.ControlInfo{Tunnel: cfg},
		}
		if rb, err := c.Configure(t.Context(), genUnknown); !errors.Is(err, ErrPolicy) || rb != nil || store.pending != nil {
			t.Fatalf("unidentified hostname endpoint with routes was not rejected fail-closed: rb=%v err=%v", rb != nil, err)
		}

		// Hostname endpoint whose active RemoteAddr is outside tunnel routes succeeds cleanly.
		genSafe := client.TunnelGeneration{
			Number:     1,
			Endpoint:   client.Endpoint{Host: "vpn.example.test", Port: 1194},
			RemoteAddr: netip.MustParseAddr("198.51.100.77"),
			Control:    client.ControlInfo{Tunnel: cfg},
		}
		rb, err := c.Configure(t.Context(), genSafe)
		if err != nil || rb == nil {
			t.Fatalf("safe hostname generation with RemoteAddr failed: %v", err)
		}
		rb()
	})
}

type connectedRouteSimulatedHost struct {
	*simulatedHost
}

func (connectedRouteSimulatedHost) createsConnectedAddressRoutes() bool { return true }

func TestControllerRemoteAddrAndUnknownEndpointPolicy(t *testing.T) {
	basePolicy := func() Policy {
		return Policy{
			Link:              "testvpn",
			Table:             1050,
			AddressAllow:      []netip.Prefix{netip.MustParsePrefix("10.49.0.0/24")},
			RouteAllow:        []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")},
			ManagePolicyRules: true,
		}
	}
	cfgWithRoute := tunnel.Configuration{
		Topology:    tunnel.TopologySubnet,
		IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
	}.WithNetworkOptions([]tunnel.Route{{Destination: netip.MustParsePrefix("10.9.0.0/24")}}, tunnel.DNSConfig{})

	// 11 & 15: Unknown socket peer (invalid RemoteAddr) + managed route + no explicit
	// ExcludeEndpoints MUST fail closed with ErrPolicy, even when Endpoint.Host is a
	// literal IP outside tunnel routes (never silently replace RemoteAddr with Endpoint.Host).
	for _, tc := range []struct {
		name              string
		host              string
		managePolicyRules bool
	}{
		{"hostname_managed_rules", "vpn.example.test", true},
		{"literal_ipv4_outside_routes_managed_rules", "198.51.100.10", true},
		{"literal_ipv6_outside_routes_managed_rules", "2001:db8::10", true},
		{"literal_ipv4_without_policy_rules", "198.51.100.10", false},
	} {
		t.Run("unknown_endpoint_without_exclusions_fails_closed/"+tc.name, func(t *testing.T) {
			pol := basePolicy()
			pol.ManagePolicyRules = tc.managePolicyRules
			store := new(memoryJournal)
			backend := &simulatedHost{journal: store}
			c, err := New(pol, backend, store)
			if err != nil {
				t.Fatal(err)
			}
			gen := client.TunnelGeneration{
				Number:   1,
				Endpoint: client.Endpoint{Host: tc.host, Port: 443},
				Control:  client.ControlInfo{Tunnel: cfgWithRoute},
			}
			if rb, err := c.Configure(t.Context(), gen); !errors.Is(err, ErrPolicy) || rb != nil || store.pending != nil || len(backend.steps) != 0 {
				t.Fatalf("%s: Configure = (rb=%v, %v, pending=%v, steps=%v), want ErrPolicy with zero mutations",
					tc.name, rb != nil, err, store.pending != nil, backend.steps)
			}
		})
	}

	// Connected-subnet backend (Windows) must also fail closed when RemoteAddr is invalid
	// with a literal Endpoint.Host and no explicit ExcludeEndpoints, even without pushed routes.
	t.Run("unknown_endpoint_literal_ip_fails_closed_for_connected_subnet_backend", func(t *testing.T) {
		pol := basePolicy()
		pol.RouteAllow = nil
		store := new(memoryJournal)
		backend := connectedRouteSimulatedHost{&simulatedHost{journal: store}}
		c, err := New(pol, backend, store)
		if err != nil {
			t.Fatal(err)
		}
		gen := client.TunnelGeneration{
			Number:   1,
			Endpoint: client.Endpoint{Host: "198.51.100.10", Port: 443},
			Control: client.ControlInfo{Tunnel: tunnel.Configuration{
				Topology: tunnel.TopologySubnet,
				IPv4:     netip.MustParsePrefix("10.49.0.2/24"),
			}},
		}
		if rb, err := c.Configure(t.Context(), gen); !errors.Is(err, ErrPolicy) || rb != nil || store.pending != nil {
			t.Fatalf("connected-subnet unknown endpoint = (rb=%v, %v), want ErrPolicy", rb != nil, err)
		}
	})

	// 12 & 15: Unknown endpoint + explicitly configured ExcludeEndpoints follows documented
	// behavior (honors ExcludeEndpoints, and does NOT silently parse Endpoint.Host).
	t.Run("unknown_endpoint_with_explicit_exclude_endpoints", func(t *testing.T) {
		// Explicit proxy exclusion outside 10.9.0.0/24 allows configuration even if
		// opaque Endpoint.Host happens to be inside 10.9.0.0/24.
		pol := basePolicy()
		pol.ExcludeEndpoints = []netip.Addr{netip.MustParseAddr("203.0.113.55")}
		store := new(memoryJournal)
		backend := &simulatedHost{journal: store}
		c, err := New(pol, backend, store)
		if err != nil {
			t.Fatal(err)
		}
		gen := client.TunnelGeneration{
			Number:   1,
			Endpoint: client.Endpoint{Host: "10.9.0.99", Port: 443},
			Control:  client.ControlInfo{Tunnel: cfgWithRoute},
		}
		rb, err := c.Configure(t.Context(), gen)
		if err != nil || rb == nil {
			t.Fatalf("unknown endpoint with safe explicit ExcludeEndpoints failed: %v", err)
		}
		rb()

		// Explicit exclusion inside 10.9.0.0/24 is still rejected with ErrPolicy.
		polBlocked := basePolicy()
		polBlocked.ExcludeEndpoints = []netip.Addr{netip.MustParseAddr("10.9.0.55")}
		store2 := new(memoryJournal)
		c2, err := New(polBlocked, &simulatedHost{journal: store2}, store2)
		if err != nil {
			t.Fatal(err)
		}
		if rb2, err := c2.Configure(t.Context(), gen); !errors.Is(err, ErrPolicy) || rb2 != nil {
			t.Fatalf("route capturing explicit ExcludeEndpoints = (rb=%v, %v), want ErrPolicy", rb2 != nil, err)
		}
	})

	// 13: Route capturing the actual proxy socket peer (RemoteAddr) is rejected
	// even when Endpoint.Host is a literal IP outside the tunnel route.
	t.Run("route_capturing_actual_proxy_socket_peer_rejected", func(t *testing.T) {
		store := new(memoryJournal)
		backend := &simulatedHost{journal: store}
		c, err := New(basePolicy(), backend, store)
		if err != nil {
			t.Fatal(err)
		}
		gen := client.TunnelGeneration{
			Number:     1,
			Endpoint:   client.Endpoint{Host: "198.51.100.10", Port: 443},
			RemoteAddr: netip.MustParseAddr("10.9.0.55"),
			Control:    client.ControlInfo{Tunnel: cfgWithRoute},
		}
		if rb, err := c.Configure(t.Context(), gen); !errors.Is(err, ErrPolicy) || rb != nil || store.pending != nil {
			t.Fatalf("route capturing actual proxy RemoteAddr = (rb=%v, %v), want ErrPolicy", rb != nil, err)
		}
	})

	// 14: Route not capturing the actual socket peer (RemoteAddr) remains accepted
	// even when Endpoint.Host is inside the tunnel route (proxy outside route).
	t.Run("route_not_capturing_actual_proxy_socket_peer_accepted", func(t *testing.T) {
		store := new(memoryJournal)
		backend := &simulatedHost{journal: store}
		c, err := New(basePolicy(), backend, store)
		if err != nil {
			t.Fatal(err)
		}
		gen := client.TunnelGeneration{
			Number:     1,
			Endpoint:   client.Endpoint{Host: "10.9.0.99", Port: 443},
			RemoteAddr: netip.MustParseAddr("203.0.113.55"),
			Control:    client.ControlInfo{Tunnel: cfgWithRoute},
		}
		rb, err := c.Configure(t.Context(), gen)
		if err != nil || rb == nil {
			t.Fatalf("route not capturing actual proxy RemoteAddr failed: %v", err)
		}
		rb()
	})
}
