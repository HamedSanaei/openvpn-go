package server

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type closeCountingPacketConn struct {
	net.PacketConn
	closes atomic.Int32
}

func (c *closeCountingPacketConn) Close() error {
	c.closes.Add(1)
	return c.PacketConn.Close()
}

func TestServerPushConfigValidationBeforeTransportOwnership(t *testing.T) {
	pki := testPKI(t)
	valid := testServerConfig(t, pki)
	valid.DNS = tunnel.DNSConfig{SearchDomains: []string{"corp.example"}}
	valid.Routes = []tunnel.Route{{Destination: netip.MustParsePrefix("10.20.0.0/16")}}
	invalid := []struct {
		name string
		edit func(*Config)
	}{
		{"noncanonical_route", func(c *Config) {
			c.Routes = []tunnel.Route{{Destination: netip.MustParsePrefix("10.20.0.1/16")}}
		}},
		{"duplicate_route", func(c *Config) {
			c.Routes = []tunnel.Route{
				{Destination: netip.MustParsePrefix("10.20.0.0/16")},
				{Destination: netip.MustParsePrefix("10.20.0.0/16")},
			}
		}},
		{"route_for_disabled_family", func(c *Config) {
			c.GatewayIPv6 = netip.Prefix{}
			c.Routes = []tunnel.Route{{Destination: netip.MustParsePrefix("fd55::/48")}}
		}},
		{"ipv4_route_metric_over_int32", func(c *Config) {
			c.Routes = []tunnel.Route{{
				Destination: netip.MustParsePrefix("10.20.0.0/16"),
				Metric:      math.MaxInt32 + 1, HasMetric: true,
			}}
		}},
		{"ipv6_route_metric_over_int32", func(c *Config) {
			c.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
			c.Routes = []tunnel.Route{{
				Destination: netip.MustParsePrefix("fd55::/48"),
				Metric:      math.MaxUint32, HasMetric: true,
			}}
		}},
		{"redirect_without_family", func(c *Config) { c.RedirectIPv4 = false; c.RedirectIPv6 = true }},
		{"invalid_dns_domain", func(c *Config) { c.DNS = tunnel.DNSConfig{Domain: "bad_domain"} }},
		{"invalid_dns_address", func(c *Config) {
			c.DNS = tunnel.DNSConfig{Servers: []tunnel.DNSServer{{
				Addresses: []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:53")},
			}}}
		}},
		{"dns_injection", func(c *Config) { c.DNS = tunnel.DNSConfig{SearchDomains: []string{"example.test\x00evil"}} }},
		{"oversized_push_budget", func(c *Config) {
			servers := make([]tunnel.DNSServer, 16)
			longDomain := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
				strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
			for i := range servers {
				servers[i].Index = uint8(i)
				servers[i].Addresses = []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:853")}
				servers[i].Transport = tunnel.DNSDoT
				for j := 0; j < 10; j++ {
					suffix := string(rune('a' + j))
					servers[i].ResolveDomains = append(servers[i].ResolveDomains, longDomain[:250]+suffix)
				}
			}
			c.DNS = tunnel.DNSConfig{Servers: servers}
		}},
	}
	for _, tc := range invalid {
		t.Run("tcp/"+tc.name, func(t *testing.T) {
			cfg := valid
			tc.edit(&cfg)
			listener := newCountedListener(t)
			if _, err := NewTCP(cfg, listener); !errors.Is(err, ErrConfig) {
				t.Fatalf("NewTCP error = %v, want ErrConfig", err)
			}
			if listener.closes.Load() != 0 {
				t.Fatal("constructor validation failure closed caller listener")
			}
		})
		t.Run("udp/"+tc.name, func(t *testing.T) {
			cfg := valid
			tc.edit(&cfg)
			raw, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			socket := &closeCountingPacketConn{PacketConn: raw}
			t.Cleanup(func() { _ = raw.Close() })
			if _, err := NewUDP(cfg, socket); !errors.Is(err, ErrConfig) {
				t.Fatalf("NewUDP error = %v, want ErrConfig", err)
			}
			if socket.closes.Load() != 0 {
				t.Fatal("constructor validation failure closed caller socket")
			}
		})
	}
}

func TestServerPushConfigSnapshotAndTypedMetadataRoundTrip(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.MaxSessions = 2
	cfg.Routes = []tunnel.Route{
		{Destination: netip.MustParsePrefix("10.20.0.0/16"), Metric: 11, HasMetric: true},
		{Destination: netip.MustParsePrefix("10.21.0.0/16"), Metric: 0, HasMetric: true},
		{Destination: netip.MustParsePrefix("10.22.0.0/16"), Metric: math.MaxInt32, HasMetric: true},
		{Destination: netip.MustParsePrefix("192.0.2.0/24"), Gateway: netip.MustParseAddr("10.49.0.1")},
		{Destination: netip.MustParsePrefix("0.0.0.0/0")},
		{Destination: netip.MustParsePrefix("fd55::/48"), Gateway: netip.MustParseAddr("fd00:49::1"), Metric: 9, HasMetric: true},
		{Destination: netip.MustParsePrefix("fd56::/48"), Metric: 13, HasMetric: true},
		{Destination: netip.MustParsePrefix("fd57::/48")},
		{Destination: netip.MustParsePrefix("::/0")},
	}
	cfg.DNS = tunnel.DNSConfig{
		Domain:        "Example.NET.",
		SearchDomains: []string{"Corp.Example."},
		Servers: []tunnel.DNSServer{{
			Addresses: []netip.AddrPort{
				netip.MustParseAddrPort("1.1.1.1:53"),
				netip.MustParseAddrPort("[2606:4700:4700::1111]:53"),
			},
		}},
	}
	cfg.RedirectIPv4 = true
	cfg.RedirectIPv6 = true
	wantRoutes, err := tlscontrol.NormalizeServerPushRoutes(cfg.Routes, cfg.GatewayIPv6.Addr())
	if err != nil {
		t.Fatal(err)
	}
	if wantRoutes[6].Gateway != netip.MustParseAddr("fd00:49::1") {
		t.Fatalf("implicit IPv6 metric route not normalized: %+v", wantRoutes[6])
	}
	wantDNS := cfg.DNS.Clone()
	wantDNS.Domain = "example.net"
	wantDNS.SearchDomains = []string{"corp.example"}

	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	// Caller mutation after construction must not alter the server snapshot.
	cfg.Routes[0].Destination = netip.MustParsePrefix("198.51.100.0/24")
	cfg.DNS.Domain = "mutated.example"
	cfg.DNS.SearchDomains[0] = "mutated.example"
	cfg.DNS.Servers[0].Addresses[0] = netip.MustParseAddrPort("8.8.8.8:53")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	first := startRunningClient(t, testClientConfig(pki, "tcp", port))
	if got := first.info.Tunnel.Routes(); !reflect.DeepEqual(got, wantRoutes) {
		t.Fatalf("first client routes = %+v, want %+v", got, wantRoutes)
	}
	if got := first.info.Tunnel.DNS(); !reflect.DeepEqual(got, wantDNS) {
		t.Fatalf("first client DNS = %+v, want %+v", got, wantDNS)
	}
	// Mutating a returned snapshot must not affect the server or next client.
	mutated := first.info.Tunnel.Routes()
	mutated[0].Destination = netip.MustParsePrefix("203.0.113.0/24")
	first.stop()

	second := startRunningClient(t, testClientConfig(pki, "tcp", port))
	if got := second.info.Tunnel.Routes(); !reflect.DeepEqual(got, wantRoutes) {
		t.Fatalf("second client routes = %+v, want %+v", got, wantRoutes)
	}
	if got := second.info.Tunnel.DNS(); !reflect.DeepEqual(got, wantDNS) {
		t.Fatalf("second client DNS = %+v, want %+v", got, wantDNS)
	}
	checkBidirectional(t, second, serverApp, "typed-push")

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestServerPushContinuationThroughGoClient(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	var routes []tunnel.Route
	for i := 0; i < 48; i++ {
		routes = append(routes, tunnel.Route{
			Destination: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 20, byte(i), 0}), 24),
			Gateway:     netip.MustParseAddr("10.49.0.1"),
		})
	}
	for i := 0; i < 24; i++ {
		var raw [16]byte
		raw[0], raw[1], raw[7] = 0xfd, 0x55, byte(i+1)
		route := tunnel.Route{
			Destination: netip.PrefixFrom(netip.AddrFrom16(raw), 64),
			Metric:      uint32(i + 1), HasMetric: true,
		}
		if i%2 == 0 {
			route.Gateway = netip.MustParseAddr("fd00:49::1")
		}
		routes = append(routes, route)
	}
	cfg.Routes = routes
	cfg.DNS = tunnel.DNSConfig{
		Domain:        "example.test",
		SearchDomains: []string{"corp.example"},
		Servers: []tunnel.DNSServer{{
			Index:          2,
			Addresses:      []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:853")},
			Transport:      tunnel.DNSDoT,
			DNSSEC:         tunnel.DNSSECRequired,
			ServerName:     "dot.example",
			ResolveDomains: []string{"corp.example"},
		}},
	}
	validatedRoutes, normalizedDNS, err := tlscontrol.ValidateServerPushOptions(
		cfg.Routes, cfg.DNS, cfg.Gateway.IsValid(), cfg.GatewayIPv6.IsValid(),
	)
	if err != nil {
		t.Fatal(err)
	}
	normalizedRoutes, err := tlscontrol.NormalizeServerPushRoutes(validatedRoutes, cfg.GatewayIPv6.Addr())
	if err != nil {
		t.Fatal(err)
	}
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	rc := startRunningClient(t, testClientConfig(pki, "tcp", port))
	if got := rc.info.Tunnel.Routes(); !reflect.DeepEqual(got, normalizedRoutes) {
		t.Fatalf("continued route count = %d, want %d", len(got), len(normalizedRoutes))
	}
	if got := rc.info.Tunnel.DNS(); !reflect.DeepEqual(got, normalizedDNS) {
		t.Fatalf("continued DNS = %+v, want %+v", got, normalizedDNS)
	}
	checkBidirectional(t, rc, serverApp, "continued-push")

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestServerPushDuplicateRequestReplaysIdenticalSequence(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.Routes = []tunnel.Route{{Destination: netip.MustParsePrefix("10.20.0.0/16"), Metric: 3, HasMetric: true}}
	cfg.DNS = tunnel.DNSConfig{Domain: "example.test", SearchDomains: []string{"corp.example"}}
	srv, port, device, _ := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	raw := dialRawClient(t, "tcp", port, pki)
	t.Cleanup(raw.close)
	raw.sendKeyMethodWithCredentials(t, "tcp", "", "")
	if _, err := raw.tls.Write([]byte("PUSH_REQUEST\x00")); err != nil {
		t.Fatal(err)
	}
	_ = raw.tls.SetReadDeadline(time.Now().Add(3 * time.Second))
	first, err := raw.reader.ReadSlice(0)
	_ = raw.tls.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(first, []byte("route 10.20.0.0 255.255.0.0 vpn_gateway 3")) ||
		!bytes.Contains(first, []byte("dhcp-option DOMAIN example.test")) {
		t.Fatalf("first PUSH_REPLY missing configured directives: %q", first)
	}
	for i := 0; i < 2; i++ {
		if _, err := raw.tls.Write([]byte("PUSH_REQUEST\x00")); err != nil {
			t.Fatal(err)
		}
		_ = raw.tls.SetReadDeadline(time.Now().Add(3 * time.Second))
		again, err := raw.reader.ReadSlice(0)
		_ = raw.tls.SetReadDeadline(time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(first, again) {
			t.Fatalf("duplicate PUSH_REPLY differs:\nfirst=%q\nagain=%q", first, again)
		}
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestServerPushAuthRejectionSendsNoConfigurationAndFailedPushReleases(t *testing.T) {
	pki := testPKI(t)
	for _, tc := range []struct {
		name   string
		auth   AuthMode
		deny   bool
		abort  bool
		expect string
	}{
		{name: "policy_denial", auth: CertificateAndPassword, deny: true},
		{name: "aborted_push_exchange", auth: CertificateOnly, abort: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.AuthMode = tc.auth
			cfg.Routes = []tunnel.Route{{Destination: netip.MustParsePrefix("10.20.0.0/16")}}
			cfg.DNS = tunnel.DNSConfig{SearchDomains: []string{"corp.example"}}
			if tc.deny {
				cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
					if string(req.Password) != "good" {
						return "", errors.New("denied")
					}
					return "user:" + req.Username, nil
				}
			}
			srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			raw := dialRawClient(t, "tcp", port, pki)
			if tc.deny {
				t.Cleanup(raw.close)
				raw.sendKeyMethodWithCredentials(t, "tcp", "alice", "wrong")
				_ = raw.tls.SetReadDeadline(time.Now().Add(3 * time.Second))
				message, err := raw.reader.ReadSlice(0)
				_ = raw.tls.SetReadDeadline(time.Time{})
				if err != nil {
					t.Fatal(err)
				}
				if string(bytes.TrimSuffix(message, []byte{0})) != "AUTH_FAILED" {
					t.Fatalf("denied push exchange received %q, want AUTH_FAILED", message)
				}
				raw.close()
			} else {
				raw.sendKeyMethodWithCredentials(t, "tcp", "", "")
				raw.close()
			}
			waitForTestCondition(t, 3*time.Second, "failed push reservation release", func() bool {
				srv.sessionsMu.RLock()
				defer srv.sessionsMu.RUnlock()
				return srv.reservedCount == 0 && len(srv.sessions) == 0 && srv.pool.InUse() == 0 && srv.peerIDs.InUse() == 0
			})
			if tc.deny {
				// The server remains healthy after a denied push exchange.
				fresh := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "good", true))
				checkBidirectional(t, fresh, serverApp, "fresh-after-denied-push")
				fresh.stop()
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
		})
	}
}

func TestServerPushRekeyPreservesNegotiatedConfiguration(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.RekeyInterval = 200 * time.Millisecond
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.Routes = []tunnel.Route{
		{Destination: netip.MustParsePrefix("10.20.0.0/16"), Metric: 4, HasMetric: true},
		{Destination: netip.MustParsePrefix("fd55::/48"), Metric: 6, HasMetric: true},
	}
	cfg.DNS = tunnel.DNSConfig{
		Domain: "example.test",
		Servers: []tunnel.DNSServer{{
			Index:     1,
			Addresses: []netip.AddrPort{netip.MustParseAddrPort("1.1.1.1:853")},
			Transport: tunnel.DNSDoT,
		}},
	}
	cfg.RedirectIPv4 = true
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	rekeyed := make(chan uint64, 1)
	srv.rekeyDone = func(sessionID uint64, keyID uint8) {
		select {
		case rekeyed <- sessionID:
		default:
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	rc := startRunningClient(t, testClientConfig(pki, "tcp", port))
	wantRoutes := rc.info.Tunnel.Routes()
	if len(wantRoutes) != 2 || wantRoutes[1].Gateway != netip.MustParseAddr("fd00:49::1") ||
		wantRoutes[1].Metric != 6 || !wantRoutes[1].HasMetric {
		t.Fatalf("implicit IPv6 metric route metadata = %+v", wantRoutes)
	}
	wantDNS := rc.info.Tunnel.DNS()
	select {
	case <-rekeyed:
	case <-time.After(3 * time.Second):
		t.Fatal("server did not complete rekey")
	}
	if got := rc.info.Tunnel.Routes(); !reflect.DeepEqual(got, wantRoutes) ||
		!reflect.DeepEqual(rc.info.Tunnel.DNS(), wantDNS) {
		t.Fatalf("client negotiated configuration changed across rekey: routes=%+v dns=%+v", got, rc.info.Tunnel.DNS())
	}
	srv.sessionsMu.RLock()
	active := srv.sessions
	var sess *serverSession
	for _, candidate := range active {
		if candidate.peerID == rc.info.PeerID {
			sess = candidate
			break
		}
	}
	var serverRoutes []tunnel.Route
	var serverDNS tunnel.DNSConfig
	if sess != nil {
		serverRoutes = sess.info.Tunnel.Routes()
		serverDNS = sess.info.Tunnel.DNS()
	}
	srv.sessionsMu.RUnlock()
	if sess == nil || !reflect.DeepEqual(serverRoutes, wantRoutes) || !reflect.DeepEqual(serverDNS, wantDNS) {
		t.Fatalf("server session configuration changed across rekey")
	}
	checkBidirectional(t, rc, serverApp, "after-push-rekey")
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}
