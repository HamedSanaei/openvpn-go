package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type lookupFunc func(context.Context, string, string) ([]netip.Addr, error)

func (f lookupFunc) LookupNetIP(ctx context.Context, network, name string) ([]netip.Addr, error) {
	return f(ctx, network, name)
}

func TestResolveFailureClassification(t *testing.T) {
	wait := lookupFunc(func(ctx context.Context, _, _ string) ([]netip.Addr, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})
	for _, tc := range []struct {
		name   string
		budget time.Duration
		lookup lookupFunc
		parent bool
		code   ErrorCode
	}{
		{"resolver_timeout", 0, func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{IsTimeout: true, Name: "private.test", Err: "private timeout"}
		}, false, CodeTimeout},
		{"resolver_budget", 10 * time.Millisecond, wait, false, CodeTimeout},
		{"dial_deadline", 0, wait, false, CodeTimeout},
		{"parent_cancel", 100 * time.Millisecond, wait, true, CodeCanceled},
		{"name_not_found", 0, func(context.Context, string, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{IsNotFound: true, Name: "private.test", Err: "private name"}
		}, false, CodeNetwork},
		{"filtered_addresses", 0, func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.IPv6Loopback(), netip.IPv4Unspecified()}, nil
		}, false, CodeNetwork},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := retryClient(t, fallbackEndpoints[:1], RetryPolicy{MaxAttempts: 1},
					testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
						t.Error("unexpected dial after failed DNS resolution")
						return nil, net.ErrClosed
					}))
				c.config.Resolver, c.config.ResolveRetry = tc.lookup, tc.budget
				c.config.ConnectTimeout = 200 * time.Millisecond
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				if tc.parent {
					go func() {
						time.Sleep(time.Millisecond)
						cancel()
					}()
				}
				err := c.Connect(ctx)
				assertCode(t, err, tc.code)
				if strings.Contains(err.Error(), "private") || errors.Is(err, context.DeadlineExceeded) != (tc.code == CodeTimeout) ||
					errors.Is(err, context.Canceled) != (tc.code == CodeCanceled) {
					t.Fatalf("unexpected public resolution error: %v", err)
				}
				reports := c.AttemptReports(0)
				if len(reports) != 1 || reports[0].Stage != StageResolve || reports[0].Code != tc.code {
					t.Fatalf("unexpected resolve report: %+v", reports)
				}
				if tc.code != CodeCanceled && c.Stats().LastError != tc.code {
					t.Fatalf("unexpected last error: %+v", c.Stats())
				}
			})
		})
	}
}

func TestResolveRetriesTransientTimeoutWithinBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var lookups, dials int
		c := retryClient(t, fallbackEndpoints[:1], RetryPolicy{MaxAttempts: 1},
			testkit.DialerFunc(func(_ context.Context, _, address string) (transport.PacketConn, error) {
				dials++
				if address != "192.0.2.1:981" {
					t.Fatalf("unexpected resolved address: %s", address)
				}
				local, peer := testkit.PacketPipe(1, 64)
				t.Cleanup(func() { peer.Close() })
				return local, nil
			}))
		c.config.ResolveRetry = 2 * time.Second
		c.config.Resolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
			lookups++
			if lookups == 1 {
				return nil, &net.DNSError{IsTimeout: true}
			}
			return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
		})
		if err := c.Connect(t.Context()); err != nil || lookups != 2 || dials != 1 {
			t.Fatalf("DNS retry did not recover: %v, lookups=%d dials=%d", err, lookups, dials)
		}
	})
}

func TestEndpointResolverAndIdentity(t *testing.T) {
	endpoint := Endpoint{Network: "udp4", Host: "vpn.example.test"}
	resolutions := 0
	var dialed []string
	provided, _ := testkit.PacketPipe(1, 128)
	cfg := Config{Endpoints: []Endpoint{endpoint},
		Resolver: lookupFunc(func(_ context.Context, family, host string) ([]netip.Addr, error) {
			if family != "ip4" || host != endpoint.Host {
				t.Fatalf("lookup %s %s", family, host)
			}
			resolutions++
			addr := "192.0.2.15"
			if resolutions > 1 {
				addr = "192.0.2.16"
			}
			return []netip.Addr{netip.IPv6Loopback(), netip.MustParseAddr("::ffff:192.0.2.14"),
				netip.MustParseAddr("192.0.2.14"), netip.MustParseAddr(addr)}, nil
		}),
		Dialer: testkit.DialerFunc(func(_ context.Context, network, address string) (transport.PacketConn, error) {
			if network != "udp4" {
				t.Fatalf("dial using %s", network)
			}
			dialed = append(dialed, address)
			if len(dialed) == 1 {
				return nil, errors.New("first address unreachable")
			}
			return provided, nil
		}),
	}
	defer provided.Close()
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	check := c.config.Endpoints[0]
	var cursor candidateCursor
	for range 2 {
		if _, _, err := c.connectSocket(t.Context(), check, &cursor); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"192.0.2.14:1194", "192.0.2.15:1194", "192.0.2.16:1194"}
	if !slices.Equal(dialed, want) || resolutions != 2 || check.Host != endpoint.Host || check.ServerName != endpoint.Host {
		t.Fatalf("dialed %v, lookups %d, endpoint %+v", dialed, resolutions, check)
	}
}

func TestRemoteRejectsLimitedBroadcast(t *testing.T) {
	dials := 0
	dialer := testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
		dials++
		return nil, net.ErrClosed
	})
	for _, host := range []string{"255.255.255.255", "::ffff:255.255.255.255"} {
		ep := Endpoint{Host: host}
		_, err := ep.Validated()
		assertCode(t, err, CodeConfig)
		_, err = New(Config{Endpoints: []Endpoint{ep}, Dialer: dialer})
		assertCode(t, err, CodeConfig)
	}
	c := retryClient(t, []Endpoint{{Host: "vpn.example.test", Network: "udp4"}}, RetryPolicy{MaxAttempts: 1}, dialer)
	c.config.Resolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("255.255.255.255"), netip.MustParseAddr("::ffff:255.255.255.255")}, nil
	})
	assertCode(t, c.Connect(t.Context()), CodeNetwork)
	if dials != 0 {
		t.Fatal("limited broadcast reached the dialer")
	}
	for _, host := range []string{"127.0.0.1", "10.0.0.1", "169.254.4.3", "::ffff:192.0.2.1", "fe80::1%fixture"} {
		if _, err := (Endpoint{Host: host}).Validated(); err != nil {
			t.Fatalf("unicast %s = %v", host, err)
		}
	}
	if _, err := (Endpoint{Host: "192.0.2.1", LocalAddress: netip.IPv4Unspecified()}).Validated(); err != nil {
		t.Fatalf("local wildcard = %v", err)
	}
}

func TestEndpointLocalBindAndCanceledLookup(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	allocated, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	local := allocated.LocalAddr().(*net.UDPAddr).AddrPort()
	allocated.Close()
	cfg := Config{Endpoints: []Endpoint{{
		Host: "127.0.0.1", Network: "udp4", Port: uint16(listener.LocalAddr().(*net.UDPAddr).Port),
		LocalAddress: local.Addr(), LocalPort: local.Port(),
	}}}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	conn, _, err := c.connectSocket(ctx, c.config.Endpoints[0], &candidateCursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.WritePacket(ctx, []byte{42}); err != nil {
		t.Fatal(err)
	}
	listener.SetReadDeadline(time.Now().Add(time.Second))
	if _, addr, err := listener.ReadFrom(make([]byte, 10)); err != nil || addr.(*net.UDPAddr).AddrPort() != local {
		t.Fatalf("bound address = %v, %v; want %v", addr, err, local)
	}
	cfg.Endpoints[0] = Endpoint{Host: "vpn.example.test", Network: "tcp6"}
	cfg.Resolver = lookupFunc(func(ctx context.Context, family, name string) ([]netip.Addr, error) {
		if family != "ip6" {
			t.Errorf("lookup family = %s", family)
		}
		<-ctx.Done()
		return nil, ctx.Err()
	})
	other, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	short, stop := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer stop()
	if _, err := other.resolve(short, other.config.Endpoints[0]); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("resolver failure = %v", err)
	}
}

func TestNativeHostnameSocketReportsActualIPv6(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("IPv6 loopback unavailable")
	}
	defer ln.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ep := Endpoint{Host: "localhost", Port: port, Network: "tcp"}
	cfg, err := New(Config{Endpoints: []Endpoint{ep}})
	if err != nil {
		t.Fatal(err)
	}
	conn, network, err := cfg.connectSocket(ctx, ep, &candidateCursor{})
	if err != nil {
		t.Skip("local resolver did not provide the IPv6 loopback address")
	}
	defer conn.Close()
	if network != "tcp6" {
		t.Fatalf("wrong OpenVPN network for connected IPv6 socket: %s", network)
	}
}

type peerPacketConn struct {
	transport.PacketConn
	peer netip.Addr
}

func (c peerPacketConn) PeerIP() netip.Addr { return c.peer }

func TestNativeTCPHandshakeFailureRotatesAfterActualPeer(t *testing.T) {
	c, err := New(Config{
		Endpoints: []Endpoint{{Network: "tcp", Host: "vpn.example.test", Port: 1194}},
		Retry:     RetryPolicy{MaxAttempts: 2, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var dialed []string
	c.config.Dialer = testkit.DialerFunc(func(_ context.Context, network, address string) (transport.PacketConn, error) {
		dialed = append(dialed, network+" "+address)
		local, peer := testkit.PacketPipe(1, 64)
		t.Cleanup(func() { peer.Close() })
		ip := netip.MustParseAddr("192.0.2.1")
		if len(dialed) > 1 {
			ip = netip.MustParseAddr("192.0.2.2")
		}
		return peerPacketConn{PacketConn: local, peer: ip}, nil
	})
	c.nativeResolver = lookupFunc(func(_ context.Context, family, host string) ([]netip.Addr, error) {
		if family != "ip" || host != "vpn.example.test" {
			t.Fatalf("unexpected native retry lookup %s %s", family, host)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, nil
	})
	attempts := 0
	c.handshakes[0] = func(ctx context.Context, endpoint Endpoint, conn transport.PacketConn) (tunnel.PacketConn, error) {
		attempts++
		if endpoint.Host != "vpn.example.test" || endpoint.ServerName != "vpn.example.test" {
			t.Fatalf("handshake changed TLS identity: %+v", endpoint)
		}
		if attempts == 1 {
			return nil, context.DeadlineExceeded
		}
		return acceptTestSession(ctx, endpoint, conn)
	}
	if err := c.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{"tcp vpn.example.test:1194", "tcp 192.0.2.2:1194"}
	if !slices.Equal(dialed, want) || attempts != 2 {
		t.Fatalf("dialed %v with %d attempts, want %v", dialed, attempts, want)
	}
}

func TestNativeTCPFirstDialDelegatesAndReportsFamily(t *testing.T) {
	c, err := New(Config{Endpoints: []Endpoint{{Network: "tcp", Host: "vpn.example.test", Port: 1194}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var dialed string
	c.config.Dialer = testkit.DialerFunc(func(_ context.Context, network, address string) (transport.PacketConn, error) {
		dialed = network + " " + address
		local, peer := testkit.PacketPipe(1, 64)
		t.Cleanup(func() { peer.Close() })
		return peerPacketConn{PacketConn: local, peer: netip.IPv6Loopback()}, nil
	})
	c.nativeResolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("first dial must delegate hostname resolution")
		return nil, nil
	})
	conn, network, err := c.connectSocket(t.Context(), c.config.Endpoints[0], &candidateCursor{})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if dialed != "tcp vpn.example.test:1194" || network != "tcp6" {
		t.Fatalf("first dial = %q, network %q", dialed, network)
	}
}

func TestNativeTCPRetrySharesDialDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Config{Endpoints: []Endpoint{{Network: "tcp4", Host: "vpn.example.test", Port: 1194}}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.nativeResolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2"),
				netip.MustParseAddr("192.0.2.3")}, nil
		})
		var dialed []string
		c.config.Dialer = testkit.DialerFunc(func(ctx context.Context, _, address string) (transport.PacketConn, error) {
			dialed = append(dialed, address)
			if address == "192.0.2.1:1194" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			local, peer := testkit.PacketPipe(1, 64)
			t.Cleanup(func() { peer.Close() })
			return peerPacketConn{PacketConn: local, peer: netip.MustParseAddr("192.0.2.2")}, nil
		})
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		conn, _, err := c.connectSocket(ctx, c.config.Endpoints[0],
			&candidateCursor{peer: netip.MustParseAddr("192.0.2.3")})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if !slices.Equal(dialed, []string{"192.0.2.1:1194", "192.0.2.2:1194"}) {
			t.Fatalf("unexpected deadline-sharing order: %v", dialed)
		}
	})
}

func TestNativeTCPRetryExhaustedDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := New(Config{Endpoints: []Endpoint{{Network: "tcp4", Host: "vpn.example.test", Port: 1194}}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.nativeResolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, nil
		})
		var dialed []string
		c.config.Dialer = testkit.DialerFunc(func(ctx context.Context, _, address string) (transport.PacketConn, error) {
			dialed = append(dialed, address)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
		defer cancel()
		_, _, err = c.connectSocket(ctx, c.config.Endpoints[0],
			&candidateCursor{peer: netip.MustParseAddr("192.0.2.2")})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("exhausted retry = %v", err)
		}
		if !slices.Equal(dialed, []string{"192.0.2.1:1194", "192.0.2.2:1194"}) {
			t.Fatalf("exhausted candidate order: %v", dialed)
		}
	})
}
func TestNativeTCPRetryHonorsCanceledContext(t *testing.T) {
	c, err := New(Config{Endpoints: []Endpoint{{Network: "tcp4", Host: "vpn.example.test", Port: 1194}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.nativeResolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nil
	})
	c.config.Dialer = testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
		t.Fatal("canceled retry dialed")
		return nil, nil
	})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = c.connectSocket(ctx, c.config.Endpoints[0],
		&candidateCursor{peer: netip.MustParseAddr("192.0.2.1")})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled retry = %v", err)
	}
}

func TestCustomDialerKeepsDelegatedHostnameResolution(t *testing.T) {
	var dialed []string
	c, err := New(Config{
		Endpoints: []Endpoint{{Network: "tcp4", Host: "vpn.example.test"}},
		Dialer: testkit.DialerFunc(func(_ context.Context, network, address string) (transport.PacketConn, error) {
			dialed = append(dialed, network+" "+address)
			local, peer := testkit.PacketPipe(1, 64)
			t.Cleanup(func() { peer.Close() })
			return peerPacketConn{PacketConn: local, peer: netip.MustParseAddr("192.0.2.1")}, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.nativeResolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("system resolver was used for a custom dialer")
		return nil, nil
	})
	hosts, err := c.resolve(t.Context(), c.config.Endpoints[0])
	if err != nil || !slices.Equal(hosts, []string{"vpn.example.test"}) {
		t.Fatalf("custom dialer resolution = (%v, %v)", hosts, err)
	}
	conn, _, err := c.connectSocket(t.Context(), c.config.Endpoints[0], &candidateCursor{})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if !slices.Equal(dialed, []string{"tcp4 vpn.example.test:1194"}) {
		t.Fatalf("custom dialer received %v", dialed)
	}
}

func TestNativeUDPFirstDialDelegatesHostname(t *testing.T) {
	c, err := New(Config{Endpoints: []Endpoint{{Network: "udp4", Host: "vpn.example.test", Port: 1194}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	var dialed string
	c.config.Dialer = testkit.DialerFunc(func(_ context.Context, network, address string) (transport.PacketConn, error) {
		dialed = network + " " + address
		local, peer := testkit.PacketPipe(1, 64)
		t.Cleanup(func() { peer.Close() })
		return local, nil
	})
	c.nativeResolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("UDP first dial eagerly resolved the hostname")
		return nil, nil
	})
	conn, _, err := c.connectSocket(t.Context(), c.config.Endpoints[0], &candidateCursor{})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if dialed != "udp4 vpn.example.test:1194" {
		t.Fatalf("UDP first dial = %q", dialed)
	}
}

func TestNativeTCPTerminalHandshakeFailureDoesNotRetry(t *testing.T) {
	c, err := New(Config{
		Endpoints: []Endpoint{{Network: "tcp4", Host: "vpn.example.test", Port: 1194}},
		Retry:     RetryPolicy{MaxAttempts: 3, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dials := 0
	c.config.Dialer = testkit.DialerFunc(func(_ context.Context, _, _ string) (transport.PacketConn, error) {
		dials++
		local, peer := testkit.PacketPipe(1, 64)
		t.Cleanup(func() { peer.Close() })
		return peerPacketConn{PacketConn: local, peer: netip.MustParseAddr("192.0.2.1")}, nil
	})
	c.nativeResolver = lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
		t.Fatal("terminal handshake failure triggered a retry lookup")
		return nil, nil
	})
	c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) {
		return nil, &Error{Op: "handshake", Code: CodeCertificate}
	}
	assertCode(t, c.Connect(t.Context()), CodeCertificate)
	if dials != 1 {
		t.Fatalf("terminal failure dialed %d times", dials)
	}
}
func TestNativeTCPRetryUsesMixedFamilyCandidate(t *testing.T) {
	c, err := New(Config{Endpoints: []Endpoint{{Network: "tcp", Host: "vpn.example.test", Port: 1194}}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.nativeResolver = lookupFunc(func(_ context.Context, family, _ string) ([]netip.Addr, error) {
		if family != "ip" {
			t.Fatalf("family = %s", family)
		}
		return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::2")}, nil
	})
	var dialed string
	c.config.Dialer = testkit.DialerFunc(func(_ context.Context, network, address string) (transport.PacketConn, error) {
		dialed = network + " " + address
		local, peer := testkit.PacketPipe(1, 64)
		t.Cleanup(func() { peer.Close() })
		return peerPacketConn{PacketConn: local, peer: netip.IPv6Loopback()}, nil
	})
	conn, network, err := c.connectSocket(t.Context(), c.config.Endpoints[0],
		&candidateCursor{peer: netip.MustParseAddr("192.0.2.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if dialed != "tcp [2001:db8::2]:1194" || network != "tcp6" {
		t.Fatalf("mixed retry = %q, network %q", dialed, network)
	}
}
func TestTCPHandshakeRetryRotatesResolvedCandidate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		endpoint := Endpoint{Network: "tcp4", Host: "vpn.example.test"}
		var dialed []string
		c, err := New(Config{Endpoints: []Endpoint{endpoint}, Retry: RetryPolicy{MaxAttempts: 2},
			Resolver: lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{
					netip.MustParseAddr("192.0.2.1"),
					netip.MustParseAddr("192.0.2.2"),
					netip.MustParseAddr("192.0.2.3"),
				}, nil
			}),
			Dialer: testkit.DialerFunc(func(_ context.Context, _, addr string) (transport.PacketConn, error) {
				dialed = append(dialed, addr)
				if addr == "192.0.2.1:1194" {
					return nil, errors.New("synthetic socket failure")
				}
				conn, _ := testkit.PacketPipe(1, 64)
				return conn, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.handshakes[0] = func(ctx context.Context, ep Endpoint, conn transport.PacketConn) (tunnel.PacketConn, error) {
			if ep.ServerName != endpoint.Host || ep.Host != endpoint.Host {
				t.Fatal("the retry changed the TLS identity")
			}
			if len(dialed) == 2 {
				return nil, context.DeadlineExceeded
			}
			return acceptTestSession(ctx, ep, conn)
		}
		if err := c.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(dialed, []string{"192.0.2.1:1194", "192.0.2.2:1194", "192.0.2.3:1194"}) {
			t.Fatalf("unexpected retry order: %v", dialed)
		}
	})
}

func captureInitialGeneration(t *testing.T, c *Client) TunnelGeneration {
	t.Helper()
	c.handshakes[0] = func(_ context.Context, _ Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
		return metadataLink{PacketConn: raw, done: make(chan struct{})}, nil
	}
	if err := c.Connect(t.Context()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	device, peerDevice := testkit.PacketPipe(4, 128)
	defer device.Close()
	defer peerDevice.Close()

	runCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var got TunnelGeneration
	var sawGen bool
	err := c.RunConfigured(runCtx, device, func(_ context.Context, gen TunnelGeneration) (func(), error) {
		got = gen
		sawGen = true
		cancel()
		return func() {}, nil
	})
	if !sawGen {
		t.Fatalf("configure callback not invoked (RunConfigured err=%v)", err)
	}
	return got
}

func TestTunnelGenerationRemoteAddrDirectSockets(t *testing.T) {
	t.Run("direct_ipv4_udp_socket", func(t *testing.T) {
		ln, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		port := uint16(ln.LocalAddr().(*net.UDPAddr).Port)
		c, err := New(Config{Endpoints: []Endpoint{{Network: "udp4", Host: "127.0.0.1", Port: port}}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		gen := captureInitialGeneration(t, c)
		want := netip.MustParseAddr("127.0.0.1")
		if gen.RemoteAddr != want {
			t.Fatalf("direct UDP4 RemoteAddr = %v, want %v", gen.RemoteAddr, want)
		}
	})

	t.Run("direct_ipv6_udp_socket", func(t *testing.T) {
		ln, err := net.ListenPacket("udp6", "[::1]:0")
		if err != nil {
			t.Skip("IPv6 loopback unavailable")
		}
		defer ln.Close()
		port := uint16(ln.LocalAddr().(*net.UDPAddr).Port)
		c, err := New(Config{Endpoints: []Endpoint{{Network: "udp6", Host: "::1", Port: port}}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		gen := captureInitialGeneration(t, c)
		want := netip.MustParseAddr("::1")
		if gen.RemoteAddr != want {
			t.Fatalf("direct UDP6 RemoteAddr = %v, want %v", gen.RemoteAddr, want)
		}
	})

	t.Run("direct_tcp_socket", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			if conn, err := ln.Accept(); err == nil {
				t.Cleanup(func() { conn.Close() })
			}
		}()
		port := uint16(ln.Addr().(*net.TCPAddr).Port)
		c, err := New(Config{Endpoints: []Endpoint{{Network: "tcp4", Host: "127.0.0.1", Port: port}}})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		gen := captureInitialGeneration(t, c)
		want := netip.MustParseAddr("127.0.0.1")
		if gen.RemoteAddr != want {
			t.Fatalf("direct TCP4 RemoteAddr = %v, want %v", gen.RemoteAddr, want)
		}
	})

	t.Run("dns_multi_candidate_reports_actual_successful_candidate", func(t *testing.T) {
		var dialed []string
		c, err := New(Config{
			Endpoints: []Endpoint{{Network: "tcp4", Host: "vpn.example.test", Port: 1194}},
			Resolver: lookupFunc(func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{
					netip.MustParseAddr("192.0.2.10"),
					netip.MustParseAddr("192.0.2.20"),
					netip.MustParseAddr("192.0.2.30"),
				}, nil
			}),
			Dialer: testkit.DialerFunc(func(_ context.Context, _, address string) (transport.PacketConn, error) {
				dialed = append(dialed, address)
				if address == "192.0.2.10:1194" {
					return nil, errors.New("first candidate unreachable")
				}
				local, peer := testkit.PacketPipe(4, 128)
				t.Cleanup(func() { peer.Close() })
				return peerPacketConn{PacketConn: local, peer: netip.MustParseAddr("192.0.2.20")}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		gen := captureInitialGeneration(t, c)
		want := netip.MustParseAddr("192.0.2.20")
		if gen.RemoteAddr != want {
			t.Fatalf("multi-candidate RemoteAddr = %v, want %v (dialed=%v)", gen.RemoteAddr, want, dialed)
		}
		if !slices.Equal(dialed, []string{"192.0.2.10:1194", "192.0.2.20:1194"}) {
			t.Fatalf("unexpected dial order: %v", dialed)
		}
	})
}

func TestTunnelGenerationRemoteAddrCustomAndProxyDialers(t *testing.T) {
	opaqueDialer := func(t *testing.T) transport.Dialer {
		t.Helper()
		return testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
			local, peer := testkit.PacketPipe(4, 128)
			t.Cleanup(func() { peer.Close() })
			return local, nil
		})
	}

	for _, tc := range []struct {
		name     string
		endpoint Endpoint
	}{
		{"opaque_hostname_no_peer_ip", Endpoint{Network: "tcp", Host: "vpn.example.test", Port: 443}},
		{"opaque_literal_ipv4_no_peer_ip", Endpoint{Network: "tcp4", Host: "198.51.100.10", Port: 443}},
		{"opaque_literal_ipv6_no_peer_ip", Endpoint{Network: "tcp6", Host: "2001:db8::10", Port: 443}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(Config{Endpoints: []Endpoint{tc.endpoint}, Dialer: opaqueDialer(t)})
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			gen := captureInitialGeneration(t, c)
			if gen.RemoteAddr.IsValid() {
				t.Fatalf("%s: RemoteAddr = %v, want invalid", tc.name, gen.RemoteAddr)
			}
		})
	}

	t.Run("custom_dialer_with_peer_ip_reports_actual_peer", func(t *testing.T) {
		actualPeer := netip.MustParseAddr("203.0.113.5")
		c, err := New(Config{
			Endpoints: []Endpoint{{Network: "tcp", Host: "vpn.example.test", Port: 443}},
			Dialer: testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				local, peer := testkit.PacketPipe(4, 128)
				t.Cleanup(func() { peer.Close() })
				return peerPacketConn{PacketConn: local, peer: actualPeer}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		gen := captureInitialGeneration(t, c)
		if gen.RemoteAddr != actualPeer {
			t.Fatalf("custom PeerIP RemoteAddr = %v, want %v", gen.RemoteAddr, actualPeer)
		}
	})

	t.Run("proxy_peer_ip_differs_from_literal_vpn_endpoint_ip", func(t *testing.T) {
		proxySocketPeer := netip.MustParseAddr("203.0.113.55")
		targetVPNIP := netip.MustParseAddr("198.51.100.10")
		c, err := New(Config{
			Endpoints: []Endpoint{{Network: "tcp4", Host: targetVPNIP.String(), Port: 443}},
			Dialer: testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				local, peer := testkit.PacketPipe(4, 128)
				t.Cleanup(func() { peer.Close() })
				return peerPacketConn{PacketConn: local, peer: proxySocketPeer}, nil
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		gen := captureInitialGeneration(t, c)
		if gen.RemoteAddr != proxySocketPeer {
			t.Fatalf("proxy RemoteAddr = %v, want proxy socket peer %v (never target %v)", gen.RemoteAddr, proxySocketPeer, targetVPNIP)
		}
	})

	t.Run("socket_dialer_with_dial_context_proxy_never_mistakes_target_ip_for_socket_peer", func(t *testing.T) {
		for _, ep := range []Endpoint{
			{Network: "tcp4", Host: "198.51.100.10", Port: 443},
			{Network: "tcp6", Host: "2001:db8::10", Port: 443},
		} {
			proxyDialer := (transport.SocketDialer{}).WithDialContext(func(context.Context, string, string) (net.Conn, error) {
				a, b := net.Pipe()
				t.Cleanup(func() { b.Close() })
				return a, nil
			})
			c, err := New(Config{Endpoints: []Endpoint{ep}, Dialer: proxyDialer})
			if err != nil {
				t.Fatal(err)
			}
			gen := captureInitialGeneration(t, c)
			_ = c.Close()
			if gen.RemoteAddr.IsValid() {
				t.Fatalf("WithDialContext proxy for %s reported RemoteAddr = %v, want invalid", ep.Host, gen.RemoteAddr)
			}
		}
	})
}

func TestTunnelGenerationRemoteAddrReconnectAndPushUpdate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		peer1 := netip.MustParseAddr("192.0.2.1")
		peer2 := netip.MustParseAddr("192.0.2.2")
		dials := 0
		var links []*updateTestLink
		c, err := New(Config{
			Endpoints:  []Endpoint{{Network: "tcp4", Host: "198.51.100.10", Port: 1194}},
			PushUpdate: true,
			Retry:      RetryPolicy{MaxAttempts: 3, InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond},
			Dialer: testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				dials++
				local, peer := testkit.PacketPipe(4, 128)
				t.Cleanup(func() { peer.Close() })
				switch dials {
				case 1:
					return peerPacketConn{PacketConn: local, peer: peer1}, nil
				case 2:
					return peerPacketConn{PacketConn: local, peer: peer2}, nil
				default:
					// Third connection has an opaque transport without PeerIP:
					// must NOT leak stale peer2 into RemoteAddr.
					return local, nil
				}
			}),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.handshakes[0] = func(_ context.Context, _ Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
			lnk := updateTestLink{
				metadataLink: metadataLink{PacketConn: raw, done: make(chan struct{})},
				pending:      make(chan tunnel.Configuration, 1),
			}
			links = append(links, &lnk)
			return lnk, nil
		}
		if err := c.Connect(t.Context()); err != nil {
			t.Fatalf("Connect: %v", err)
		}

		device, peerDevice := testkit.PacketPipe(4, 128)
		defer device.Close()
		defer peerDevice.Close()
		runCtx, cancel := context.WithCancel(t.Context())
		defer cancel()

		type observed struct {
			reason TunnelReason
			remote netip.Addr
		}
		var seen []observed
		err = c.RunConfigured(runCtx, device, func(_ context.Context, gen TunnelGeneration) (func(), error) {
			seen = append(seen, observed{reason: gen.Reason, remote: gen.RemoteAddr})
			switch len(seen) {
			case 1:
				// Trigger a live PushUpdate on connection 1.
				links[0].pending <- tunnel.Configuration{IPv4: netip.MustParsePrefix("10.49.0.2/24")}
			case 2:
				// Drop connection 1 to trigger TunnelReconnect -> peer2.
				_ = links[0].PacketConn.Close()
				close(links[0].done)
			case 3:
				// Drop connection 2 to trigger TunnelReconnect -> opaque (invalid RemoteAddr).
				_ = links[1].PacketConn.Close()
				close(links[1].done)
			case 4:
				cancel()
			}
			return func() {}, nil
		})
		if len(seen) != 4 {
			t.Fatalf("observed %d generations (%+v), want 4 (err=%v)", len(seen), seen, err)
		}
		want := []observed{
			{TunnelInitial, peer1},
			{TunnelPushUpdate, peer1},
			{TunnelReconnect, peer2},
			{TunnelReconnect, netip.Addr{}},
		}
		if !slices.Equal(seen, want) {
			t.Fatalf("generations = %+v, want %+v", seen, want)
		}
	})
}
