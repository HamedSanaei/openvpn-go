package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func ipv6Packet(source, destination string, payload []byte) []byte {
	packet := make([]byte, 40+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(payload)))
	packet[6] = 17
	packet[7] = 64
	copy(packet[8:24], netip.MustParseAddr(source).AsSlice())
	copy(packet[24:40], netip.MustParseAddr(destination).AsSlice())
	copy(packet[40:], payload)
	return packet
}

func TestAddressPoolValidationAndReservedAddresses(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"neither_family", Config{}},
		{"unknown_topology", Config{Gateway: netip.MustParsePrefix("10.49.0.1/24"), Topology: tunnel.Topology("tap")}},
		{"v4_network_gateway", Config{Gateway: netip.MustParsePrefix("10.49.0.0/24")}},
		{"v4_broadcast_gateway", Config{Gateway: netip.MustParsePrefix("10.49.0.255/24")}},
		{"v4_loopback_gateway", Config{Gateway: netip.MustParsePrefix("127.0.0.1/24")}},
		{"v4_multicast_gateway", Config{Gateway: netip.MustParsePrefix("224.0.0.1/24")}},
		{"v4_slash31", Config{Gateway: netip.MustParsePrefix("10.49.0.1/31")}},
		{"v4_net30_dynamic_slash30_too_small", Config{Gateway: netip.MustParsePrefix("10.49.0.1/30"), Topology: tunnel.TopologyNet30}},
		{"v4_net30_fixed_different_block", Config{Gateway: netip.MustParsePrefix("10.49.0.1/24"), ClientIP: netip.MustParseAddr("10.49.0.6"), Topology: tunnel.TopologyNet30}},
		{"v4_client_without_gateway", Config{ClientIP: netip.MustParseAddr("10.49.0.2"), GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64")}},
		{"v6_anycast_gateway", Config{GatewayIPv6: netip.MustParsePrefix("fd00:49::/64")}},
		{"v6_loopback_gateway", Config{GatewayIPv6: netip.MustParsePrefix("::1/64")}},
		{"v6_slash127", Config{GatewayIPv6: netip.MustParsePrefix("fd00:49::1/127")}},
		{"v6_client_equals_gateway", Config{GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64"), ClientIPv6: netip.MustParseAddr("fd00:49::1")}},
		{"v6_client_anycast", Config{GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64"), ClientIPv6: netip.MustParseAddr("fd00:49::")}},
		{"v6_client_out_of_prefix", Config{GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64"), ClientIPv6: netip.MustParseAddr("fd00:50::2")}},
		{"v6_client_without_gateway", Config{Gateway: netip.MustParsePrefix("10.49.0.1/24"), ClientIPv6: netip.MustParseAddr("fd00:49::2")}},
		{"v6_mtu_below_1280", Config{GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64"), TunnelMTU: 1200}},
		{"mtu_above_transport_budget", Config{Gateway: netip.MustParsePrefix("10.49.0.1/24"), TunnelMTU: maxServerTunnelMTU + 1}},
		{"v6_only_net30", Config{GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64"), Topology: tunnel.TopologyNet30}},
		{"negative_max_sessions", Config{Gateway: netip.MustParsePrefix("10.49.0.1/24"), MaxSessions: -1}},
		{"oversize_max_sessions", Config{Gateway: netip.MustParsePrefix("10.49.0.1/24"), MaxSessions: maxServerSessions + 1}},
		{"max_sessions_exceeds_slash29_pool", Config{Gateway: netip.MustParsePrefix("10.49.0.1/29"), MaxSessions: 10}},
		{"max_sessions_exceeds_fixed_client_ip", Config{Gateway: netip.MustParsePrefix("10.49.0.1/24"), ClientIP: netip.MustParseAddr("10.49.0.2"), MaxSessions: 2}},
		{"max_sessions_exceeds_dual_stack_v6_pool", Config{Gateway: netip.MustParsePrefix("10.49.0.1/24"), GatewayIPv6: netip.MustParsePrefix("fd00:49::1/126"), MaxSessions: 4}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := newAddressPool(tc.cfg, tc.cfg.MaxSessions); !errors.Is(err, ErrConfig) {
				t.Fatalf("newAddressPool(%s) = %v, want ErrConfig", tc.name, err)
			}
		})
	}
}

func TestAddressPoolTopologiesExhaustionReuseAndBoundedMemory(t *testing.T) {
	t.Run("subnet_exhaustion_and_reuse", func(t *testing.T) {
		// /29 has 8 addresses: .0 net, .1 gw, .7 bcast -> 5 usable client IPs.
		pool, limit, err := newAddressPool(Config{
			Gateway: netip.MustParsePrefix("10.49.0.1/29"),
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if limit != 5 || pool.Capacity() != 5 {
			t.Fatalf("limit=%d cap=%d, want 5/5", limit, pool.Capacity())
		}
		seen := make(map[netip.Addr]bool)
		var leases []addressLease
		for range 5 {
			lease, err := pool.Allocate()
			if err != nil {
				t.Fatal(err)
			}
			addr := lease.IPv4.Addr()
			if seen[addr] || addr == netip.MustParseAddr("10.49.0.0") ||
				addr == netip.MustParseAddr("10.49.0.1") || addr == netip.MustParseAddr("10.49.0.7") {
				t.Fatalf("invalid or duplicate lease %v", addr)
			}
			if lease.Topology != tunnel.TopologySubnet || lease.GatewayIPv4 != netip.MustParseAddr("10.49.0.1") {
				t.Fatalf("unexpected subnet lease %+v", lease)
			}
			seen[addr] = true
			leases = append(leases, lease)
		}
		if _, err := pool.Allocate(); !errors.Is(err, ErrPoolExhausted) {
			t.Fatalf("exhaustion err = %v, want ErrPoolExhausted", err)
		}
		// Release one and confirm reuse without map growth.
		released := leases[2]
		pool.Release(released)
		pool.Release(released) // idempotent double release
		reused, err := pool.Allocate()
		if err != nil || reused.IPv4.Addr() != released.IPv4.Addr() {
			t.Fatalf("reused = %+v err=%v, want %v", reused, err, released.IPv4.Addr())
		}
		for i, l := range leases {
			if i != 2 {
				pool.Release(l)
			}
		}
		pool.Release(reused)
		if pool.InUse() != 0 {
			t.Fatalf("InUse = %d, want 0", pool.InUse())
		}
	})

	t.Run("net30_blocks_and_reserved_server_block", func(t *testing.T) {
		// /28 has four /30 blocks: block 0 (.0-.3) contains gw .1 -> 3 client /30 blocks.
		pool, _, err := newAddressPool(Config{
			Gateway:  netip.MustParsePrefix("10.49.0.1/28"),
			Topology: tunnel.TopologyNet30,
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if pool.Capacity() != 3 {
			t.Fatalf("net30 capacity = %d, want 3", pool.Capacity())
		}
		gwBlock := netip.MustParsePrefix("10.49.0.0/30")
		var leases []addressLease
		for range 3 {
			lease, err := pool.Allocate()
			if err != nil {
				t.Fatal(err)
			}
			if gwBlock.Contains(lease.IPv4.Addr()) || gwBlock.Contains(lease.IPv4Peer) {
				t.Fatalf("net30 handed out server block: %+v", lease)
			}
			if lease.IPv4.Bits() != 30 || !lease.IPv4.Masked().Contains(lease.IPv4Peer) || lease.IPv4.Addr() == lease.IPv4Peer {
				t.Fatalf("invalid net30 pair: %+v", lease)
			}
			leases = append(leases, lease)
		}
		if _, err := pool.Allocate(); !errors.Is(err, ErrPoolExhausted) {
			t.Fatalf("net30 exhaustion = %v", err)
		}
		for _, l := range leases {
			pool.Release(l)
		}
	})

	t.Run("p2p_topology", func(t *testing.T) {
		pool, _, err := newAddressPool(Config{
			Gateway:  netip.MustParsePrefix("10.49.0.1/29"),
			Topology: tunnel.TopologyP2P,
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
		lease, err := pool.Allocate()
		if err != nil {
			t.Fatal(err)
		}
		if lease.Topology != tunnel.TopologyP2P || lease.IPv4.Bits() != 32 ||
			lease.IPv4Peer != netip.MustParseAddr("10.49.0.1") || lease.GatewayIPv4 != netip.MustParseAddr("10.49.0.1") {
			t.Fatalf("unexpected p2p lease: %+v", lease)
		}
		pool.Release(lease)
	})

	t.Run("dual_stack_atomic_rollback_and_bounded_memory", func(t *testing.T) {
		// IPv4 /24 (253 hosts) + IPv6 /126 (2 hosts: ::2, ::3).
		pool, limit, err := newAddressPool(Config{
			Gateway:     netip.MustParsePrefix("10.49.0.1/24"),
			GatewayIPv6: netip.MustParsePrefix("fd00:49::1/126"),
		}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if limit != 2 || pool.Capacity() != 2 {
			t.Fatalf("dual stack limit=%d capacity=%d, want 2/2", limit, pool.Capacity())
		}
		l1, err := pool.Allocate()
		if err != nil {
			t.Fatal(err)
		}
		l2, err := pool.Allocate()
		if err != nil {
			t.Fatal(err)
		}
		if l1.IPv4.Addr() == l2.IPv4.Addr() || l1.IPv6.Addr() == l2.IPv6.Addr() {
			t.Fatalf("duplicate dual-stack lease: %+v / %+v", l1, l2)
		}
		if _, err := pool.Allocate(); !errors.Is(err, ErrPoolExhausted) {
			t.Fatalf("dual-stack exhaustion = %v", err)
		}
		// Ensure neither sub-pool leaked an allocation on exhaustion.
		if len(pool.v4.active) != 2 || len(pool.v6.active) != 2 {
			t.Fatalf("v4=%d v6=%d", len(pool.v4.active), len(pool.v6.active))
		}
		pool.Release(l1)
		pool.Release(l2)

		// Exercise 2,000 allocate/release cycles on large /64 IPv6 + /24 IPv4 to
		// guarantee strictly bounded active/free storage.
		bigPool, _, err := newAddressPool(Config{
			Gateway:     netip.MustParsePrefix("10.49.0.1/24"),
			GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64"),
			MaxSessions: 8,
		}, 8)
		if err != nil {
			t.Fatal(err)
		}
		for range 2000 {
			l, err := bigPool.Allocate()
			if err != nil {
				t.Fatal(err)
			}
			bigPool.Release(l)
		}
		if len(bigPool.v4.active) != 0 || len(bigPool.v6.active) != 0 ||
			len(bigPool.v4.free) > 8 || len(bigPool.v6.free) > 8 {
			t.Fatalf("unbounded pool state: v4=(%d,%d) v6=(%d,%d)",
				len(bigPool.v4.active), len(bigPool.v4.free), len(bigPool.v6.active), len(bigPool.v6.free))
		}
	})
}

func TestAddressPoolConcurrentUniqueness(t *testing.T) {
	pool, _, err := newAddressPool(Config{
		Gateway:     netip.MustParsePrefix("10.49.0.1/24"),
		GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64"),
		MaxSessions: 32,
	}, 32)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	inUseV4 := make(map[netip.Addr]bool)
	inUseV6 := make(map[netip.Addr]bool)

	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			for range 100 {
				lease, err := pool.Allocate()
				if errors.Is(err, ErrPoolExhausted) {
					continue
				}
				if err != nil {
					t.Errorf("Allocate = %v", err)
					return
				}
				mu.Lock()
				if inUseV4[lease.IPv4.Addr()] || inUseV6[lease.IPv6.Addr()] {
					mu.Unlock()
					t.Errorf("concurrent duplicate lease: %+v", lease)
					return
				}
				inUseV4[lease.IPv4.Addr()] = true
				inUseV6[lease.IPv6.Addr()] = true
				mu.Unlock()

				mu.Lock()
				delete(inUseV4, lease.IPv4.Addr())
				delete(inUseV6, lease.IPv6.Addr())
				mu.Unlock()
				pool.Release(lease)
			}
		})
	}
	wg.Wait()
	if pool.InUse() != 0 {
		t.Fatalf("leaked leases = %d", pool.InUse())
	}
}

func TestTopologiesAndDualStackEndToEnd(t *testing.T) {
	pki := testPKI(t)
	for _, tc := range []struct {
		name     string
		edit     func(*Config)
		wantV4   bool
		wantV6   bool
		topology tunnel.Topology
	}{
		{
			name:     "subnet_dynamic",
			edit:     func(c *Config) { c.ClientIP = netip.Addr{} },
			wantV4:   true,
			topology: tunnel.TopologySubnet,
		},
		{
			name:     "net30_dynamic",
			edit:     func(c *Config) { c.ClientIP = netip.Addr{}; c.Topology = tunnel.TopologyNet30 },
			wantV4:   true,
			topology: tunnel.TopologyNet30,
		},
		{
			name:     "p2p_dynamic",
			edit:     func(c *Config) { c.ClientIP = netip.Addr{}; c.Topology = tunnel.TopologyP2P },
			wantV4:   true,
			topology: tunnel.TopologyP2P,
		},
		{
			name: "dual_stack",
			edit: func(c *Config) {
				c.ClientIP = netip.Addr{}
				c.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
			},
			wantV4:   true,
			wantV6:   true,
			topology: tunnel.TopologySubnet,
		},
		{
			name: "ipv6_only",
			edit: func(c *Config) {
				c.Gateway = netip.Prefix{}
				c.ClientIP = netip.Addr{}
				c.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
			},
			wantV4: false,
			wantV6: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			tc.edit(&cfg)
			srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			c, err := client.New(testClientConfig(pki, "tcp", port))
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Connect(t.Context()); err != nil {
				_ = c.Close()
				t.Fatal(err)
			}
			info, ok := c.ControlInfo()
			if !ok {
				t.Fatal("missing control info")
			}
			if tc.wantV4 {
				if !info.Tunnel.IPv4.IsValid() || info.Tunnel.Topology != tc.topology {
					t.Fatalf("unexpected IPv4 tunnel config: %+v", info.Tunnel)
				}
				if (tc.topology == tunnel.TopologyNet30 || tc.topology == tunnel.TopologyP2P) && !info.Tunnel.IPv4Peer.IsValid() {
					t.Fatalf("expected IPv4Peer for %s: %+v", tc.topology, info.Tunnel)
				}
			}
			if tc.wantV6 {
				if !info.Tunnel.IPv6.IsValid() || !info.Tunnel.IPv6Peer.IsValid() || !info.Tunnel.GatewayIPv6.IsValid() {
					t.Fatalf("unexpected IPv6 tunnel config: %+v", info.Tunnel)
				}
			}

			clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
			runCtx, runCancel := context.WithCancel(t.Context())
			runDone := make(chan struct{})
			go func() {
				defer close(runDone)
				_ = c.Run(runCtx, clientDevice)
			}()
			stopClient := func() {
				runCancel()
				_ = c.Close()
				<-runDone
				_ = clientDevice.Close()
				_ = clientApp.Close()
			}
			defer stopClient()

			buf := make([]byte, 2048)
			if tc.wantV4 {
				clientV4 := info.Tunnel.IPv4.Addr().String()
				gwV4 := info.Tunnel.GatewayIPv4.String()
				if err := clientApp.WritePacket(t.Context(), ipv4Packet(clientV4, gwV4, []byte("v4-up"))); err != nil {
					t.Fatal(err)
				}
				rCtx, rCancel := context.WithTimeout(t.Context(), 2*time.Second)
				n, err := serverApp.ReadPacket(rCtx, buf)
				rCancel()
				if err != nil || string(buf[20:n]) != "v4-up" {
					t.Fatalf("v4 upstream = %d %v", n, err)
				}
				if err := serverApp.WritePacket(t.Context(), ipv4Packet(gwV4, clientV4, []byte("v4-down"))); err != nil {
					t.Fatal(err)
				}
				rCtx, rCancel = context.WithTimeout(t.Context(), 2*time.Second)
				n, err = clientApp.ReadPacket(rCtx, buf)
				rCancel()
				if err != nil || string(buf[20:n]) != "v4-down" {
					t.Fatalf("v4 downstream = %d %v", n, err)
				}
			}
			if tc.wantV6 {
				clientV6 := info.Tunnel.IPv6.Addr().String()
				gwV6 := info.Tunnel.GatewayIPv6.String()
				// Spoofed IPv6 source must be dropped.
				if err := clientApp.WritePacket(t.Context(), ipv6Packet("fd00:49::9999", gwV6, []byte("spoof-v6"))); err != nil {
					t.Fatal(err)
				}
				if err := clientApp.WritePacket(t.Context(), ipv6Packet(clientV6, gwV6, []byte("v6-up"))); err != nil {
					t.Fatal(err)
				}
				rCtx, rCancel := context.WithTimeout(t.Context(), 2*time.Second)
				n, err := serverApp.ReadPacket(rCtx, buf)
				rCancel()
				if err != nil || string(buf[40:n]) != "v6-up" {
					t.Fatalf("v6 upstream = %d %q %v", n, buf[min(40, max(n, 0)):max(n, 0)], err)
				}
				if err := serverApp.WritePacket(t.Context(), ipv6Packet(gwV6, clientV6, []byte("v6-down"))); err != nil {
					t.Fatal(err)
				}
				rCtx, rCancel = context.WithTimeout(t.Context(), 2*time.Second)
				n, err = clientApp.ReadPacket(rCtx, buf)
				rCancel()
				if err != nil || string(buf[40:n]) != "v6-down" {
					t.Fatalf("v6 downstream = %d %v", n, err)
				}
			}

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
			stopClient()
			if srv.pool.InUse() != 0 || srv.peerIDs.InUse() != 0 {
				t.Fatalf("leaked leases=%d peerIDs=%d", srv.pool.InUse(), srv.peerIDs.InUse())
			}
		})
	}
}

func TestPoolExhaustionAndSessionRollbackLive(t *testing.T) {
	pki := testPKI(t)
	// /30 has exactly 1 usable client IP (10.49.0.2). Start two concurrent
	// candidates that both pass pre-auth capacity while paused in Authenticate:
	// one claims the sole slot and the second fails closed with AUTH_FAILED /
	// ErrPoolExhausted.
	cfg := testServerConfig(t, pki)
	cfg.Gateway = netip.MustParsePrefix("10.49.0.1/30")
	cfg.ClientIP = netip.Addr{}
	cfg.AuthMode = CertificateAndPassword
	cfg.DuplicatePolicy = DuplicateAllow
	bothEntered := make(chan struct{})
	releaseAuth := make(chan struct{})
	var enteredCount int
	var enterMu sync.Mutex
	cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
		enterMu.Lock()
		enteredCount++
		n := enteredCount
		if n == 2 {
			close(bothEntered)
		}
		enterMu.Unlock()
		if n <= 2 {
			select {
			case <-releaseAuth:
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		return "user:" + req.Username, nil
	}

	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	if srv.maxSessions != 1 || srv.pool.Capacity() != 1 {
		t.Fatalf("effective maxSessions=%d poolCap=%d, want 1/1", srv.maxSessions, srv.pool.Capacity())
	}
	candidateErrs := make(chan error, 4)
	srv.candidateDone = func(err error) { candidateErrs <- err }
	identities := make(chan tlscontrol.ServerIdentity, 2)
	srv.identityDone = func(id tlscontrol.ServerIdentity) { identities <- id }
	exits := make(chan sessionExit, 4)
	srv.sessionDone = func(exit sessionExit) { exits <- exit }

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	c1, err := client.New(passwordClientConfig(pki, "tcp", port, "u1", "pw", true))
	if err != nil {
		t.Fatal(err)
	}
	c2, err := client.New(passwordClientConfig(pki, "tcp", port, "u2", "pw", true))
	if err != nil {
		t.Fatal(err)
	}
	err1Ch := make(chan error, 1)
	err2Ch := make(chan error, 1)
	go func() { err1Ch <- c1.Connect(t.Context()) }()
	go func() { err2Ch <- c2.Connect(t.Context()) }()

	select {
	case <-bothEntered:
	case <-time.After(3 * time.Second):
		t.Fatal("both racing candidates did not enter Authenticate")
	}
	close(releaseAuth)

	err1 := <-err1Ch
	err2 := <-err2Ch
	var winner, loser *client.Client
	var loserErr error
	switch {
	case err1 == nil && err2 != nil:
		winner, loser, loserErr = c1, c2, err2
	case err2 == nil && err1 != nil:
		winner, loser, loserErr = c2, c1, err1
	default:
		_ = c1.Close()
		_ = c2.Close()
		t.Fatalf("racing pool exhaustion outcomes: err1=%v err2=%v", err1, err2)
	}
	_ = loser.Close()
	var typed *client.Error
	if !errors.As(loserErr, &typed) || typed.Code != client.CodeAuthentication {
		_ = winner.Close()
		t.Fatalf("exhausted pool client error = %v", loserErr)
	}
	select {
	case cerr := <-candidateErrs:
		if !errors.Is(cerr, ErrPoolExhausted) {
			_ = winner.Close()
			t.Fatalf("server exhaustion error = %v, want ErrPoolExhausted", cerr)
		}
	case <-time.After(2 * time.Second):
		_ = winner.Close()
		t.Fatal("missing pool exhaustion notification")
	}

	// Wait until winner completes server-side PUSH drain and enters runSession
	// before closing it, then verify lease release and reuse by a third client.
	select {
	case <-identities:
	case <-time.After(2 * time.Second):
		_ = winner.Close()
		t.Fatal("winning session did not finish server handshake")
	}
	_ = winner.Close()
	select {
	case <-exits:
	case <-time.After(2 * time.Second):
		t.Fatal("first session did not exit")
	}
	if srv.pool.InUse() != 0 {
		t.Fatalf("pool InUse after exit = %d, want 0", srv.pool.InUse())
	}

	stop3 := connectAndCheckPayload(t, passwordClientConfig(pki, "tcp", port, "u3", "pw", true), serverApp)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
	stop3()
	if srv.pool.InUse() != 0 || srv.peerIDs.InUse() != 0 {
		t.Fatalf("leaked leases=%d peerIDs=%d", srv.pool.InUse(), srv.peerIDs.InUse())
	}
}

func TestSessionRollbackOnAbortAfterAdmitBeforePush(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.Gateway = netip.MustParsePrefix("10.49.0.1/30")
	cfg.ClientIP = netip.Addr{}
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	candidateErrs := make(chan error, 2)
	srv.candidateDone = func(err error) { candidateErrs <- err }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	// Complete TLS + KM2 (triggering Admit reservation), then disconnect before PUSH_REQUEST.
	raw := dialRawClient(t, "tcp", port, pki)
	raw.sendKeyMethodWithCredentials(t, "tcp", "", "")
	raw.close()

	select {
	case err := <-candidateErrs:
		if err == nil {
			t.Fatal("aborted pre-push candidate reported nil error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("aborted candidate did not release")
	}
	if srv.pool.InUse() != 0 || srv.peerIDs.InUse() != 0 {
		t.Fatalf("rollback leaked leases=%d peerIDs=%d", srv.pool.InUse(), srv.peerIDs.InUse())
	}
	srv.sessionsMu.RLock()
	users := len(srv.activeUsers)
	reserved := srv.reservedCount
	srv.sessionsMu.RUnlock()
	if users != 0 || reserved != 0 {
		t.Fatalf("rollback leaked activeUsers=%d reserved=%d", users, reserved)
	}

	// Next client claims the rolled-back sole address and forwards traffic.
	stopClient := connectAndCheckPayload(t, testClientConfig(pki, "tcp", port), serverApp)
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
	stopClient()
}

func TestTunnelMTUMaxBoundaryAndPayloadTCPAndUDP(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			badCfg := testServerConfig(t, pki)
			badCfg.TunnelMTU = maxServerTunnelMTU + 1
			if _, err := NewTCP(badCfg, newCountedListener(t)); !errors.Is(err, ErrConfig) {
				t.Fatalf("TunnelMTU=%d error = %v, want ErrConfig", badCfg.TunnelMTU, err)
			}

			cfg := testServerConfig(t, pki)
			cfg.TunnelMTU = maxServerTunnelMTU
			srv, port, device, serverApp := startTestServer(t, network, cfg)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			c, err := client.New(testClientConfig(pki, network, port))
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Connect(t.Context()); err != nil {
				_ = c.Close()
				t.Fatal(err)
			}
			info, ok := c.ControlInfo()
			if !ok || int(info.Tunnel.MTU) != maxServerTunnelMTU {
				_ = c.Close()
				t.Fatalf("pushed MTU = %d (ok=%t), want %d", info.Tunnel.MTU, ok, maxServerTunnelMTU)
			}
			clientDevice, clientApp := testkit.PacketPipe(4, maxServerTunnelMTU)
			runCtx, runCancel := context.WithCancel(t.Context())
			runDone := make(chan struct{})
			go func() {
				defer close(runDone)
				_ = c.Run(runCtx, clientDevice)
			}()
			defer func() {
				runCancel()
				select {
				case <-runDone:
				case <-time.After(5 * time.Second):
					t.Errorf("client Run did not stop")
				}
				_ = c.Close()
				_ = clientDevice.Close()
				_ = clientApp.Close()
			}()

			// Forward an exact maxServerTunnelMTU IPv4 packet in both directions.
			payload := make([]byte, maxServerTunnelMTU-20)
			for i := range payload {
				payload[i] = byte(i)
			}
			up := ipv4Packet("10.49.0.2", "10.49.0.1", payload)
			if len(up) != maxServerTunnelMTU {
				t.Fatalf("packet length = %d, want %d", len(up), maxServerTunnelMTU)
			}
			if err := clientApp.WritePacket(t.Context(), up); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, maxServerTunnelMTU)
			rCtx, rCancel := context.WithTimeout(t.Context(), 3*time.Second)
			n, err := serverApp.ReadPacket(rCtx, buf)
			rCancel()
			if err != nil || n != maxServerTunnelMTU || !bytes.Equal(buf[20:n], payload) {
				t.Fatalf("upstream max-MTU read = %d %v", n, err)
			}

			down := ipv4Packet("10.49.0.1", "10.49.0.2", payload)
			if err := serverApp.WritePacket(t.Context(), down); err != nil {
				t.Fatal(err)
			}
			rCtx, rCancel = context.WithTimeout(t.Context(), 3*time.Second)
			n, err = clientApp.ReadPacket(rCtx, buf)
			rCancel()
			if err != nil || n != maxServerTunnelMTU || !bytes.Equal(buf[20:n], payload) {
				t.Fatalf("downstream max-MTU read = %d %v", n, err)
			}

			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("server shutdown = %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("server did not stop")
			}
		})
	}
}
