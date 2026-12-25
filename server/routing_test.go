package server

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestServerInboundAndDestinationPacketValidation(t *testing.T) {
	lease := addressLease{
		IPv4:        netip.MustParsePrefix("10.49.0.2/24"),
		GatewayIPv4: netip.MustParseAddr("10.49.0.1"),
		IPv6:        netip.MustParsePrefix("fd00:49::2/64"),
		GatewayIPv6: netip.MustParseAddr("fd00:49::1"),
		Topology:    tunnel.TopologySubnet,
	}
	v4 := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("valid-v4"))
	v6 := ipv6Packet("fd00:49::2", "fd00:49::1", []byte("valid-v6"))
	if !validServerInbound(v4, 1500, lease) || !validServerInbound(v6, 1500, lease) {
		t.Fatal("valid assigned packets rejected")
	}
	if got, ok := packetDestination(v4, 1500); !ok || got != netip.MustParseAddr("10.49.0.1") {
		t.Fatalf("IPv4 destination = %v, %v", got, ok)
	}
	if got, ok := packetDestination(v6, 1500); !ok || got != netip.MustParseAddr("fd00:49::1") {
		t.Fatalf("IPv6 destination = %v, %v", got, ok)
	}

	badIHL := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("bad-ihl"))
	badIHL[0] = 0x44
	ihlPastPacket := make([]byte, 20)
	ihlPastPacket[0] = 0x46
	binary.BigEndian.PutUint16(ihlPastPacket[2:4], 20)
	binary.BigEndian.PutUint16(ihlPastPacket[8:10], 64)
	copy(ihlPastPacket[12:16], netip.MustParseAddr("10.49.0.2").AsSlice())
	copy(ihlPastPacket[16:20], netip.MustParseAddr("10.49.0.1").AsSlice())

	shortTotal := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("short-total"))
	binary.BigEndian.PutUint16(shortTotal[2:4], uint16(len(shortTotal)-1))
	longTotal := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("long-total"))
	binary.BigEndian.PutUint16(longTotal[2:4], uint16(len(longTotal)+1))

	badV6Length := ipv6Packet("fd00:49::2", "fd00:49::1", []byte("bad-v6-length"))
	binary.BigEndian.PutUint16(badV6Length[4:6], uint16(len(badV6Length)-39))
	jumbogramLike := ipv6Packet("fd00:49::2", "fd00:49::1", []byte("jumbo"))
	binary.BigEndian.PutUint16(jumbogramLike[4:6], 0)

	oversizedV4 := ipv4Packet("10.49.0.2", "10.49.0.1", make([]byte, 1500-20+1))
	oversizedV6 := ipv6Packet("fd00:49::2", "fd00:49::1", make([]byte, 1500-40+1))

	for _, tc := range []struct {
		name           string
		packet         []byte
		lease          addressLease
		validStructure bool
	}{
		{"short_ipv4", make([]byte, 19), lease, false},
		{"bad_ihl", badIHL, lease, false},
		{"ihl_past_packet", ihlPastPacket, lease, false},
		{"declared_total_shorter", shortTotal, lease, false},
		{"declared_total_longer", longTotal, lease, false},
		{"unsupported_version", append([]byte{0x55}, make([]byte, 39)...), lease, false},
		{"oversized_ipv4", oversizedV4, lease, false},
		{"spoof_gateway_ipv4", ipv4Packet("10.49.0.1", "10.49.0.1", []byte("spoof")), lease, true},
		{"spoof_other_ipv4", ipv4Packet("10.49.0.3", "10.49.0.1", []byte("spoof")), lease, true},
		{"spoof_unassigned_ipv4", ipv4Packet("10.49.0.99", "10.49.0.1", []byte("spoof")), lease, true},
		{"ipv4_without_lease", v4, addressLease{IPv6: lease.IPv6}, true},
		{"short_ipv6", make([]byte, 39), lease, false},
		{"bad_ipv6_payload_length", badV6Length, lease, false},
		{"unsupported_ipv6_jumbogram", jumbogramLike, lease, false},
		{"oversized_ipv6", oversizedV6, lease, false},
		{"spoof_gateway_ipv6", ipv6Packet("fd00:49::1", "fd00:49::1", []byte("spoof")), lease, true},
		{"spoof_other_ipv6", ipv6Packet("fd00:49::3", "fd00:49::1", []byte("spoof")), lease, true},
		{"spoof_unassigned_ipv6", ipv6Packet("fd00:49::9999", "fd00:49::1", []byte("spoof")), lease, true},
		{"ipv6_without_lease", v6, addressLease{IPv4: lease.IPv4}, true},
		{"ipv4_mapped_ipv6_source", ipv6Packet("::ffff:10.49.0.2", "fd00:49::1", []byte("spoof")), lease, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if validServerInbound(tc.packet, 1500, tc.lease) {
				t.Fatal("invalid inbound packet accepted")
			}
			if got, ok := packetDestination(tc.packet, 1500); ok != tc.validStructure {
				t.Fatalf("packetDestination routed=%v destination=%v, want structure valid=%v", ok, got, tc.validStructure)
			}
		})
	}
}

func TestServerAuthenticatedRoutingRejectsMalformedSpoofReplayAndOversized(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.ClientIPv6 = netip.MustParseAddr("fd00:49::2")
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	raw := dialRawClient(t, "tcp", port, pki)
	t.Cleanup(raw.close)
	raw.sendKeyMethodAndPush(t, "tcp")
	if raw.clientIP != "10.49.0.2" || raw.clientIPv6 != "fd00:49::2" {
		t.Fatalf("raw client addresses = %q / %q", raw.clientIP, raw.clientIPv6)
	}
	gw6 := "fd00:49::1"

	badIHL := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("bad-ihl"))
	badIHL[0] = 0x44
	badTotal := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("bad-total"))
	binary.BigEndian.PutUint16(badTotal[2:4], uint16(len(badTotal)+1))
	badV6Length := ipv6Packet("fd00:49::2", gw6, []byte("bad-v6-total"))
	binary.BigEndian.PutUint16(badV6Length[4:6], uint16(len(badV6Length)))
	jumbogramLike := ipv6Packet("fd00:49::2", gw6, []byte("jumbo"))
	binary.BigEndian.PutUint16(jumbogramLike[4:6], 0)
	oversizedV4 := ipv4Packet("10.49.0.2", "10.49.0.1", make([]byte, 1500-20+1))
	oversizedV6 := ipv6Packet("fd00:49::2", gw6, make([]byte, 1500-40+1))

	invalid := [][]byte{
		make([]byte, 19),
		badIHL,
		badTotal,
		oversizedV4,
		ipv4Packet("10.49.0.1", "10.49.0.1", []byte("spoof-gateway")),
		ipv4Packet("10.49.0.3", "10.49.0.1", []byte("spoof-other")),
		ipv4Packet("10.49.0.99", "10.49.0.1", []byte("spoof-unassigned")),
		make([]byte, 39),
		badV6Length,
		jumbogramLike,
		oversizedV6,
		ipv6Packet(gw6, gw6, []byte("spoof-gateway-v6")),
		ipv6Packet("fd00:49::3", gw6, []byte("spoof-other-v6")),
		ipv6Packet("fd00:49::9999", gw6, []byte("spoof-unassigned-v6")),
		[]byte(data.Keepalive),
	}
	for _, packet := range invalid {
		raw.sendPacket(t, packet)
	}
	validV4 := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("valid-after-invalid"))
	raw.sendPacket(t, validV4)
	readCtx, readCancel := context.WithTimeout(t.Context(), 3*time.Second)
	buf := make([]byte, 2048)
	n, err := serverApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[20:n]) != "valid-after-invalid" {
		t.Fatalf("IPv4 after invalid authenticated frames = %d %q %v", n, buf[20:max(n, 20)], err)
	}

	raw.sendPacket(t, ipv6Packet("fd00:49::2", gw6, []byte("valid-v6-after-invalid")))
	readCtx, readCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = serverApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[40:n]) != "valid-v6-after-invalid" {
		t.Fatalf("IPv6 after invalid authenticated frames = %d %q %v", n, buf[40:max(n, 40)], err)
	}

	// Authenticated duplicate frame: only the first copy is delivered.
	dupPayload := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("duplicate-once"))
	dupFrame, err := raw.channel.Seal(dupPayload)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := raw.raw.WritePacket(t.Context(), dupFrame); err != nil {
			t.Fatal(err)
		}
	}
	raw.sendPacket(t, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("after-duplicate")))
	readCtx, readCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = serverApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[20:n]) != "duplicate-once" {
		t.Fatalf("first duplicate delivery = %d %q %v", n, buf[20:max(n, 20)], err)
	}
	readCtx, readCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = serverApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[20:n]) != "after-duplicate" {
		t.Fatalf("duplicate replay was delivered before sentinel: %d %q %v", n, buf[20:max(n, 20)], err)
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func newRouteTestSession(id uint64, peerID uint32, ipv4, ipv6 netip.Addr, queue int) *serverSession {
	lease := addressLease{Topology: tunnel.TopologySubnet}
	if ipv4.IsValid() {
		lease.IPv4 = netip.PrefixFrom(ipv4, 24)
	}
	if ipv6.IsValid() {
		lease.IPv6 = netip.PrefixFrom(ipv6, 64)
	}
	return &serverSession{
		id: id, peerID: peerID, lease: lease, network: "tcp", remote: "127.0.0.1:1194",
		outbound: make(chan []byte, queue), rotate: make(chan struct{}, 1),
	}
}

func TestServerRouteQueueIsolationUnpublicationAndReuse(t *testing.T) {
	srv := &Server{
		mtu:      1500,
		sessions: map[uint64]*serverSession{},
		byPeerID: map[uint32]*serverSession{},
		byIP:     map[netip.Addr]*serverSession{},
	}
	oldIP := netip.MustParseAddr("10.49.0.2")
	fastIP := netip.MustParseAddr("10.49.0.3")
	slow := newRouteTestSession(1, 1, oldIP, netip.Addr{}, 2)
	fast := newRouteTestSession(2, 2, fastIP, netip.Addr{}, 4)
	for _, sess := range []*serverSession{slow, fast} {
		srv.sessions[sess.id] = sess
		srv.byPeerID[sess.peerID] = sess
		srv.byIP[sess.lease.IPv4.Addr()] = sess
	}

	// Fill one session's bounded outbound queue without blocking routing to
	// another session.
	for i := range 3 {
		srv.routeFromTunnel(ipv4Packet("10.49.0.1", oldIP.String(), []byte{byte(i)}))
	}
	if len(slow.outbound) != 2 {
		t.Fatalf("slow queue length = %d, want 2", len(slow.outbound))
	}
	srv.routeFromTunnel(ipv4Packet("10.49.0.1", fastIP.String(), []byte("fast")))
	select {
	case packet := <-fast.outbound:
		if string(packet[20:]) != "fast" {
			t.Fatalf("fast payload = %q", packet[20:])
		}
	default:
		t.Fatal("healthy session did not receive packet while another queue was full")
	}
	// Unknown destination and malformed local tunnel input are dropped.
	srv.routeFromTunnel(ipv4Packet("10.49.0.1", "10.49.0.99", []byte("unknown")))
	malformed := ipv4Packet("10.49.0.1", fastIP.String(), []byte("bad"))
	binary.BigEndian.PutUint16(malformed[2:4], uint16(len(malformed)+1))
	srv.routeFromTunnel(malformed)
	select {
	case packet := <-fast.outbound:
		t.Fatalf("unexpected forwarded packet for unknown/malformed destination: %x", packet)
	default:
	}

	// A route lookup that obtained the old session before unpublication must
	// be rejected once the old session is marked closed; reuse of the same IP
	// must only serve the new registered owner.
	oldClosed := slow
	srv.sessionsMu.Lock()
	oldClosed.markOutboundClosed()
	delete(srv.byIP, oldIP)
	srv.sessionsMu.Unlock()
	for len(slow.outbound) > 0 {
		<-slow.outbound
	}
	missesBefore := srv.routeMissDrops.Load()
	srv.routeFromTunnel(ipv4Packet("10.49.0.1", oldIP.String(), []byte("old-pointer")))
	if len(slow.outbound) != 0 {
		t.Fatal("closed old session accepted an outbound packet")
	}
	if srv.routeMissDrops.Load() != missesBefore+1 {
		t.Fatal("route miss after unpublication was not counted once")
	}
	queueDropsBefore := oldClosed.outboundQueueDrops.Load()
	if oldClosed.enqueueOutbound(ipv4Packet("10.49.0.1", oldIP.String(), []byte("direct-old"))) {
		t.Fatal("closed old session accepted direct enqueue")
	}
	if oldClosed.outboundQueueDrops.Load() != queueDropsBefore {
		t.Fatalf("closed direct enqueue changed full-queue counter: %d -> %d",
			queueDropsBefore, oldClosed.outboundQueueDrops.Load())
	}

	reused := newRouteTestSession(3, 3, oldIP, netip.Addr{}, 8)
	srv.sessionsMu.Lock()
	srv.sessions[reused.id] = reused
	srv.byPeerID[reused.peerID] = reused
	srv.byIP[oldIP] = reused
	srv.sessionsMu.Unlock()
	missesBefore = srv.routeMissDrops.Load()
	srv.routeSelectedSession(oldClosed, ipv4Packet("10.49.0.1", oldIP.String(), []byte("stale-selected")))
	if srv.routeMissDrops.Load() != missesBefore+1 || len(slow.outbound) != 0 || len(reused.outbound) != 0 {
		t.Fatal("stale selected owner was redirected or not counted as one route miss")
	}
	srv.routeFromTunnel(ipv4Packet("10.49.0.1", oldIP.String(), []byte("new-owner")))
	select {
	case packet := <-reused.outbound:
		if string(packet[20:]) != "new-owner" {
			t.Fatalf("reused owner payload = %q", packet[20:])
		}
	default:
		t.Fatal("new owner did not receive packet after IP reuse")
	}
	if len(slow.outbound) != 0 {
		t.Fatal("reused destination delivered to old session")
	}

	// Concurrent route lookup and unpublication must either enqueue into the
	// currently registered session or drop, never duplicate or redirect.
	concurrentIP := netip.MustParseAddr("10.49.0.4")
	first := newRouteTestSession(4, 4, concurrentIP, netip.Addr{}, 2048)
	srv.sessionsMu.Lock()
	srv.sessions[first.id] = first
	srv.byPeerID[first.peerID] = first
	srv.byIP[concurrentIP] = first
	srv.sessionsMu.Unlock()
	start := make(chan struct{})
	var senders sync.WaitGroup
	for sender := range 4 {
		senders.Go(func() {
			<-start
			for i := range 128 {
				payload := make([]byte, 2)
				binary.BigEndian.PutUint16(payload, uint16(sender*128+i))
				srv.routeFromTunnel(ipv4Packet("10.49.0.1", concurrentIP.String(), payload))
			}
		})
	}
	close(start)
	second := newRouteTestSession(5, 5, concurrentIP, netip.Addr{}, 2048)
	srv.sessionsMu.Lock()
	first.markOutboundClosed()
	delete(srv.byIP, concurrentIP)
	srv.byIP[concurrentIP] = second
	srv.sessions[second.id] = second
	srv.byPeerID[second.peerID] = second
	srv.sessionsMu.Unlock()
	senders.Wait()
	seen := make(map[uint16]int)
	for _, sess := range []*serverSession{first, second} {
		for {
			select {
			case packet := <-sess.outbound:
				marker := binary.BigEndian.Uint16(packet[20:22])
				seen[marker]++
			default:
				goto drained
			}
		}
	drained:
	}
	for marker, count := range seen {
		if count != 1 {
			t.Fatalf("marker %d delivered %d times across session unpublication", marker, count)
		}
	}
	if len(seen) == 0 || len(seen) > 512 {
		t.Fatalf("concurrent route deliveries = %d, want 1..512", len(seen))
	}
}

func TestServerQueuedPayloadDrainedWhenRouteCloses(t *testing.T) {
	sess := newRouteTestSession(1, 1, netip.MustParseAddr("10.49.0.2"), netip.Addr{}, 2)
	if !sess.enqueueOutbound(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("queued"))) ||
		!sess.enqueueOutbound(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("queued2"))) {
		t.Fatal("open session rejected queued outbound packet")
	}
	sess.drainOutbound()
	if len(sess.outbound) != 0 {
		t.Fatalf("outbound queue not drained: %d", len(sess.outbound))
	}
	if sess.enqueueOutbound(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("after-close"))) {
		t.Fatal("closed session accepted outbound after drain")
	}
	if len(sess.outbound) != 0 || sess.outboundQueueDrops.Load() != 0 {
		t.Fatalf("closed drain changed wrong accounting: len=%d fullDrops=%d",
			len(sess.outbound), sess.outboundQueueDrops.Load())
	}
}

func TestServerRoutingDualStackOwnershipSpoofAndDestination(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.AuthMode = CertificateAndPassword
	cfg.DuplicatePolicy = DuplicateAllow
	cfg.MaxSessions = 4
	cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
		return "user:" + req.Username, nil
	}
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	c1 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "u1", "pw", true))
	c2 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "u2", "pw", true))
	c2v4 := c2.info.Tunnel.IPv4.Addr().String()
	gw4 := c1.info.Tunnel.GatewayIPv4.String()
	c1v6 := c1.info.Tunnel.IPv6.Addr().String()
	c2v6 := c2.info.Tunnel.IPv6.Addr().String()
	gw6 := c1.info.Tunnel.GatewayIPv6.String()

	checkDual := func(rc *runningClient, tag string) {
		t.Helper()
		source4 := rc.info.Tunnel.IPv4.Addr().String()
		source6 := rc.info.Tunnel.IPv6.Addr().String()
		gw4 := rc.info.Tunnel.GatewayIPv4.String()
		gw6 := rc.info.Tunnel.GatewayIPv6.String()
		if err := rc.app.WritePacket(t.Context(), ipv4Packet(source4, gw4, []byte(tag+"-v4-up"))); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 2048)
		rCtx, rCancel := context.WithTimeout(t.Context(), 2*time.Second)
		n, err := serverApp.ReadPacket(rCtx, buf)
		rCancel()
		if err != nil || string(buf[20:n]) != tag+"-v4-up" {
			t.Fatalf("%s v4 upstream = %d %q %v", tag, n, buf[min(20, max(n, 0)):max(n, 0)], err)
		}
		if err := serverApp.WritePacket(t.Context(), ipv4Packet(gw4, source4, []byte(tag+"-v4-down"))); err != nil {
			t.Fatal(err)
		}
		rCtx, rCancel = context.WithTimeout(t.Context(), 2*time.Second)
		n, err = rc.app.ReadPacket(rCtx, buf)
		rCancel()
		if err != nil || string(buf[20:n]) != tag+"-v4-down" {
			t.Fatalf("%s v4 downstream = %d %q %v", tag, n, buf[min(20, max(n, 0)):max(n, 0)], err)
		}
		if err := rc.app.WritePacket(t.Context(), ipv6Packet(source6, gw6, []byte(tag+"-v6-up"))); err != nil {
			t.Fatal(err)
		}
		rCtx, rCancel = context.WithTimeout(t.Context(), 2*time.Second)
		n, err = serverApp.ReadPacket(rCtx, buf)
		rCancel()
		if err != nil || string(buf[40:n]) != tag+"-v6-up" {
			t.Fatalf("%s v6 upstream = %d %q %v", tag, n, buf[min(40, max(n, 0)):max(n, 0)], err)
		}
		if err := serverApp.WritePacket(t.Context(), ipv6Packet(gw6, source6, []byte(tag+"-v6-down"))); err != nil {
			t.Fatal(err)
		}
		rCtx, rCancel = context.WithTimeout(t.Context(), 2*time.Second)
		n, err = rc.app.ReadPacket(rCtx, buf)
		rCancel()
		if err != nil || string(buf[40:n]) != tag+"-v6-down" {
			t.Fatalf("%s v6 downstream = %d %q %v", tag, n, buf[min(40, max(n, 0)):max(n, 0)], err)
		}
	}
	checkDual(c1, "c1-initial")
	checkDual(c2, "c2-initial")

	// Spoof another client, the gateway, and unassigned pool addresses.
	for _, spoof := range [][]byte{
		ipv4Packet(c2v4, gw4, []byte("spoof-c2-v4")),
		ipv4Packet(gw4, gw4, []byte("spoof-gw-v4")),
		ipv4Packet("10.49.0.99", gw4, []byte("spoof-pool-v4")),
		ipv6Packet(c2v6, gw6, []byte("spoof-c2-v6")),
		ipv6Packet(gw6, gw6, []byte("spoof-gw-v6")),
		ipv6Packet("fd00:49::9999", gw6, []byte("spoof-pool-v6")),
	} {
		if err := c1.app.WritePacket(t.Context(), spoof); err != nil {
			t.Fatal(err)
		}
	}
	checkDual(c2, "c2-after-spoof")
	checkDual(c1, "c1-after-spoof")

	// Exact destination ownership: unknown destination must not reach any
	// client, and each assigned destination only reaches its owner.
	unknown := ipv4Packet(gw4, "10.49.0.99", []byte("unknown-destination"))
	if err := serverApp.WritePacket(t.Context(), unknown); err != nil {
		t.Fatal(err)
	}
	if err := serverApp.WritePacket(t.Context(), ipv4Packet(gw4, c2v4, []byte("only-c2"))); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	rCtx, rCancel := context.WithTimeout(t.Context(), 2*time.Second)
	n, err := c2.app.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || string(buf[20:n]) != "only-c2" {
		t.Fatalf("c2 exact destination payload = %d %q %v", n, buf[20:max(n, 20)], err)
	}
	dropCtx, dropCancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	if n, err := c1.app.ReadPacket(dropCtx, buf); err == nil {
		dropCancel()
		t.Fatalf("c1 received c2/unknown destination packet: %d %q", n, buf[min(20, max(n, 0)):max(n, 0)])
	}
	dropCancel()
	if err := serverApp.WritePacket(t.Context(), ipv6Packet(gw6, c1v6, []byte("only-c1-v6"))); err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel = context.WithTimeout(t.Context(), 2*time.Second)
	n, err = c1.app.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || string(buf[40:n]) != "only-c1-v6" {
		t.Fatalf("c1 exact IPv6 destination payload = %d %q %v", n, buf[40:max(n, 40)], err)
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestServerRoutingKeepaliveAndDuplicateFramesDoNotCountAsPayload(t *testing.T) {
	// The authenticated raw-client test above verifies keepalive and replay
	// behavior. This unit check ensures packetDestination rejects incomplete
	// and oversized local input without touching routing state.
	if _, ok := packetDestination(nil, 1500); ok {
		t.Fatal("nil local packet routed")
	}
	oversized := ipv4Packet("10.49.0.1", "10.49.0.2", make([]byte, 1500-20+1))
	if _, ok := packetDestination(oversized, 1500); ok {
		t.Fatal("oversized local packet routed")
	}
}
