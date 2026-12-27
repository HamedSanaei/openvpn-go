package server

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func sessionSnapshotByID(t *testing.T, srv *Server, id uint64) SessionSnapshot {
	t.Helper()
	for _, snapshot := range srv.Sessions() {
		if snapshot.ID == id {
			return snapshot
		}
	}
	t.Fatalf("session %d not present in Sessions()", id)
	return SessionSnapshot{}
}

func sessionSnapshotByPeer(t *testing.T, srv *Server, peerID uint32) SessionSnapshot {
	t.Helper()
	for _, snapshot := range srv.Sessions() {
		if snapshot.PeerID == peerID {
			return snapshot
		}
	}
	t.Fatalf("peer %d not present in Sessions()", peerID)
	return SessionSnapshot{}
}

func waitSessionSnapshot(t *testing.T, srv *Server, id uint64, description string, predicate func(SessionSnapshot) bool) SessionSnapshot {
	t.Helper()
	var result SessionSnapshot
	waitForTestCondition(t, 5*time.Second, description, func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.ID == id && predicate(snapshot) {
				result = snapshot
				return true
			}
		}
		return false
	})
	return result
}

func serverSessionStateEmpty(srv *Server) bool {
	srv.sessionsMu.RLock()
	defer srv.sessionsMu.RUnlock()
	if len(srv.sessions) != 0 || srv.reservedCount != 0 || len(srv.activeUsers) != 0 ||
		len(srv.byIP) != 0 || len(srv.byPeerID) != 0 {
		return false
	}
	return srv.pool.InUse() == 0 && srv.peerIDs.InUse() == 0
}

func waitEmptySessionState(t *testing.T, srv *Server, description string) {
	t.Helper()
	waitForTestCondition(t, 3*time.Second, description, func() bool {
		return serverSessionStateEmpty(srv)
	})
}

func TestSessionAccountingExactIPv4IPv6AndSourceDrops(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.AuthMode = CertificateAndPassword
	cfg.MaxSessions = 2
	var closedMu sync.Mutex
	var closed []SessionSnapshot
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) {
		closedMu.Lock()
		closed = append(closed, snapshot)
		closedMu.Unlock()
	}
	cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
		return "acct:" + req.Username, nil
	}
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	rc := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
	var snapshot SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "active session snapshot", func() bool {
		for _, candidate := range srv.Sessions() {
			if candidate.PeerID == rc.info.PeerID {
				snapshot = candidate
				return candidate.Online
			}
		}
		return false
	})
	if snapshot.ID == 0 || snapshot.UserID != "acct:alice" || snapshot.Network != "tcp" ||
		snapshot.IPv4 != rc.info.Tunnel.IPv4.Addr() || snapshot.IPv6 != rc.info.Tunnel.IPv6.Addr() ||
		snapshot.ConnectedAt.IsZero() || !snapshot.EndedAt.IsZero() || snapshot.TerminalReason != "" ||
		snapshot.RXPackets != 0 || snapshot.RXBytes != 0 || snapshot.TXPackets != 0 || snapshot.TXBytes != 0 ||
		snapshot.InvalidPayloadDrops != 0 || snapshot.SourceOwnershipDrops != 0 || snapshot.AuthenticationDrops != 0 {
		t.Fatalf("initial snapshot = %+v", snapshot)
	}

	source4 := rc.info.Tunnel.IPv4.Addr().String()
	gw4 := rc.info.Tunnel.GatewayIPv4.String()
	source6 := rc.info.Tunnel.IPv6.Addr().String()
	gw6 := rc.info.Tunnel.GatewayIPv6.String()
	up4 := ipv4Packet(source4, gw4, []byte("known-ipv4-up"))
	if err := rc.app.WritePacket(t.Context(), up4); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	rCtx, rCancel := context.WithTimeout(t.Context(), 3*time.Second)
	n, err := serverApp.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || !reflect.DeepEqual(buf[:n], up4) {
		t.Fatalf("server IPv4 read = %d %v", n, err)
	}
	snapshot = waitSessionSnapshot(t, srv, snapshot.ID, "IPv4 RX accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 1 && s.RXBytes == uint64(len(up4))
	})
	down4 := ipv4Packet(gw4, source4, []byte("known-ipv4-down"))
	if err := serverApp.WritePacket(t.Context(), down4); err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = rc.app.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || !reflect.DeepEqual(buf[:n], down4) {
		t.Fatalf("client IPv4 read = %d %v", n, err)
	}
	snapshot = waitSessionSnapshot(t, srv, snapshot.ID, "IPv4 TX accounting", func(s SessionSnapshot) bool {
		return s.TXPackets == 1 && s.TXBytes == uint64(len(down4))
	})

	up6 := ipv6Packet(source6, gw6, []byte("known-ipv6-up"))
	if err := rc.app.WritePacket(t.Context(), up6); err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = serverApp.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || !reflect.DeepEqual(buf[:n], up6) {
		t.Fatalf("server IPv6 read = %d %v", n, err)
	}
	down6 := ipv6Packet(gw6, source6, []byte("known-ipv6-down"))
	if err := serverApp.WritePacket(t.Context(), down6); err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = rc.app.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || !reflect.DeepEqual(buf[:n], down6) {
		t.Fatalf("client IPv6 read = %d %v", n, err)
	}
	// Spoofed valid IP packets must not refresh RX or TX payload counters.
	for _, spoof := range [][]byte{
		ipv4Packet(gw4, gw4, []byte("spoof-gw4")),
		ipv4Packet("10.49.0.99", gw4, []byte("spoof-pool4")),
		ipv6Packet(gw6, gw6, []byte("spoof-gw6")),
		ipv6Packet("fd00:49::9999", gw6, []byte("spoof-pool6")),
	} {
		if err := rc.app.WritePacket(t.Context(), spoof); err != nil {
			t.Fatal(err)
		}
	}
	sentinel := ipv4Packet(source4, gw4, []byte("after-spoof"))
	if err := rc.app.WritePacket(t.Context(), sentinel); err != nil {
		t.Fatal(err)
	}
	rCtx, rCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = serverApp.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || !reflect.DeepEqual(buf[:n], sentinel) {
		t.Fatalf("sentinel after spoof = %d %v", n, err)
	}
	snapshot = waitSessionSnapshot(t, srv, snapshot.ID, "dual-stack and source drop accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 3 && s.RXBytes == uint64(len(up4)+len(sentinel)+len(up6)) &&
			s.TXPackets == 2 && s.TXBytes == uint64(len(down4)+len(down6)) &&
			s.SourceOwnershipDrops == 4 && s.InvalidPayloadDrops == 0 && s.AuthenticationDrops == 0
	})
	if snapshot.TerminalReason != "" || !snapshot.Online {
		t.Fatalf("live snapshot after traffic = %+v", snapshot)
	}

	rc.stop()
	waitForTestCondition(t, 5*time.Second, "final session callback", func() bool {
		closedMu.Lock()
		defer closedMu.Unlock()
		return len(closed) == 1
	})
	closedMu.Lock()
	final := closed[0]
	closedMu.Unlock()
	if final.ID != snapshot.ID || final.Online || final.EndedAt.IsZero() || final.TerminalReason == "" ||
		final.RXPackets != snapshot.RXPackets || final.RXBytes != snapshot.RXBytes ||
		final.TXPackets != snapshot.TXPackets || final.TXBytes != snapshot.TXBytes ||
		final.SourceOwnershipDrops != snapshot.SourceOwnershipDrops {
		t.Fatalf("final snapshot = %+v, live = %+v", final, snapshot)
	}
	waitEmptySessionState(t, srv, "completed lifecycle cleanup")
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestSessionAccountingRawKeepaliveReplayInvalidAndDrops(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.ClientIPv6 = netip.MustParseAddr("fd00:49::2")
	cfg.AuthMode = CertificateAndPassword
	cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
		return "acct:" + req.Username, nil
	}
	finalCh := make(chan SessionSnapshot, 2)
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	raw := dialRawClient(t, "tcp", port, pki)
	var closeOnce sync.Once
	closeRaw := func() { closeOnce.Do(raw.close) }
	t.Cleanup(closeRaw)
	raw.sendKeyMethodAndPushWithCredentials(t, "tcp", "alice", "pw")
	var snapshot SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "raw active snapshot", func() bool {
		for _, candidate := range srv.Sessions() {
			snapshot = candidate
			return candidate.Online
		}
		return false
	})
	src4, gw4 := raw.clientIP, raw.gatewayIP
	src6, gw6 := raw.clientIPv6, raw.gatewayIPv6
	if src4 == "" || src6 == "" || gw4 == "" || gw6 == "" {
		t.Fatalf("raw addresses = %q %q %q %q", src4, src6, gw4, gw6)
	}

	validV4 := ipv4Packet(src4, gw4, []byte("raw-valid"))
	raw.sendPacket(t, validV4)
	raw.sendPacket(t, []byte(data.Keepalive))

	badIHL := ipv4Packet(src4, gw4, []byte("bad-ihl"))
	badIHL[0] = 0x44
	badTotal := ipv4Packet(src4, gw4, []byte("bad-total"))
	binary.BigEndian.PutUint16(badTotal[2:4], uint16(len(badTotal)+1))
	badV6 := ipv6Packet(src6, gw6, []byte("bad-v6"))
	binary.BigEndian.PutUint16(badV6[4:6], uint16(len(badV6)))
	jumbo := ipv6Packet(src6, gw6, []byte("jumbo"))
	binary.BigEndian.PutUint16(jumbo[4:6], 0)
	oversizedV4 := ipv4Packet(src4, gw4, make([]byte, 1500-20+1))
	oversizedV6 := ipv6Packet(src6, gw6, make([]byte, 1500-40+1))
	for _, packet := range [][]byte{
		badIHL, badTotal, badV6, jumbo, oversizedV4, oversizedV6,
		ipv4Packet(gw4, gw4, []byte("spoof-gw")),
		ipv4Packet("10.49.0.99", gw4, []byte("spoof-pool")),
		ipv6Packet(gw6, gw6, []byte("spoof-gw6")),
		ipv6Packet("fd00:49::9999", gw6, []byte("spoof-pool6")),
	} {
		raw.sendPacket(t, packet)
	}

	duplicatePacket := ipv4Packet(src4, gw4, []byte("duplicate"))
	dupFrame, err := raw.channel.Seal(duplicatePacket)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := raw.raw.WritePacket(t.Context(), dupFrame); err != nil {
			t.Fatal(err)
		}
	}
	tampered, err := raw.channel.Seal(ipv4Packet(src4, gw4, []byte("tampered")))
	if err != nil {
		t.Fatal(err)
	}
	tampered[len(tampered)-1] ^= 0xff
	if err := raw.raw.WritePacket(t.Context(), tampered); err != nil {
		t.Fatal(err)
	}
	sentinel := ipv6Packet(src6, gw6, []byte("raw-sentinel"))
	raw.sendPacket(t, sentinel)

	readCtx, readCancel := context.WithTimeout(t.Context(), 3*time.Second)
	buf := make([]byte, 2048)
	n, err := serverApp.ReadPacket(readCtx, buf)
	if err != nil || !reflect.DeepEqual(buf[:n], validV4) {
		readCancel()
		t.Fatalf("first valid raw payload = %d %v", n, err)
	}
	n, err = serverApp.ReadPacket(readCtx, buf)
	if err != nil || !reflect.DeepEqual(buf[:n], duplicatePacket) {
		readCancel()
		t.Fatalf("first duplicate-frame payload = %d %v", n, err)
	}
	n, err = serverApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || !reflect.DeepEqual(buf[:n], sentinel) {
		t.Fatalf("sentinel raw payload = %d %v", n, err)
	}
	snapshot = waitSessionSnapshot(t, srv, snapshot.ID, "raw accounting counters", func(s SessionSnapshot) bool {
		return s.RXPackets == 3 && s.RXBytes == uint64(len(validV4)+len(duplicatePacket)+len(sentinel)) &&
			s.TXPackets == 0 && s.TXBytes == 0 &&
			s.InvalidPayloadDrops == 6 && s.SourceOwnershipDrops == 4 && s.AuthenticationDrops == 2
	})
	if snapshot.EarlyRekeyDrops != 0 || snapshot.InboundQueueDrops != 0 || snapshot.OutboundQueueDrops != 0 ||
		snapshot.ForwardingWriteDrops != 0 || snapshot.ShutdownQueueDrops != 0 {
		t.Fatalf("unexpected drop counters = %+v", snapshot)
	}

	closeRaw()
	select {
	case final := <-finalCh:
		if final.ID != snapshot.ID || final.Online || final.EndedAt.IsZero() ||
			final.RXPackets != 3 || final.RXBytes != snapshot.RXBytes ||
			final.InvalidPayloadDrops != 6 || final.SourceOwnershipDrops != 4 || final.AuthenticationDrops != 2 {
			t.Fatalf("raw final snapshot = %+v", final)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("raw session final callback not delivered")
	}
	select {
	case extra := <-finalCh:
		t.Fatalf("duplicate final callback: %+v", extra)
	default:
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestSessionAccountingQueueOverflowShutdownAndFailedWrite(t *testing.T) {
	session := &serverSession{id: 20, peerID: 20, identity: tlscontrol.ServerIdentity{UserID: "u"},
		state: sessionActive, outbound: make(chan []byte, 1)}
	if !session.enqueueOutbound(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("one"))) {
		t.Fatal("open session rejected first enqueue")
	}
	if !session.enqueueOutbound(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("two"))) {
		t.Fatal("full open session was misclassified as closed")
	}
	if session.outboundQueueDrops.Load() != 1 {
		t.Fatalf("outbound queue drops = %d, want 1", session.outboundQueueDrops.Load())
	}
	session.drainOutbound()
	if session.shutdownQueueDrops.Load() != 1 {
		t.Fatalf("shutdown queue drops = %d, want 1", session.shutdownQueueDrops.Load())
	}
	if session.enqueueOutbound(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("closed"))) {
		t.Fatal("closed session was reported as open for routing")
	}
	if session.outboundQueueDrops.Load() != 1 || len(session.outbound) != 0 {
		t.Fatalf("closed enqueue accounting: full drops=%d len=%d",
			session.outboundQueueDrops.Load(), len(session.outbound))
	}
	snapshot := sessionSnapshotLocked(session)
	if snapshot.OutboundQueueDrops != 1 || snapshot.ShutdownQueueDrops != 1 {
		t.Fatalf("unit snapshot drops = %+v", snapshot)
	}

	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	var closedCh = make(chan SessionSnapshot, 4)
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) { closedCh <- snapshot }
	deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() { _ = deviceRaw.Close(); _ = app.Close() })
	failing := &failingWriteTunnel{device: deviceRaw, match: []byte("fail-write"), err: errors.New("tunnel write refused")}
	// Construct the TCP listener explicitly so the test can borrow the wrapper
	// as the server tunnel.
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewTCP(cfg, listener)
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	port := uint16(listener.Addr().(*net.TCPAddr).Port)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, failing) }()

	c1 := startRunningClient(t, testClientConfig(pki, "tcp", port))
	c1IP := c1.info.Tunnel.IPv4.Addr().String()
	c1GW := c1.info.Tunnel.GatewayIPv4.String()
	if err := c1.app.WritePacket(t.Context(), ipv4Packet(c1IP, c1GW, []byte("fail-write"))); err != nil {
		t.Fatal(err)
	}
	var failedSnapshot SessionSnapshot
	select {
	case failedSnapshot = <-closedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("failed-write session did not close")
	}
	if failedSnapshot.Online || failedSnapshot.EndedAt.IsZero() || failedSnapshot.TerminalReason == "" ||
		failedSnapshot.RXPackets != 0 || failedSnapshot.RXBytes != 0 || failedSnapshot.ForwardingWriteDrops != 1 {
		t.Fatalf("failed-write snapshot = %+v", failedSnapshot)
	}
	if failing.failed.Load() != 1 {
		t.Fatalf("failing tunnel calls = %d, want 1", failing.failed.Load())
	}
	c1.stop()
	waitEmptySessionState(t, srv, "failed-write reservation release")
	// The server must remain healthy for a fresh session after a failed write.
	c2 := startRunningClient(t, testClientConfig(pki, "tcp", port))
	waitForTestCondition(t, 3*time.Second, "replacement active session", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == c2.info.PeerID {
				return snapshot.Online
			}
		}
		return false
	})
	if err := app.WritePacket(t.Context(), ipv4Packet("10.49.0.1", c2.info.Tunnel.IPv4.Addr().String(), []byte("down-after-error"))); err != nil {
		t.Fatal(err)
	}
	readCtx, readCancel := context.WithTimeout(t.Context(), 3*time.Second)
	buf := make([]byte, 2048)
	n, err := c2.app.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[20:n]) != "down-after-error" {
		t.Fatalf("downstream after failed session = %d %q %v; sessions=%+v stats=%+v", n, buf[20:max(n, 20)], err, srv.Sessions(), srv.Stats())
	}
	c2.stop()
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestSessionFinalAccountingFreezesStaleRouteEnqueue(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.ClientIP = netip.Addr{}
			cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
			cfg.MaxSessions = 2
			cfg.AuthMode = CertificateAndPassword
			if network == "udp" {
				cfg.PingInterval = time.Second
				cfg.PingTimeout = 2 * time.Second
			}
			cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
				return "acct:" + req.Username, nil
			}
			finalCh := make(chan SessionSnapshot, 4)
			releaseFinal := make(chan struct{})
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(releaseFinal) }) }
			cfg.OnSessionClosed = func(snapshot SessionSnapshot) {
				finalCh <- snapshot
				<-releaseFinal
			}
			srv, port, device, serverApp := startTestServer(t, network, cfg)
			t.Cleanup(release) // runs before server.Close cleanup registered above
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			old := startRunningClient(t, passwordClientConfig(pki, network, port, "alice", "pw", true))
			var oldSnapshot SessionSnapshot
			waitForTestCondition(t, 3*time.Second, "old active session before stale route test", func() bool {
				for _, snapshot := range srv.Sessions() {
					if snapshot.PeerID == old.info.PeerID && snapshot.Online {
						oldSnapshot = snapshot
						return true
					}
				}
				return false
			})
			srv.sessionsMu.RLock()
			var oldSession *serverSession
			for _, candidate := range srv.sessions {
				if candidate.id == oldSnapshot.ID {
					oldSession = candidate
					break
				}
			}
			srv.sessionsMu.RUnlock()
			if oldSession == nil {
				t.Fatal("active old session pointer missing")
			}
			checkBidirectional(t, old, serverApp, "stale-final-before")
			live := waitSessionSnapshot(t, srv, oldSnapshot.ID, "old live accounting before disconnect", func(s SessionSnapshot) bool {
				return s.RXPackets == 1 && s.TXPackets == 1 &&
					s.RXBytes == uint64(20+len("up:stale-final-before")) && s.TXBytes == uint64(20+len("down:stale-final-before"))
			})
			if !srv.DisconnectSession(live.ID) {
				t.Fatal("DisconnectSession rejected old session")
			}
			var final SessionSnapshot
			select {
			case final = <-finalCh:
			case <-time.After(5 * time.Second):
				t.Fatal("gated final callback was not entered")
			}
			if final.ID != live.ID || final.Online || final.EndedAt.IsZero() ||
				final.TerminalReason != "disconnected" ||
				final.RXPackets != live.RXPackets || final.RXBytes != live.RXBytes ||
				final.TXPackets != live.TXPackets || final.TXBytes != live.TXBytes {
				t.Fatalf("final snapshot changed RX/TX or lifecycle: final=%+v live=%+v", final, live)
			}
			// The final callback is still gated; the lifecycle reservation and
			// closing record must remain retained until it returns.
			srv.sessionsMu.RLock()
			reservedWhileGated := srv.reservedCount
			_, recordWhileGated := srv.sessions[final.ID]
			srv.sessionsMu.RUnlock()
			if reservedWhileGated != 1 || !recordWhileGated {
				t.Fatalf("final callback ran after reservation release: reserved=%d record=%t",
					reservedWhileGated, recordWhileGated)
			}
			if current := sessionSnapshotByID(t, srv, final.ID); current != final {
				t.Fatalf("closing snapshot differs from final snapshot:\nclosing=%+v\nfinal=%+v", current, final)
			}

			missesBefore := srv.Stats().RouteMissDrops
			stalePacket := ipv4Packet("10.49.0.1", live.IPv4.String(), []byte("stale-selected-owner"))
			srv.routeSelectedSession(oldSession, stalePacket)
			if got := srv.Stats().RouteMissDrops; got != missesBefore+1 {
				t.Fatalf("stale selected-owner route miss delta = %d, want 1", got-missesBefore)
			}
			if current := sessionSnapshotByID(t, srv, final.ID); current != final {
				t.Fatalf("stale enqueue mutated final accounting:\nbefore=%+v\nafter=%+v", final, current)
			}
			oldSession.outMu.Lock()
			oldQueued := len(oldSession.outbound)
			oldSession.outMu.Unlock()
			if oldQueued != 0 {
				t.Fatalf("closed old session queued stale packet: %d", oldQueued)
			}

			release()
			waitEmptySessionState(t, srv, "finalized old session release")
			old.stop()
			if afterOld := sessionSnapshotLocked(oldSession); afterOld != final {
				t.Fatalf("old session accounting changed after release:\nbefore=%+v\nafter=%+v", final, afterOld)
			}
			select {
			case extra := <-finalCh:
				t.Fatalf("duplicate final callback for old session: %+v", extra)
			default:
			}

			fresh := startRunningClient(t, passwordClientConfig(pki, network, port, "bob", "pw", true))
			if fresh.info.Tunnel.IPv4.Addr() != live.IPv4 {
				t.Fatalf("reused lease address = %v, want %v", fresh.info.Tunnel.IPv4.Addr(), live.IPv4)
			}
			var freshSnapshot SessionSnapshot
			waitForTestCondition(t, 3*time.Second, "fresh active session at reused lease", func() bool {
				for _, snapshot := range srv.Sessions() {
					if snapshot.PeerID == fresh.info.PeerID && snapshot.Online {
						freshSnapshot = snapshot
						return true
					}
				}
				return false
			})
			missesBefore = srv.Stats().RouteMissDrops
			srv.routeSelectedSession(oldSession, ipv4Packet("10.49.0.1", live.IPv4.String(), []byte("stale-after-reuse")))
			if got := srv.Stats().RouteMissDrops; got != missesBefore+1 {
				t.Fatalf("post-reuse stale route miss delta = %d, want 1", got-missesBefore)
			}
			if afterOld := sessionSnapshotLocked(oldSession); afterOld != final {
				t.Fatalf("post-reuse stale enqueue mutated old final accounting:\nbefore=%+v\nafter=%+v", final, afterOld)
			}
			if current := sessionSnapshotByID(t, srv, freshSnapshot.ID); current.RXPackets != 0 ||
				current.RXBytes != 0 || current.TXPackets != 0 || current.TXBytes != 0 ||
				current.OutboundQueueDrops != 0 {
				t.Fatalf("stale old-pointer packet reached reused owner: %+v", current)
			}
			dropCtx, dropCancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			if n, err := fresh.app.ReadPacket(dropCtx, make([]byte, 2048)); err == nil {
				dropCancel()
				t.Fatalf("reused owner received stale packet (%d bytes)", n)
			}
			dropCancel()
			checkBidirectional(t, fresh, serverApp, "fresh-owner-after-reuse")
			// The peer can read its reply before the server's transport
			// write returns and publishes TX. Wait for both publications,
			// then check the exact counts so extra deliveries still fail.
			current := waitSessionSnapshot(t, srv, freshSnapshot.ID, "fresh owner RX/TX publication", func(s SessionSnapshot) bool {
				return s.RXPackets >= 1 && s.TXPackets >= 1
			})
			if current.RXPackets != 1 || current.TXPackets != 1 {
				t.Fatalf("fresh owner accounting = %+v, want RX/TX 1", current)
			}
			if afterOld := sessionSnapshotLocked(oldSession); afterOld != final {
				t.Fatalf("fresh owner traffic mutated old final accounting:\nbefore=%+v\nafter=%+v", final, afterOld)
			}

			fresh.stop()
			select {
			case freshFinal := <-finalCh:
				if freshFinal.ID != freshSnapshot.ID || freshFinal.Online || freshFinal.EndedAt.IsZero() {
					t.Fatalf("fresh final snapshot = %+v", freshFinal)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("fresh owner final callback missing")
			}
			select {
			case extra := <-finalCh:
				t.Fatalf("duplicate final callback: %+v", extra)
			default:
			}
			waitEmptySessionState(t, srv, "fresh owner cleanup")
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
		})
	}
}

type failingWriteTunnel struct {
	device tunnel.PacketConn
	match  []byte
	err    error
	failed atomic.Int32
}

func (f *failingWriteTunnel) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	return f.device.ReadPacket(ctx, dst)
}

func (f *failingWriteTunnel) WritePacket(ctx context.Context, packet []byte) error {
	if len(packet) >= 20+len(f.match) && bytes.Equal(packet[len(packet)-len(f.match):], f.match) {
		f.failed.Add(1)
		return f.err
	}
	return f.device.WritePacket(ctx, packet)
}

func (f *failingWriteTunnel) Close() error { return f.device.Close() }

func TestSessionPolicyInitialDenialRekeyDenialAndDisableRace(t *testing.T) {
	pki := testPKI(t)
	t.Run("initial_denial_cert_only_generic_and_cleanup", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		var allow atomic.Bool
		var policyCalls atomic.Int32
		var seenUser atomic.Value
		cfg.SessionPolicy = func(ctx context.Context, userID string) error {
			policyCalls.Add(1)
			seenUser.Store(userID)
			if err := ctx.Err(); err != nil {
				return err
			}
			if !allow.Load() {
				return errors.New("private policy detail")
			}
			return nil
		}
		finals := make(chan SessionSnapshot, 2)
		cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finals <- snapshot }
		srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx, device) }()

		raw := dialRawClient(t, "tcp", port, pki)
		var rawOnce sync.Once
		closeRaw := func() { rawOnce.Do(raw.close) }
		t.Cleanup(closeRaw)
		raw.sendKeyMethodWithCredentials(t, "tcp", "", "")
		_ = raw.tls.SetReadDeadline(time.Now().Add(3 * time.Second))
		message, err := raw.reader.ReadSlice(0)
		_ = raw.tls.SetReadDeadline(time.Time{})
		if err != nil {
			t.Fatal(err)
		}
		if string(bytes.TrimSuffix(message, []byte{0})) != "AUTH_FAILED" ||
			bytes.Contains(message, []byte("private")) {
			t.Fatalf("policy denial message = %q", message)
		}
		closeRaw()
		waitEmptySessionState(t, srv, "initial policy denial cleanup")
		if policyCalls.Load() != 1 || seenUser.Load().(string) == "" || !strings.HasPrefix(seenUser.Load().(string), "cert:") {
			t.Fatalf("certificate-only policy identity = %v calls=%d", seenUser.Load(), policyCalls.Load())
		}
		select {
		case snapshot := <-finals:
			t.Fatalf("policy-denied pending session produced final callback: %+v", snapshot)
		default:
		}
		allow.Store(true)
		rc := startRunningClient(t, testClientConfig(pki, "tcp", port))
		checkBidirectional(t, rc, serverApp, "cert-policy-allowed")
		rc.stop()
		select {
		case final := <-finals:
			if final.Online || final.ID == 0 || final.TerminalReason == "" {
				t.Fatalf("allowed session final = %+v", final)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("allowed session did not deliver final callback")
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown = %v", err)
		}
	})

	t.Run("rekey_denial_isolated_to_affected_session", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.MaxSessions = 4
		cfg.AuthMode = CertificateAndPassword
		cfg.RekeyInterval = -1
		cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
			return "acct:" + req.Username, nil
		}
		var denyAlice atomic.Bool
		var alicePolicyCalls atomic.Int32
		cfg.SessionPolicy = func(ctx context.Context, userID string) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if userID == "acct:alice" {
				alicePolicyCalls.Add(1)
				if denyAlice.Load() {
					return errors.New("alice disabled")
				}
			}
			return nil
		}
		finalCh := make(chan SessionSnapshot, 4)
		cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
		srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
		var aliceSessionID atomic.Uint64
		var alicePromotions atomic.Int32
		srv.rekeyDone = func(sessionID uint64, _ uint8) {
			if id := aliceSessionID.Load(); id != 0 && sessionID == id {
				alicePromotions.Add(1)
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx, device) }()

		bob := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "bob", "pw", true))
		aliceCfg := passwordClientConfig(pki, "tcp", port, "alice", "pw", true)
		aliceCfg.DisableTimedRekey = false
		aliceCfg.RekeyInterval = time.Second
		alice := startRunningClient(t, aliceCfg)
		waitForTestCondition(t, 3*time.Second, "two active policy sessions", func() bool {
			sessions := srv.Sessions()
			if len(sessions) != 2 {
				return false
			}
			return sessions[0].Online && sessions[1].Online
		})
		for _, snapshot := range srv.Sessions() {
			if snapshot.UserID == "acct:alice" {
				aliceSessionID.Store(snapshot.ID)
			}
		}
		if aliceSessionID.Load() == 0 {
			t.Fatal("alice session snapshot missing")
		}
		checkBidirectional(t, alice, serverApp, "alice-before-policy-rekey")
		checkBidirectional(t, bob, serverApp, "bob-before-policy-rekey")
		denyAlice.Store(true)
		var final SessionSnapshot
		select {
		case final = <-finalCh:
		case <-time.After(5 * time.Second):
			t.Fatal("alice did not close on rekey policy denial")
		}
		if final.UserID != "acct:alice" || final.ID != aliceSessionID.Load() ||
			final.Online || final.TerminalReason != "authentication_failed" ||
			final.RXPackets == 0 || final.TXPackets == 0 {
			t.Fatalf("rekey policy denial final = %+v", final)
		}
		if alicePromotions.Load() != 0 {
			t.Fatalf("rekey policy denial promoted %d keys", alicePromotions.Load())
		}
		if alicePolicyCalls.Load() < 2 {
			t.Fatalf("alice policy calls = %d, want initial+rekey", alicePolicyCalls.Load())
		}
		checkBidirectional(t, bob, serverApp, "bob-after-alice-policy-denial")
		if got := len(srv.Sessions()); got != 1 || srv.pool.InUse() != 1 || srv.peerIDs.InUse() != 1 {
			t.Fatalf("post-policy-denial state: sessions=%d pool=%d peerIDs=%d",
				got, srv.pool.InUse(), srv.peerIDs.InUse())
		}
		// Another alice candidate is denied by policy without being given a new
		// replacement lease while bob remains active.
		alice2, err := client.New(passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
		if err != nil {
			t.Fatal(err)
		}
		err = alice2.Connect(t.Context())
		_ = alice2.Close()
		var typed *client.Error
		if !errors.As(err, &typed) || typed.Code != client.CodeAuthentication {
			t.Fatalf("denied alice reconnect error = %v", err)
		}
		checkBidirectional(t, bob, serverApp, "bob-after-denied-reconnect")
		bob.stop()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown = %v", err)
		}
	})

	t.Run("disable_during_admission_denies_late_success", func(t *testing.T) {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(network, func(t *testing.T) {
				cfg := testServerConfig(t, pki)
				cfg.ClientIP = netip.Addr{}
				cfg.MaxSessions = 2
				cfg.AuthMode = CertificateAndPassword
				if network == "udp" {
					cfg.PingInterval = time.Second
					cfg.PingTimeout = 2 * time.Second
				}
				cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
					if string(req.Password) != "pw" {
						return "", errors.New("bad credentials")
					}
					return "acct:" + req.Username, nil
				}
				var disabled atomic.Bool
				entered := make(chan struct{})
				release := make(chan struct{})
				var releaseOnce sync.Once
				releaseGate := func() { releaseOnce.Do(func() { close(release) }) }
				var gateOnce sync.Once
				cfg.SessionPolicy = func(ctx context.Context, userID string) error {
					if userID != "acct:alice" {
						return nil
					}
					if disabled.Load() {
						return errors.New("private disabled policy detail")
					}
					gateOnce.Do(func() {
						close(entered)
						<-release
						// Deliberately ignore cancellation and return late success.
					})
					return nil
				}
				finals := make(chan SessionSnapshot, 8)
				cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finals <- snapshot }
				srv, port, device, serverApp := startTestServer(t, network, cfg)
				t.Cleanup(releaseGate)
				candidateErrs := make(chan error, 4)
				srv.candidateDone = func(err error) { candidateErrs <- err }
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- srv.Start(ctx, device) }()

				aliceCfg := passwordClientConfig(pki, network, port, "alice", "pw", true)
				aliceCfg.HandshakeTimeout = 2 * time.Second
				alice, err := client.New(aliceCfg)
				if err != nil {
					t.Fatal(err)
				}
				connectDone := make(chan error, 1)
				go func() { connectDone <- alice.Connect(t.Context()) }()
				select {
				case <-entered:
				case <-time.After(3 * time.Second):
					t.Fatal("policy callback was not entered")
				}
				waitForTestCondition(t, 3*time.Second, "authorized pending Alice snapshot", func() bool {
					sessions := srv.Sessions()
					if len(sessions) != 1 {
						return false
					}
					return !sessions[0].Online && sessions[0].ConnectedAt.IsZero() &&
						sessions[0].UserID == "acct:alice"
				})
				disabled.Store(true)
				if got := srv.DisconnectUser("acct:alice"); got != 1 {
					t.Fatalf("DisconnectUser(policy-pending) = %d, want 1", got)
				}
				if got := srv.DisconnectUser("acct:alice"); got != 0 {
					t.Fatalf("repeated DisconnectUser = %d, want 0", got)
				}
				releaseGate()
				select {
				case candidateErr := <-candidateErrs:
					if !errors.Is(candidateErr, ErrSessionDisconnected) {
						t.Fatalf("late-success pending candidate error = %v, want ErrSessionDisconnected", candidateErr)
					}
				case <-time.After(3 * time.Second):
					t.Fatal("late-success pending candidate did not report terminal cause")
				}
				waitEmptySessionState(t, srv, "late-success pending cleanup")
				select {
				case err := <-connectDone:
					if err == nil {
						t.Fatal("late policy success activated a disconnected pending candidate")
					}
				case <-time.After(5 * time.Second):
					t.Fatal("pending candidate did not terminate after late policy success")
				}
				_ = alice.Close()
				select {
				case snapshot := <-finals:
					t.Fatalf("unactivated pending session delivered final callback: %+v", snapshot)
				default:
				}

				// The same disabled identity must be rejected by caller policy on
				// a fresh cooperative handshake with actual generic AUTH_FAILED.
				denied, err := client.New(passwordClientConfig(pki, network, port, "alice", "pw", true))
				if err != nil {
					t.Fatal(err)
				}
				denyCtx, denyCancel := context.WithTimeout(t.Context(), 5*time.Second)
				err = denied.Connect(denyCtx)
				denyCancel()
				_ = denied.Close()
				var typed *client.Error
				if !errors.As(err, &typed) || typed.Code != client.CodeAuthentication {
					t.Fatalf("fresh disabled Alice error = %v, want generic authentication failure", err)
				}
				if strings.Contains(err.Error(), "private disabled policy detail") {
					t.Fatalf("policy detail leaked in denied Alice error: %v", err)
				}
				waitEmptySessionState(t, srv, "disabled fresh Alice denial cleanup")
				select {
				case snapshot := <-finals:
					t.Fatalf("denied fresh Alice produced final callback: %+v", snapshot)
				default:
				}

				bob := startRunningClient(t, passwordClientConfig(pki, network, port, "bob", "pw", true))
				var bobSnapshot SessionSnapshot
				waitForTestCondition(t, 3*time.Second, "Bob active while Alice disabled", func() bool {
					sessions := srv.Sessions()
					if len(sessions) != 1 || !sessions[0].Online {
						return false
					}
					if sessions[0].UserID != "acct:bob" {
						t.Fatalf("unexpected session while Alice disabled: %+v", sessions)
					}
					bobSnapshot = sessions[0]
					return true
				})
				checkBidirectional(t, bob, serverApp, "bob-while-alice-disabled")
				select {
				case snapshot := <-finals:
					t.Fatalf("disabled Alice produced phantom final callback: %+v", snapshot)
				default:
				}

				disabled.Store(false)
				alice2 := startRunningClient(t, passwordClientConfig(pki, network, port, "alice", "pw", true))
				var aliceSnapshot SessionSnapshot
				waitForTestCondition(t, 3*time.Second, "reenabled Alice and Bob active", func() bool {
					sessions := srv.Sessions()
					if len(sessions) != 2 {
						return false
					}
					seen := make(map[string]SessionSnapshot, 2)
					for _, snapshot := range sessions {
						if !snapshot.Online {
							return false
						}
						seen[snapshot.UserID] = snapshot
					}
					var ok bool
					bobSnapshot, ok = seen["acct:bob"]
					if !ok {
						return false
					}
					aliceSnapshot, ok = seen["acct:alice"]
					return ok
				})
				checkBidirectional(t, bob, serverApp, "bob-after-alice-reenabled")
				checkBidirectional(t, alice2, serverApp, "alice-reenabled")

				if got := srv.DisconnectUser("acct:bob"); got != 1 {
					t.Fatalf("DisconnectUser(bob at cleanup) = %d, want 1", got)
				}
				if got := srv.DisconnectUser("acct:alice"); got != 1 {
					t.Fatalf("DisconnectUser(alice at cleanup) = %d, want 1", got)
				}
				seenFinal := make(map[uint64]SessionSnapshot, 2)
				deadline := time.After(5 * time.Second)
				for len(seenFinal) < 2 {
					select {
					case snapshot := <-finals:
						if _, duplicate := seenFinal[snapshot.ID]; duplicate {
							t.Fatalf("duplicate final snapshot for session %d", snapshot.ID)
						}
						seenFinal[snapshot.ID] = snapshot
					case <-deadline:
						t.Fatalf("active final callbacks=%d, want 2", len(seenFinal))
					}
				}
				for _, id := range []uint64{bobSnapshot.ID, aliceSnapshot.ID} {
					final, ok := seenFinal[id]
					if !ok || final.Online || final.EndedAt.IsZero() || final.TerminalReason != "disconnected" {
						t.Fatalf("active session %d final snapshot = %+v (present=%t)", id, final, ok)
					}
				}
				bob.stop()
				alice2.stop()
				waitEmptySessionState(t, srv, "disable race final cleanup")
				select {
				case extra := <-finals:
					t.Fatalf("unexpected extra final snapshot: %+v", extra)
				default:
				}
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("server shutdown = %v", err)
				}
			})
		}
	})
}

func TestSessionPolicyErrorMappingAndPanicDenial(t *testing.T) {
	t.Run("nil_policy_live_and_canceled", func(t *testing.T) {
		s := &Server{}
		if err := s.checkSessionPolicy(t.Context(), "user"); err != nil {
			t.Fatalf("live nil policy = %v", err)
		}
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(ErrSessionDisconnected)
		if err := s.checkSessionPolicy(ctx, "user"); !errors.Is(err, ErrSessionDisconnected) {
			t.Fatalf("canceled nil policy = %v, want terminal cause", err)
		}
	})
	t.Run("live_success_invokes_once", func(t *testing.T) {
		var calls atomic.Int32
		s := &Server{sessionPolicy: func(context.Context, string) error {
			calls.Add(1)
			return nil
		}}
		if err := s.checkSessionPolicy(t.Context(), "user"); err != nil {
			t.Fatalf("live successful policy = %v", err)
		}
		if calls.Load() != 1 {
			t.Fatalf("policy calls = %d, want 1", calls.Load())
		}
	})
	for name, policy := range map[string]SessionPolicy{
		"arbitrary_error": func(context.Context, string) error { return errors.New("sensitive detail") },
		"context_canceled_without_ctx": func(context.Context, string) error {
			return context.Canceled
		},
		"context_deadline_without_ctx": func(context.Context, string) error {
			return context.DeadlineExceeded
		},
		"panic": func(context.Context, string) error {
			panic("sensitive policy panic")
		},
	} {
		t.Run(name, func(t *testing.T) {
			s := &Server{sessionPolicy: policy}
			err := s.checkSessionPolicy(t.Context(), "user")
			if !errors.Is(err, tlscontrol.ErrAuth) {
				t.Fatalf("policy error = %v, want generic ErrAuth", err)
			}
			if strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("policy error leaked detail: %v", err)
			}
		})
	}
	t.Run("pre_canceled_skips_callback", func(t *testing.T) {
		var calls atomic.Int32
		s := &Server{sessionPolicy: func(context.Context, string) error {
			calls.Add(1)
			return nil
		}}
		ctx, cancel := context.WithCancelCause(t.Context())
		cancel(ErrSessionDisconnected)
		if err := s.checkSessionPolicy(ctx, "user"); !errors.Is(err, ErrSessionDisconnected) {
			t.Fatalf("pre-canceled policy = %v, want terminal cause", err)
		}
		if calls.Load() != 0 {
			t.Fatalf("pre-canceled callback calls = %d, want 0", calls.Load())
		}
	})
	for _, tc := range []struct {
		name     string
		deadline bool
		panic    bool
	}{
		{name: "late_nil_after_canceled_context"},
		{name: "late_nil_after_deadline", deadline: true},
		{name: "late_panic_after_canceled_context", panic: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			entered := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce sync.Once
			releaseGate := func() { releaseOnce.Do(func() { close(release) }) }
			t.Cleanup(releaseGate)
			s := &Server{sessionPolicy: func(context.Context, string) error {
				close(entered)
				<-release
				if tc.panic {
					panic("sensitive late policy panic")
				}
				return nil // deliberately return late success
			}}
			var ctx context.Context
			var expire func()
			if tc.deadline {
				manual := newManualDeadlineContext(t.Context())
				ctx = manual
				expire = manual.expire
			} else {
				cancelCtx, cancelCause := context.WithCancelCause(t.Context())
				ctx = cancelCtx
				expire = func() { cancelCause(ErrSessionDisconnected) }
			}
			result := make(chan error, 1)
			go func() { result <- s.checkSessionPolicy(ctx, "user") }()
			select {
			case <-entered:
			case <-time.After(3 * time.Second):
				t.Fatal("policy callback was not entered")
			}
			expire()
			releaseGate()
			var err error
			select {
			case err = <-result:
			case <-time.After(3 * time.Second):
				t.Fatal("policy callback result was not returned")
			}
			if tc.deadline {
				if !errors.Is(err, context.DeadlineExceeded) {
					t.Fatalf("deadline policy result = %v, want DeadlineExceeded", err)
				}
			} else if !errors.Is(err, ErrSessionDisconnected) {
				t.Fatalf("canceled policy result = %v, want terminal cause", err)
			}
			if err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatalf("late policy error leaked or missing: %v", err)
			}
		})
	}
}

func TestSessionFinalCallbackOnServerClose(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	finalCh := make(chan SessionSnapshot, 1)
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	rc := startRunningClient(t, testClientConfig(pki, "tcp", port))
	checkBidirectional(t, rc, serverApp, "server-close-final")
	var snapshot SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "active session before server close", func() bool {
		for _, candidate := range srv.Sessions() {
			if candidate.PeerID == rc.info.PeerID && candidate.Online &&
				candidate.RXPackets == 1 && candidate.TXPackets == 1 {
				snapshot = candidate
				return true
			}
		}
		return false
	})
	if err := srv.Close(); err != nil {
		t.Fatalf("server Close = %v", err)
	}
	select {
	case final := <-finalCh:
		if final.ID != snapshot.ID || final.Online || final.EndedAt.IsZero() ||
			final.TerminalReason != "server_closed" ||
			final.RXPackets != snapshot.RXPackets || final.RXBytes != snapshot.RXBytes ||
			final.TXPackets != snapshot.TXPackets || final.TXBytes != snapshot.TXBytes {
			t.Fatalf("server-close final snapshot = %+v (live=%+v)", final, snapshot)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server-close final callback missing")
	}
	select {
	case extra := <-finalCh:
		t.Fatalf("duplicate server-close final callback: %+v", extra)
	default:
	}
	if err := <-done; !errors.Is(err, ErrClosed) {
		t.Fatalf("server Start after Close = %v, want ErrClosed", err)
	}
	if snapshots := srv.Sessions(); len(snapshots) != 0 {
		t.Fatalf("sessions after server Close = %+v", snapshots)
	}
	rc.stop()
}

func TestSessionDisconnectTargetedConcurrentAndLifecycle(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.AuthMode = CertificateAndPassword
	cfg.DuplicatePolicy = DuplicateAllow
	cfg.MaxSessions = 6
	cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
		return "acct:" + req.Username, nil
	}
	finalCh := make(chan SessionSnapshot, 16)
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	alice1 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
	alice2 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
	bob := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "bob", "pw", true))
	waitForTestCondition(t, 3*time.Second, "three active sessions", func() bool {
		sessions := srv.Sessions()
		if len(sessions) != 3 {
			return false
		}
		for _, snapshot := range sessions {
			if !snapshot.Online {
				return false
			}
		}
		return true
	})
	sessions := srv.Sessions()
	alice1Snap := sessionSnapshotByPeer(t, srv, alice1.info.PeerID)
	alice2Snap := sessionSnapshotByPeer(t, srv, alice2.info.PeerID)
	bobSnap := sessionSnapshotByPeer(t, srv, bob.info.PeerID)
	if alice1Snap.ID == alice2Snap.ID || alice1Snap.ID == bobSnap.ID || alice2Snap.ID == bobSnap.ID ||
		alice1Snap.UserID != "acct:alice" || alice2Snap.UserID != "acct:alice" || bobSnap.UserID != "acct:bob" ||
		alice1Snap.IPv4 == alice2Snap.IPv4 || alice1Snap.PeerID == alice2Snap.PeerID ||
		len(sessions) != 3 {
		t.Fatalf("session identity isolation failed: a1=%+v a2=%+v bob=%+v", alice1Snap, alice2Snap, bobSnap)
	}
	if srv.DisconnectSession(0) || srv.DisconnectSession(999999) {
		t.Fatal("unknown session disconnect accepted")
	}
	// Concurrent repeated disconnect of one session accepts exactly one request.
	var accepted atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			<-start
			if srv.DisconnectSession(alice1Snap.ID) {
				accepted.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("concurrent DisconnectSession accepted %d, want 1", accepted.Load())
	}
	var alice1Final SessionSnapshot
	select {
	case alice1Final = <-finalCh:
	case <-time.After(5 * time.Second):
		t.Fatalf("disconnected session did not deliver final snapshot; sessions=%+v disconnect accepter=%d", srv.Sessions(), accepted.Load())
	}
	if alice1Final.ID != alice1Snap.ID || alice1Final.Online || alice1Final.EndedAt.IsZero() ||
		alice1Final.TerminalReason != "disconnected" {
		t.Fatalf("alice1 final snapshot = %+v", alice1Final)
	}
	if srv.DisconnectSession(alice1Snap.ID) {
		t.Fatal("completed session accepted second disconnect")
	}
	checkBidirectional(t, alice2, serverApp, "alice2-after-alice1-disconnect")
	checkBidirectional(t, bob, serverApp, "bob-after-alice1-disconnect")
	alice1.stop()

	// A new alice session reuses released capacity but gets a fresh ID.
	alice3 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
	waitForTestCondition(t, 3*time.Second, "three active sessions after alice1 replacement", func() bool {
		sessions := srv.Sessions()
		if len(sessions) != 3 {
			return false
		}
		for _, snapshot := range sessions {
			if !snapshot.Online {
				return false
			}
		}
		return true
	})
	alice3Snap := sessionSnapshotByPeer(t, srv, alice3.info.PeerID)
	if alice3Snap.ID == 0 || alice3Snap.ID == alice1Snap.ID || alice3Snap.UserID != "acct:alice" {
		t.Fatalf("replacement session snapshot = %+v", alice3Snap)
	}
	// Disable one identity (alice): all remaining alice sessions are disconnected,
	// while bob and all bob traffic stay unaffected.
	if got := srv.DisconnectUser("acct:alice"); got != 2 {
		t.Fatalf("DisconnectUser(alice) = %d, want 2", got)
	}
	if got := srv.DisconnectUser("acct:alice"); got != 0 {
		t.Fatalf("repeated DisconnectUser(alice) = %d, want 0", got)
	}
	seen := map[uint64]SessionSnapshot{}
	deadline := time.After(5 * time.Second)
	for len(seen) < 2 {
		select {
		case final := <-finalCh:
			if _, duplicate := seen[final.ID]; duplicate {
				t.Fatalf("duplicate final callback for session %d", final.ID)
			}
			seen[final.ID] = final
		case <-deadline:
			t.Fatalf("alice DisconnectUser completed callbacks = %d, want 2", len(seen))
		}
	}
	for id, final := range seen {
		if final.TerminalReason != "disconnected" || final.Online || final.EndedAt.IsZero() ||
			(id != alice2Snap.ID && id != alice3Snap.ID) {
			t.Fatalf("alice DisconnectUser final %d = %+v", id, final)
		}
	}
	checkBidirectional(t, bob, serverApp, "bob-after-alice-user-disconnect")
	alice2.stop()
	alice3.stop()
	waitForTestCondition(t, 3*time.Second, "only bob remains active", func() bool {
		sessions := srv.Sessions()
		return len(sessions) == 1 && sessions[0].ID == bobSnap.ID && sessions[0].Online
	})
	if got := srv.DisconnectUser("acct:bob"); got != 1 {
		t.Fatalf("DisconnectUser(bob) = %d, want 1", got)
	}
	var bobFinal SessionSnapshot
	select {
	case bobFinal = <-finalCh:
	case <-time.After(5 * time.Second):
		t.Fatal("bob final callback missing")
	}
	if bobFinal.ID != bobSnap.ID || bobFinal.TerminalReason != "disconnected" || bobFinal.Online {
		t.Fatalf("bob final snapshot = %+v", bobFinal)
	}
	bob.stop()
	waitEmptySessionState(t, srv, "all disconnected sessions released")
	if srv.DisconnectUser("acct:bob") != 0 || srv.DisconnectSession(bobSnap.ID) {
		t.Fatal("completed identity/session still accepted disconnect")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestSessionPendingDisconnectAndRekeyDisconnect(t *testing.T) {
	pki := testPKI(t)
	t.Run("pending_session_disconnect", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.AuthMode = CertificateAndPassword
		cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
			return "acct:" + req.Username, nil
		}
		finals := make(chan SessionSnapshot, 2)
		cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finals <- snapshot }
		srv, port, device, _ := startTestServer(t, "tcp", cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx, device) }()
		raw := dialRawClient(t, "tcp", port, pki)
		var closeOnce sync.Once
		closeRaw := func() { closeOnce.Do(raw.close) }
		t.Cleanup(closeRaw)
		raw.sendKeyMethodWithCredentials(t, "tcp", "alice", "pw")
		waitForTestCondition(t, 3*time.Second, "authorized pending record", func() bool {
			sessions := srv.Sessions()
			if len(sessions) != 1 {
				return false
			}
			return !sessions[0].Online && sessions[0].ConnectedAt.IsZero() && sessions[0].UserID == "acct:alice"
		})
		pendingID := srv.Sessions()[0].ID
		if !srv.DisconnectSession(pendingID) || srv.DisconnectSession(pendingID) {
			t.Fatal("pending DisconnectSession request accounting incorrect")
		}
		closeRaw()
		waitEmptySessionState(t, srv, "pending disconnect cleanup")
		select {
		case final := <-finals:
			t.Fatalf("pending session produced final callback: %+v", final)
		default:
		}
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown = %v", err)
		}
	})

	t.Run("disconnect_user_during_rekey", func(t *testing.T) {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(network, func(t *testing.T) {
				cfg := testServerConfig(t, pki)
				cfg.ClientIP = netip.Addr{}
				cfg.MaxSessions = 4
				cfg.AuthMode = CertificateAndPassword
				cfg.RekeyInterval = -1
				cfg.PingInterval = time.Second
				cfg.PingTimeout = 2 * time.Second
				cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
					return "acct:" + req.Username, nil
				}
				var disabled atomic.Bool
				rekeyEntered := make(chan struct{}, 1)
				releasePolicy := make(chan struct{})
				var releaseOnce sync.Once
				releaseGate := func() { releaseOnce.Do(func() { close(releasePolicy) }) }
				var gateOnce sync.Once
				var alicePolicyCalls atomic.Int32
				cfg.SessionPolicy = func(ctx context.Context, userID string) error {
					if userID != "acct:alice" {
						return nil
					}
					if alicePolicyCalls.Add(1) == 1 {
						return nil
					}
					gateOnce.Do(func() {
						select {
						case rekeyEntered <- struct{}{}:
						default:
						}
						<-releasePolicy
						// Deliberately ignore cancellation and return late success.
					})
					return nil
				}
				finals := make(chan SessionSnapshot, 8)
				cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finals <- snapshot }
				srv, port, device, serverApp := startTestServer(t, network, cfg)
				t.Cleanup(releaseGate)
				var aliceSessionID atomic.Uint64
				var alicePromotions atomic.Int32
				srv.rekeyDone = func(sessionID uint64, _ uint8) {
					if id := aliceSessionID.Load(); id != 0 && sessionID == id {
						alicePromotions.Add(1)
					}
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- srv.Start(ctx, device) }()

				bob := startRunningClient(t, passwordClientConfig(pki, network, port, "bob", "pw", true))
				aliceCfg := passwordClientConfig(pki, network, port, "alice", "pw", true)
				aliceCfg.DisableTimedRekey = false
				aliceCfg.RekeyInterval = time.Second
				alice := startRunningClient(t, aliceCfg)
				var aliceID, bobID uint64
				waitForTestCondition(t, 3*time.Second, "policy sessions for rekey disconnect", func() bool {
					sessions := srv.Sessions()
					if len(sessions) != 2 {
						return false
					}
					for _, snapshot := range sessions {
						if !snapshot.Online {
							return false
						}
						switch snapshot.UserID {
						case "acct:alice":
							aliceID = snapshot.ID
						case "acct:bob":
							bobID = snapshot.ID
						}
					}
					return aliceID != 0 && bobID != 0
				})
				aliceSessionID.Store(aliceID)
				checkBidirectional(t, alice, serverApp, "alice-before-policy-rekey-disconnect")
				checkBidirectional(t, bob, serverApp, "bob-before-alice-policy-rekey-disconnect")
				select {
				case <-rekeyEntered:
				case <-time.After(5 * time.Second):
					t.Fatal("rekey policy did not block")
				}
				disabled.Store(true)
				if got := srv.DisconnectUser("acct:alice"); got != 1 {
					t.Fatalf("DisconnectUser during rekey = %d, want 1", got)
				}
				if got := srv.DisconnectUser("acct:alice"); got != 0 {
					t.Fatalf("repeated DisconnectUser during rekey = %d, want 0", got)
				}
				releaseGate()
				var final SessionSnapshot
				select {
				case final = <-finals:
				case <-time.After(5 * time.Second):
					t.Fatal("rekey-disconnected alice did not finish")
				}
				if final.ID != aliceID || final.TerminalReason != "disconnected" || final.Online ||
					final.EndedAt.IsZero() || final.RXPackets == 0 || final.TXPackets == 0 {
					t.Fatalf("rekey-disconnect final snapshot = %+v", final)
				}
				if alicePromotions.Load() != 0 {
					t.Fatalf("canceled Alice rekey promoted %d keys", alicePromotions.Load())
				}
				if alicePolicyCalls.Load() < 2 {
					t.Fatalf("alice policy calls = %d, want initial+rekey", alicePolicyCalls.Load())
				}
				select {
				case extra := <-finals:
					t.Fatalf("duplicate final snapshot for rekey-disconnected Alice: %+v", extra)
				default:
				}
				checkBidirectional(t, bob, serverApp, "bob-during-alice-rekey-disconnect")
				alice.stop()
				waitForTestCondition(t, 3*time.Second, "bob remains after rekey disconnect", func() bool {
					sessions := srv.Sessions()
					return len(sessions) == 1 && sessions[0].ID == bobID &&
						sessions[0].UserID == "acct:bob" && sessions[0].Online
				})
				if got := srv.DisconnectUser("acct:bob"); got != 1 {
					t.Fatalf("DisconnectUser(bob cleanup) = %d, want 1", got)
				}
				var bobFinal SessionSnapshot
				select {
				case bobFinal = <-finals:
				case <-time.After(5 * time.Second):
					t.Fatal("bob final callback after rekey disconnect missing")
				}
				if bobFinal.ID != bobID || bobFinal.TerminalReason != "disconnected" || bobFinal.Online {
					t.Fatalf("bob final snapshot = %+v", bobFinal)
				}
				select {
				case extra := <-finals:
					t.Fatalf("unexpected extra final snapshot: %+v", extra)
				default:
				}
				bob.stop()
				waitEmptySessionState(t, srv, "rekey disconnect final cleanup")
				if disabled.Load() != true {
					t.Fatal("disabled flag unexpectedly cleared during rekey test")
				}
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("server shutdown = %v", err)
				}
			})
		}
	})
}

func TestSessionAccountingRekeyContinuity(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.ClientIP = netip.Addr{}
			cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
			cfg.AuthMode = CertificateAndPassword
			cfg.MaxSessions = 2
			cfg.RekeyInterval = -1
			cfg.PingInterval = time.Second
			cfg.PingTimeout = 2 * time.Second
			cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
				return "acct:" + req.Username, nil
			}
			finalCh := make(chan SessionSnapshot, 2)
			cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
			srv, port, device, serverApp := startTestServer(t, network, cfg)
			rekeys := make(chan uint64, 8)
			srv.rekeyDone = func(sessionID uint64, _ uint8) {
				select {
				case rekeys <- sessionID:
				default:
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			clientCfg := passwordClientConfig(pki, network, port, "alice", "pw", true)
			clientCfg.DisableTimedRekey = false
			clientCfg.RekeyInterval = time.Second
			rc := startRunningClient(t, clientCfg)
			var initial SessionSnapshot
			waitForTestCondition(t, 5*time.Second, "initial active accounting session", func() bool {
				for _, snapshot := range srv.Sessions() {
					if snapshot.PeerID == rc.info.PeerID && snapshot.Online {
						initial = snapshot
						return true
					}
				}
				return false
			})
			if initial.ID == 0 {
				t.Fatal("initial session ID missing")
			}
			checkBidirectional(t, rc, serverApp, "rekey-before")
			before := waitSessionSnapshot(t, srv, initial.ID, "counters before rekey", func(s SessionSnapshot) bool {
				return s.RXPackets == 1 && s.TXPackets == 1
			})
			select {
			case sessionID := <-rekeys:
				if sessionID != initial.ID {
					t.Fatalf("rekey reported session ID %d, want %d", sessionID, initial.ID)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("client-initiated rekey did not complete")
			}
			afterRekey := sessionSnapshotByID(t, srv, initial.ID)
			if !afterRekey.Online || afterRekey.ID != initial.ID ||
				!afterRekey.ConnectedAt.Equal(initial.ConnectedAt) ||
				afterRekey.RXPackets != before.RXPackets || afterRekey.RXBytes != before.RXBytes ||
				afterRekey.TXPackets != before.TXPackets || afterRekey.TXBytes != before.TXBytes ||
				afterRekey.AuthenticationDrops != 0 || afterRekey.EarlyRekeyDrops != 0 {
				t.Fatalf("snapshot changed across rekey: initial=%+v before=%+v after=%+v", initial, before, afterRekey)
			}
			checkBidirectional(t, rc, serverApp, "rekey-after")
			finalLive := waitSessionSnapshot(t, srv, initial.ID, "counters after rekey traffic", func(s SessionSnapshot) bool {
				return s.RXPackets == 2 && s.TXPackets == 2
			})
			wantRX := uint64(20 + len("up:rekey-before") + 20 + len("up:rekey-after"))
			wantTX := uint64(20 + len("down:rekey-before") + 20 + len("down:rekey-after"))
			if finalLive.RXBytes != wantRX || finalLive.TXBytes != wantTX {
				t.Fatalf("bytes across rekey = RX %d TX %d, want %d/%d",
					finalLive.RXBytes, finalLive.TXBytes, wantRX, wantTX)
			}
			rc.stop()
			var final SessionSnapshot
			select {
			case final = <-finalCh:
			case <-time.After(5 * time.Second):
				t.Fatal("final snapshot after rekey missing")
			}
			if final.ID != initial.ID || final.Online || final.EndedAt.IsZero() ||
				final.RXPackets != 2 || final.RXBytes != wantRX ||
				final.TXPackets != 2 || final.TXBytes != wantTX ||
				!final.ConnectedAt.Equal(initial.ConnectedAt) {
				t.Fatalf("final snapshot after rekey = %+v", final)
			}
			select {
			case extra := <-finalCh:
				t.Fatalf("duplicate final snapshot after rekey: %+v", extra)
			default:
			}
			waitEmptySessionState(t, srv, "rekey session cleanup")
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
		})
	}
}

func TestSessionConcurrentSnapshotsAndDisconnect(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.AuthMode = CertificateAndPassword
	cfg.DuplicatePolicy = DuplicateAllow
	cfg.MaxSessions = 6
	cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
		return "acct:" + req.Username, nil
	}
	finalCh := make(chan SessionSnapshot, 8)
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	alice1 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
	alice2 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
	bob := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "bob", "pw", true))
	waitForTestCondition(t, 3*time.Second, "three active sessions for concurrent snapshots", func() bool {
		sessions := srv.Sessions()
		if len(sessions) != 3 {
			return false
		}
		for _, snapshot := range sessions {
			if !snapshot.Online {
				return false
			}
		}
		return true
	})
	alice1ID := sessionSnapshotByPeer(t, srv, alice1.info.PeerID).ID
	alice2ID := sessionSnapshotByPeer(t, srv, alice2.info.PeerID).ID
	bobID := sessionSnapshotByPeer(t, srv, bob.info.PeerID).ID

	statsCtx, stopStats := context.WithCancel(t.Context())
	statsDone := make(chan struct{})
	var snapshotReads atomic.Int64
	var statsErr atomic.Value
	go func() {
		defer close(statsDone)
		type seenCounters struct {
			rxPackets, rxBytes, txPackets, txBytes uint64
			userID                                 string
			peerID                                 uint32
		}
		seen := make(map[uint64]seenCounters)
		ended := make(map[uint64]SessionSnapshot)
		for statsCtx.Err() == nil {
			snapshots := srv.Sessions()
			for i, snapshot := range snapshots {
				if i != 0 && snapshot.ID <= snapshots[i-1].ID {
					statsErr.Store("Sessions() is not ordered by strictly increasing ID")
					return
				}
				if snapshot.Online && snapshot.ConnectedAt.IsZero() {
					statsErr.Store("online session has zero ConnectedAt")
					return
				}
				if previous, ok := ended[snapshot.ID]; ok {
					if snapshot.RXPackets < previous.RXPackets || snapshot.RXBytes < previous.RXBytes ||
						snapshot.TXPackets < previous.TXPackets || snapshot.TXBytes < previous.TXBytes ||
						snapshot.Online || snapshot.EndedAt.IsZero() {
						statsErr.Store("terminal snapshot regressed or became online")
						return
					}
				}
				if prior, ok := seen[snapshot.ID]; ok {
					if snapshot.RXPackets < prior.rxPackets || snapshot.RXBytes < prior.rxBytes ||
						snapshot.TXPackets < prior.txPackets || snapshot.TXBytes < prior.txBytes ||
						snapshot.UserID != prior.userID || snapshot.PeerID != prior.peerID {
						statsErr.Store("live snapshot counters regressed or identity changed")
						return
					}
				}
				seen[snapshot.ID] = seenCounters{
					rxPackets: snapshot.RXPackets, rxBytes: snapshot.RXBytes,
					txPackets: snapshot.TXPackets, txBytes: snapshot.TXBytes,
					userID: snapshot.UserID, peerID: snapshot.PeerID,
				}
				if !snapshot.Online && !snapshot.EndedAt.IsZero() {
					ended[snapshot.ID] = snapshot
				}
			}
			_ = srv.Stats()
			snapshotReads.Add(1)
		}
	}()

	if !srv.DisconnectSession(alice1ID) {
		t.Fatal("DisconnectSession(alice1) rejected")
	}
	// Traffic and snapshots continue concurrently while one session shuts down.
	for i := 0; i < 4; i++ {
		checkBidirectional(t, bob, serverApp, "bob-concurrent-snapshots")
	}
	var alice1Final SessionSnapshot
	select {
	case alice1Final = <-finalCh:
	case <-time.After(5 * time.Second):
		t.Fatal("alice1 final snapshot missing")
	}
	if alice1Final.ID != alice1ID || alice1Final.TerminalReason != "disconnected" {
		t.Fatalf("alice1 final = %+v", alice1Final)
	}
	if got := srv.DisconnectUser("acct:alice"); got != 1 {
		t.Fatalf("DisconnectUser(alice) = %d, want 1 (alice2 only)", got)
	}
	var alice2Final SessionSnapshot
	select {
	case alice2Final = <-finalCh:
	case <-time.After(5 * time.Second):
		t.Fatal("alice2 final snapshot missing")
	}
	if alice2Final.ID != alice2ID || alice2Final.TerminalReason != "disconnected" {
		t.Fatalf("alice2 final = %+v", alice2Final)
	}
	checkBidirectional(t, bob, serverApp, "bob-after-concurrent-disconnect")
	stopStats()
	<-statsDone
	if value := statsErr.Load(); value != nil {
		t.Fatal(value)
	}
	if snapshotReads.Load() == 0 {
		t.Fatal("concurrent snapshot reader made no observations")
	}
	if bobSnapshot := sessionSnapshotByID(t, srv, bobID); !bobSnapshot.Online || bobSnapshot.TerminalReason != "" {
		t.Fatalf("bob snapshot affected by alice disconnect: %+v", bobSnapshot)
	}
	alice1.stop()
	alice2.stop()
	bob.stop()
	waitEmptySessionState(t, srv, "concurrent stats disconnect cleanup")
	seenFinal := map[uint64]bool{alice1ID: true, alice2ID: true}
	for len(seenFinal) < 3 {
		select {
		case final := <-finalCh:
			if seenFinal[final.ID] {
				t.Fatalf("duplicate final callback for %d", final.ID)
			}
			seenFinal[final.ID] = true
		case <-time.After(5 * time.Second):
			t.Fatalf("missing bob final callback; saw %v", seenFinal)
		}
	}
	if !seenFinal[bobID] {
		t.Fatal("bob final callback missing")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestServerStatsInvalidTunnelAndRouteMiss(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	srv, _, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	badPayload := ipv4Packet("10.49.0.1", "10.49.0.99", []byte("bad-total-length"))
	binary.BigEndian.PutUint16(badPayload[2:4], uint16(len(badPayload)+1))
	for _, packet := range [][]byte{
		{0x60}, // truncated IPv6 header
		badPayload,
		ipv4Packet("10.49.0.1", "10.49.0.99", []byte("route-miss")),
	} {
		if err := serverApp.WritePacket(t.Context(), packet); err != nil {
			t.Fatal(err)
		}
	}
	waitForTestCondition(t, 3*time.Second, "server tunnel drop accounting", func() bool {
		stats := srv.Stats()
		return stats.InvalidTunnelInputDrops == 2 && stats.RouteMissDrops == 1 &&
			stats.SessionCallbackFailures == 0
	})
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}

func TestSessionFinalCallbackConcurrencyPanicDetachedAndNoGrowth(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.MaxSessions = 4
	cfg.DuplicatePolicy = DuplicateAllow
	var srv *Server
	var callbackMu sync.Mutex
	callbackCounts := make(map[uint64]int)
	var panicID atomic.Uint64
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) {
		// Callback executes outside internal locks and receives detached values.
		_ = srv.Sessions()
		_ = srv.Stats()
		if snapshot.ID == 0 || snapshot.UserID == "" || snapshot.EndedAt.IsZero() || snapshot.Online {
			panic("snapshot sanity panic only if malformed")
		}
		callbackMu.Lock()
		callbackCounts[snapshot.ID]++
		callbackMu.Unlock()
		if snapshot.ID == panicID.Load() {
			panic("synthetic callback failure")
		}
	}
	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	clients := make([]*runningClient, 4)
	for i := range clients {
		clients[i] = startRunningClient(t, testClientConfig(pki, "tcp", port))
	}
	waitForTestCondition(t, 5*time.Second, "four active concurrent callback sessions", func() bool {
		sessions := srv.Sessions()
		if len(sessions) != 4 {
			return false
		}
		for _, snapshot := range sessions {
			if !snapshot.Online {
				return false
			}
		}
		return true
	})
	ids := make([]uint64, len(clients))
	for i, rc := range clients {
		ids[i] = sessionSnapshotByPeer(t, srv, rc.info.PeerID).ID
	}
	panicID.Store(ids[0])

	// Close all four sessions simultaneously so callbacks actually execute
	// concurrently; one callback panics and must be recovered exactly once.
	var accepted atomic.Int32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for _, id := range ids {
		id := id
		wg.Go(func() {
			<-start
			if srv.DisconnectSession(id) {
				accepted.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	if accepted.Load() != int32(len(ids)) {
		t.Fatalf("concurrent DisconnectSession accepted %d, want %d", accepted.Load(), len(ids))
	}
	waitForTestCondition(t, 5*time.Second, "concurrent callbacks completed and sessions removed", func() bool {
		if !serverSessionStateEmpty(srv) {
			return false
		}
		callbackMu.Lock()
		defer callbackMu.Unlock()
		if len(callbackCounts) != len(ids) {
			return false
		}
		for _, id := range ids {
			if callbackCounts[id] != 1 {
				return false
			}
		}
		return true
	})
	stats := srv.Stats()
	if stats.SessionCallbackFailures != 1 {
		t.Fatalf("callback failure counter = %d, want 1", stats.SessionCallbackFailures)
	}
	for _, rc := range clients {
		rc.stop()
	}

	// Server remains healthy after callback panic cleanup; final callback
	// synchronization uses actual lifecycle removal, not callback entry.
	healthy := startRunningClient(t, testClientConfig(pki, "tcp", port))
	var healthyID uint64
	waitForTestCondition(t, 3*time.Second, "healthy session after callback panic", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == healthy.info.PeerID && snapshot.Online {
				healthyID = snapshot.ID
				return true
			}
		}
		return false
	})
	if healthyID == 0 || healthyID == panicID.Load() {
		t.Fatalf("healthy session ID = %d, panicID=%d", healthyID, panicID.Load())
	}
	checkBidirectional(t, healthy, serverApp, "healthy-after-callback-panic")
	healthy.stop()
	waitForTestCondition(t, 5*time.Second, "no completed session registry growth", func() bool {
		if !serverSessionStateEmpty(srv) {
			return false
		}
		callbackMu.Lock()
		defer callbackMu.Unlock()
		return len(callbackCounts) == len(ids)+1 && callbackCounts[healthyID] == 1
	})
	if got := srv.Stats().SessionCallbackFailures; got != 1 {
		t.Fatalf("callback failure counter after healthy session = %d, want 1", got)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
}
