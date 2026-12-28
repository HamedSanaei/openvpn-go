package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type udpTransportRead struct {
	data []byte
	err  error
}

type switchableUDPEndpoint struct {
	conn transport.PacketConn
	stop chan struct{}
	once sync.Once
}

type switchableUDPTransport struct {
	ctx     context.Context
	cancel  context.CancelFunc
	network string
	address string
	limit   int

	writeMu sync.Mutex
	mu      sync.Mutex
	active  *switchableUDPEndpoint
	closed  bool
	closedC chan struct{}
	reads   chan udpTransportRead
	wg      sync.WaitGroup

	closeOnce sync.Once
}

func newSwitchableUDPTransport(network, address string, conn transport.PacketConn) *switchableUDPTransport {
	ctx, cancel := context.WithCancel(context.Background())
	t := &switchableUDPTransport{
		ctx: ctx, cancel: cancel, network: network, address: address,
		limit: transport.DefaultPacketSize, closedC: make(chan struct{}),
		reads: make(chan udpTransportRead, 64),
	}
	t.active = t.addEndpoint(conn)
	return t
}

func cloneUDPAddrForTest(addr *net.UDPAddr) *net.UDPAddr {
	if addr == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), addr.IP...), Port: addr.Port, Zone: addr.Zone}
}

func (t *switchableUDPTransport) addEndpoint(conn transport.PacketConn) *switchableUDPEndpoint {
	ep := &switchableUDPEndpoint{conn: conn, stop: make(chan struct{})}
	t.wg.Add(1)
	go func() {
		defer t.wg.Done()
		buffer := make([]byte, t.limit)
		for {
			n, err := conn.ReadPacket(t.ctx, buffer)
			if err != nil {
				select {
				case <-ep.stop:
					return
				case <-t.ctx.Done():
					return
				default:
				}
				select {
				case t.reads <- udpTransportRead{err: err}:
				case <-t.ctx.Done():
				}
				return
			}
			if n <= 0 {
				continue
			}
			data := bytes.Clone(buffer[:n])
			select {
			case t.reads <- udpTransportRead{data: data}:
			case <-ep.stop:
				return
			case <-t.ctx.Done():
				return
			}
		}
	}()
	return ep
}

func (t *switchableUDPTransport) closeEndpoint(ep *switchableUDPEndpoint) {
	if ep == nil {
		return
	}
	ep.once.Do(func() {
		close(ep.stop)
		_ = ep.conn.Close()
	})
}

func (t *switchableUDPTransport) switchEndpoint(local *net.UDPAddr) error {
	t.mu.Lock()
	network, address := t.network, t.address
	t.mu.Unlock()
	return t.switchEndpointTo(network, address, local)
}

func (t *switchableUDPTransport) switchEndpointTo(network, address string, local *net.UDPAddr) error {
	dialer := (transport.SocketDialer{MaxPacketSize: t.limit}).WithLocalAddr(cloneUDPAddrForTest(local))
	conn, err := dialer.DialPacket(t.ctx, network, address)
	if err != nil {
		return err
	}
	next := t.addEndpoint(conn)
	t.writeMu.Lock()
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		t.writeMu.Unlock()
		t.closeEndpoint(next)
		return net.ErrClosed
	}
	previous := t.active
	t.active = next
	t.network, t.address = network, address
	t.mu.Unlock()
	t.writeMu.Unlock()
	t.closeEndpoint(previous)
	return nil
}

func (t *switchableUDPTransport) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	select {
	case <-t.closedC:
		return 0, net.ErrClosed
	default:
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-t.closedC:
		return 0, net.ErrClosed
	case result := <-t.reads:
		if result.err != nil {
			return 0, result.err
		}
		if len(result.data) > len(dst) {
			return 0, io.ErrShortBuffer
		}
		return copy(dst, result.data), nil
	}
}

func (t *switchableUDPTransport) WritePacket(ctx context.Context, packet []byte) error {
	t.writeMu.Lock()
	defer t.writeMu.Unlock()
	t.mu.Lock()
	if t.closed || t.active == nil {
		t.mu.Unlock()
		return net.ErrClosed
	}
	conn := t.active.conn
	t.mu.Unlock()
	return conn.WritePacket(ctx, packet)
}

func (t *switchableUDPTransport) Close() error {
	t.closeOnce.Do(func() {
		t.mu.Lock()
		t.closed = true
		close(t.closedC)
		active := t.active
		t.active = nil
		t.mu.Unlock()
		t.cancel()
		t.closeEndpoint(active)
		t.wg.Wait()
	})
	return nil
}

type switchableUDPDialer struct {
	mu        sync.Mutex
	local     *net.UDPAddr
	transport *switchableUDPTransport
}

func newSwitchableUDPDialer(local *net.UDPAddr) *switchableUDPDialer {
	return &switchableUDPDialer{local: cloneUDPAddrForTest(local)}
}

func (d *switchableUDPDialer) DialPacket(ctx context.Context, network, address string) (transport.PacketConn, error) {
	d.mu.Lock()
	local := cloneUDPAddrForTest(d.local)
	d.mu.Unlock()
	dialer := (transport.SocketDialer{MaxPacketSize: transport.DefaultPacketSize}).WithLocalAddr(local)
	conn, err := dialer.DialPacket(ctx, network, address)
	if err != nil {
		return nil, err
	}
	tr := newSwitchableUDPTransport(network, address, conn)
	d.mu.Lock()
	d.transport = tr
	d.mu.Unlock()
	return tr, nil
}

func (d *switchableUDPDialer) controller(t *testing.T) *switchableUDPTransport {
	t.Helper()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.transport == nil {
		t.Fatal("switchable UDP dialer has no transport")
	}
	return d.transport
}

func startFloatRunningServer(t *testing.T, network string, cfg Config) (*Server, uint16, *runningAuthServer, tunnel.PacketConn) {
	t.Helper()
	srv, port, device, serverApp := startTestServer(t, network, cfg)
	running := startAuthTestServer(t, srv, device)
	return srv, port, running, serverApp
}

func floatPeerRemote(t *testing.T, peer *udpPeer) *net.UDPAddr {
	t.Helper()
	peer.dispatcher.mu.Lock()
	defer peer.dispatcher.mu.Unlock()
	addr, ok := peer.remote.(*net.UDPAddr)
	if !ok || addr == nil {
		t.Fatalf("peer remote is %T, want *net.UDPAddr", peer.remote)
	}
	return cloneUDPAddrForTest(addr)
}

func waitFloatStats(t *testing.T, srv *Server, description string, predicate func(ServerStats) bool) ServerStats {
	t.Helper()
	var result ServerStats
	waitForTestCondition(t, 3*time.Second, description, func() bool {
		result = srv.Stats()
		return predicate(result)
	})
	return result
}

func startUDPTestServerWithConfig(t *testing.T, network, address string, cfg Config) (*Server, uint16, *countedTunnel, tunnel.PacketConn) {
	t.Helper()
	socket, err := net.ListenPacket(network, address)
	if err != nil {
		t.Skipf("%s outer UDP socket unavailable: %v", network, err)
	}
	port := uint16(socket.LocalAddr().(*net.UDPAddr).Port)
	srv, err := NewUDP(cfg, socket)
	if err != nil {
		_ = socket.Close()
		t.Fatal(err)
	}
	deviceRaw, app := testkit.PacketPipe(16, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = app.Close()
	})
	device := &countedTunnel{PacketConn: deviceRaw}
	t.Cleanup(func() { _ = srv.Close() })
	return srv, port, device, app
}

func floatFreeUDPAddr(t *testing.T, network string, ip net.IP) *net.UDPAddr {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip, Port: 0})
	if err != nil {
		t.Skipf("%s local address %v unavailable: %v", network, ip, err)
	}
	addr := cloneUDPAddrForTest(conn.LocalAddr().(*net.UDPAddr))
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	return addr
}

func sameSessionIdentity(a, b SessionSnapshot) bool {
	return a.ID == b.ID && a.UserID == b.UserID && a.PeerID == b.PeerID &&
		a.IPv4 == b.IPv4 && a.IPv6 == b.IPv6 && a.ConnectedAt.Equal(b.ConnectedAt)
}

func TestUDPFloatPreservesSessionIdentityAndAccounting(t *testing.T) {
	pki := testPKI(t)
	t.Run("udp4_port_rebind_and_identity", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
		cfg.MaxSessions = 4
		cfg.AllowUDPFloat = true
		cfg.AuthMode = CertificateAndPassword
		var authCalls atomic.Int32
		cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
			if string(req.Password) != "pw" {
				return "", errors.New("bad password")
			}
			authCalls.Add(1)
			return "acct:" + req.Username, nil
		}
		finalCh := make(chan SessionSnapshot, 4)
		cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
		srv, port, device, serverApp := startUDPTestServerWithConfig(t, "udp4", "127.0.0.1:0", cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx, device) }()

		dialer := newSwitchableUDPDialer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		clientCfg := passwordClientConfig(pki, "udp", port, "alice", "pw", true)
		clientCfg.Dialer = dialer
		rc := startRunningClient(t, clientCfg)
		tr := dialer.controller(t)

		var initial SessionSnapshot
		waitForTestCondition(t, 3*time.Second, "float session active", func() bool {
			for _, snapshot := range srv.Sessions() {
				if snapshot.PeerID == rc.info.PeerID && snapshot.Online {
					initial = snapshot
					return true
				}
			}
			return false
		})
		checkBidirectional(t, rc, serverApp, "before-port-float")
		_, originalPeer := floatSessionPeer(t, srv, rc.info.PeerID)
		originalDestination := floatPeerDestination(t, originalPeer)
		before := waitSessionSnapshot(t, srv, initial.ID, "accounting before UDP float", func(s SessionSnapshot) bool {
			return s.RXPackets == 1 && s.TXPackets == 1
		})
		portAddr := floatFreeUDPAddr(t, "udp4", net.IPv4(127, 0, 0, 1))
		if portAddr.String() == originalDestination {
			t.Skipf("allocated unchanged client port %v", portAddr)
		}
		if err := tr.switchEndpoint(portAddr); err != nil {
			t.Fatalf("switch client UDP source port: %v", err)
		}
		checkBidirectional(t, rc, serverApp, "after-port-float")
		stats := waitFloatStats(t, srv, "authenticated port migration", func(stats ServerStats) bool {
			return stats.UDPFloatMigrations == 1
		})
		waitForTestCondition(t, 3*time.Second, "port migration recorded on selected peer", func() bool {
			_, currentPeer := floatSessionPeer(t, srv, rc.info.PeerID)
			return currentPeer == originalPeer && floatPeerDestination(t, currentPeer) == portAddr.String()
		})
		if stats.UDPFloatChecks < 1 || stats.UDPFloatDrops != 0 {
			t.Fatalf("unexpected float stats after migration: %+v", stats)
		}
		after := waitSessionSnapshot(t, srv, initial.ID, "accounting after UDP float", func(s SessionSnapshot) bool {
			return s.RXPackets == 2 && s.TXPackets == 2
		})
		if !sameSessionIdentity(before, after) || after.RXBytes <= before.RXBytes || after.TXBytes <= before.TXBytes {
			t.Fatalf("session identity/accounting changed across float:\nbefore=%+v\nafter=%+v", before, after)
		}
		if len(srv.Sessions()) != 1 || authCalls.Load() != 1 {
			t.Fatalf("float created a replacement session/auth: sessions=%+v authCalls=%d", srv.Sessions(), authCalls.Load())
		}
		select {
		case snapshot := <-finalCh:
			t.Fatalf("unexpected final callback during float: %+v", snapshot)
		default:
		}

		// A later legitimate migration back to a previously used endpoint is
		// allowed when a genuinely newer authenticated packet authorizes it.
		sourceIPAddr := floatFreeUDPAddr(t, "udp4", net.IPv4(127, 0, 0, 2))
		if err := tr.switchEndpoint(sourceIPAddr); err != nil {
			t.Fatalf("switch client UDP source IP: %v", err)
		}
		checkBidirectional(t, rc, serverApp, "after-source-ip-float")
		waitFloatStats(t, srv, "authenticated source-IP migration", func(stats ServerStats) bool {
			return stats.UDPFloatMigrations == 2 && stats.UDPFloatDrops == 0
		})
		waitForTestCondition(t, 3*time.Second, "source-IP migration recorded on selected peer", func() bool {
			_, currentPeer := floatSessionPeer(t, srv, rc.info.PeerID)
			return currentPeer == originalPeer && floatPeerDestination(t, currentPeer) == sourceIPAddr.String()
		})
		if err := tr.switchEndpoint(portAddr); err != nil {
			t.Fatalf("switch client UDP back to previous endpoint: %v", err)
		}
		checkBidirectional(t, rc, serverApp, "after-back-float")
		stats = waitFloatStats(t, srv, "authenticated migration back", func(stats ServerStats) bool {
			return stats.UDPFloatMigrations == 3 && stats.UDPFloatDrops == 0
		})
		waitForTestCondition(t, 3*time.Second, "migration back recorded on selected peer", func() bool {
			_, currentPeer := floatSessionPeer(t, srv, rc.info.PeerID)
			return currentPeer == originalPeer && floatPeerDestination(t, currentPeer) == portAddr.String()
		})
		if stats.UDPFloatChecks < 3 {
			t.Fatalf("float checks = %d, want at least 3", stats.UDPFloatChecks)
		}
		afterBack := waitSessionSnapshot(t, srv, initial.ID, "accounting after migration back", func(s SessionSnapshot) bool {
			return s.RXPackets == 4 && s.TXPackets == 4
		})
		if !sameSessionIdentity(before, afterBack) || len(srv.Sessions()) != 1 || authCalls.Load() != 1 {
			t.Fatalf("identity/auth changed after migration back: %+v sessions=%+v auth=%d",
				afterBack, srv.Sessions(), authCalls.Load())
		}

		if !srv.DisconnectSession(initial.ID) {
			t.Fatal("DisconnectSession rejected floated session")
		}
		var final SessionSnapshot
		select {
		case final = <-finalCh:
		case <-time.After(3 * time.Second):
			t.Fatal("floated session final callback missing")
		}
		if final.ID != initial.ID || final.Online || final.EndedAt.IsZero() ||
			final.RXPackets != afterBack.RXPackets || final.TXPackets != afterBack.TXPackets ||
			final.RXBytes != afterBack.RXBytes || final.TXBytes != afterBack.TXBytes {
			t.Fatalf("final floated snapshot = %+v (live=%+v)", final, afterBack)
		}
		select {
		case extra := <-finalCh:
			t.Fatalf("duplicate final callback for floated session: %+v", extra)
		default:
		}
		rc.stop()
		waitEmptySessionState(t, srv, "floated session cleanup")
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown = %v", err)
		}
	})

	t.Run("udp6_outer_port_rebind", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.MaxSessions = 2
		cfg.AllowUDPFloat = true
		finalCh := make(chan SessionSnapshot, 2)
		cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
		srv, port, device, serverApp := startUDPTestServerWithConfig(t, "udp6", "[::1]:0", cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx, device) }()

		dialer := newSwitchableUDPDialer(&net.UDPAddr{IP: net.ParseIP("::1"), Port: 0})
		clientCfg := testClientConfig(pki, "udp", port)
		clientCfg.Endpoints[0].Network = "udp6"
		clientCfg.Endpoints[0].Host = "::1"
		clientCfg.Dialer = dialer
		rc := startRunningClient(t, clientCfg)
		tr := dialer.controller(t)
		var initial SessionSnapshot
		waitForTestCondition(t, 3*time.Second, "IPv6 outer float session active", func() bool {
			for _, snapshot := range srv.Sessions() {
				if snapshot.PeerID == rc.info.PeerID && snapshot.Online {
					initial = snapshot
					return true
				}
			}
			return false
		})
		checkBidirectional(t, rc, serverApp, "udp6-before")
		if err := tr.switchEndpoint(&net.UDPAddr{IP: net.ParseIP("::1"), Port: 0}); err != nil {
			t.Fatalf("switch IPv6 UDP source port: %v", err)
		}
		checkBidirectional(t, rc, serverApp, "udp6-after-port")
		waitFloatStats(t, srv, "IPv6 outer UDP migration", func(stats ServerStats) bool {
			return stats.UDPFloatMigrations == 1
		})
		after := waitSessionSnapshot(t, srv, initial.ID, "IPv6 outer migration accounting", func(s SessionSnapshot) bool {
			return s.RXPackets == 2 && s.TXPackets == 2
		})
		if !sameSessionIdentity(initial, after) || len(srv.Sessions()) != 1 {
			t.Fatalf("IPv6 outer float changed identity: initial=%+v after=%+v sessions=%+v",
				initial, after, srv.Sessions())
		}
		if !srv.DisconnectSession(initial.ID) {
			t.Fatal("DisconnectSession rejected IPv6 floated session")
		}
		select {
		case <-finalCh:
		case <-time.After(3 * time.Second):
			t.Fatal("IPv6 floated final callback missing")
		}
		rc.stop()
		waitEmptySessionState(t, srv, "IPv6 floated session cleanup")
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown = %v", err)
		}
	})

	t.Run("dual_stack_family_rebind", func(t *testing.T) {
		if !dualStackUDPAvailable(t) {
			t.Skip("dual-stack UDP socket unavailable on this host")
		}
		cfg := testServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.MaxSessions = 2
		cfg.AllowUDPFloat = true
		finalCh := make(chan SessionSnapshot, 2)
		cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finalCh <- snapshot }
		srv, port, device, serverApp := startUDPTestServerWithConfig(t, "udp", "[::]:0", cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx, device) }()

		dialer := newSwitchableUDPDialer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		clientCfg := testClientConfig(pki, "udp", port)
		clientCfg.Dialer = dialer
		rc := startRunningClient(t, clientCfg)
		tr := dialer.controller(t)
		var initial SessionSnapshot
		waitForTestCondition(t, 3*time.Second, "dual-stack outer float session active", func() bool {
			for _, snapshot := range srv.Sessions() {
				if snapshot.PeerID == rc.info.PeerID && snapshot.Online {
					initial = snapshot
					return true
				}
			}
			return false
		})
		checkBidirectional(t, rc, serverApp, "dual-stack-v4-before")
		_, peer := floatSessionPeer(t, srv, rc.info.PeerID)
		v6Addr := &net.UDPAddr{IP: net.ParseIP("::1"), Port: 0}
		if err := tr.switchEndpointTo("udp6", fmt.Sprintf("[::1]:%d", port), v6Addr); err != nil {
			t.Skipf("IPv6 client socket unavailable: %v", err)
		}
		checkBidirectional(t, rc, serverApp, "dual-stack-v6-after")
		waitFloatStats(t, srv, "dual-stack IPv4 to IPv6 migration", func(stats ServerStats) bool {
			return stats.UDPFloatMigrations == 1
		})
		waitForTestCondition(t, 3*time.Second, "dual-stack IPv6 endpoint recorded", func() bool {
			_, currentPeer := floatSessionPeer(t, srv, rc.info.PeerID)
			host, _, err := net.SplitHostPort(floatPeerDestination(t, currentPeer))
			return currentPeer == peer && err == nil && host == "::1"
		})
		v4Addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
		if err := tr.switchEndpointTo("udp4", fmt.Sprintf("127.0.0.1:%d", port), v4Addr); err != nil {
			t.Fatalf("switch dual-stack client back to IPv4: %v", err)
		}
		checkBidirectional(t, rc, serverApp, "dual-stack-v4-back")
		waitFloatStats(t, srv, "dual-stack IPv6 to IPv4 migration", func(stats ServerStats) bool {
			return stats.UDPFloatMigrations == 2
		})
		after := waitSessionSnapshot(t, srv, initial.ID, "dual-stack outer float accounting", func(s SessionSnapshot) bool {
			return s.RXPackets == 3 && s.TXPackets == 3
		})
		if !sameSessionIdentity(initial, after) || len(srv.Sessions()) != 1 {
			t.Fatalf("dual-stack outer float changed identity: initial=%+v after=%+v sessions=%+v",
				initial, after, srv.Sessions())
		}
		if !srv.DisconnectSession(initial.ID) {
			t.Fatal("DisconnectSession rejected dual-stack floated session")
		}
		select {
		case <-finalCh:
		case <-time.After(3 * time.Second):
			t.Fatal("dual-stack floated final callback missing")
		}
		rc.stop()
		waitEmptySessionState(t, srv, "dual-stack floated session cleanup")
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown = %v", err)
		}
	})
}

type udpFloatUnit struct {
	t          *testing.T
	srv        *Server
	disp       *udpDispatcher
	peer       *udpPeer
	session    *serverSession
	ctx        context.Context
	cancel     context.CancelCauseFunc
	plane      *dataPlane
	sender     *data.Channel
	receiver   *data.Channel
	peerID     uint32
	oldAddr    *net.UDPAddr
	otherAddr  *net.UDPAddr
	dispCancel context.CancelFunc
}

func newUDPFloatUnitWithKeys(t *testing.T, peerID uint32, clientKeys, serverKeys crypt.DataKeys) *udpFloatUnit {
	t.Helper()
	oldAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40001}
	otherAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40002}
	sender, err := data.NewChannel(peerID, true, clientKeys)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := data.NewChannel(peerID, true, serverKeys)
	if err != nil {
		t.Fatal(err)
	}
	dispCtx, dispCancel := context.WithCancel(context.Background())
	disp := newUDPDispatcher(dispCtx, nil, transport.DefaultPacketSize)
	peer := newUDPPeer(disp, oldAddr)
	disp.peers[peer.key] = peer
	sessionCtx, cancel := context.WithCancelCause(t.Context())
	session := &serverSession{
		id: 1, peerID: peerID, udp: true, raw: peer, state: sessionActive, ctx: sessionCtx,
		channel: receiver, mtu: 1500,
		lease:           addressLease{IPv4: netip.MustParsePrefix("10.49.0.2/24")},
		floatCandidates: make(chan udpFloatCandidate, 1),
		identity:        tlscontrol.ServerIdentity{UserID: "unit"},
	}
	srv := &Server{
		sessions:        map[uint64]*serverSession{1: session},
		byPeerID:        map[uint32]*serverSession{peerID: session},
		tunnelWriteGate: make(chan struct{}, 1),
	}
	plane := &dataPlane{
		server: srv, session: session, channel: receiver, lease: session.lease,
		mtu: 1500, promoted: make(chan []byte, maxEarlyRekeyFrames), lastRecv: time.Now(),
	}
	u := &udpFloatUnit{
		t: t, srv: srv, disp: disp, peer: peer, session: session,
		ctx: sessionCtx, cancel: cancel, plane: plane,
		sender: sender, receiver: receiver, peerID: peerID,
		oldAddr: oldAddr, otherAddr: otherAddr, dispCancel: dispCancel,
	}
	t.Cleanup(func() {
		cancel(context.Canceled)
		dispCancel()
		peer.stop()
	})
	return u
}

func newUDPFloatUnit(t *testing.T, seed byte) *udpFloatUnit {
	t.Helper()
	keys := earlyRekeyTestKeys(t, seed)
	const peerID = 7
	return newUDPFloatUnitWithKeys(t, peerID, keys, keys.Peer())
}

func (u *udpFloatUnit) candidate(frame []byte, remote net.Addr, age time.Duration) udpFloatCandidate {
	return udpFloatCandidate{
		packet: bytes.Clone(frame), remote: remote,
		receivedAt: time.Now().Add(-age),
	}
}

func (u *udpFloatUnit) process(candidate udpFloatCandidate) (inboundOpenResult, bool) {
	u.t.Helper()
	u.plane.mu.Lock()
	defer u.plane.mu.Unlock()
	return u.plane.processUDPFloatCandidateLocked(u.ctx, u.session, candidate)
}

func (u *udpFloatUnit) frame(payload []byte) []byte {
	u.t.Helper()
	frame, err := u.sender.Seal(payload)
	if err != nil {
		u.t.Fatalf("seal unit frame: %v", err)
	}
	return frame
}

func (u *udpFloatUnit) destination() string {
	return floatPeerDestination(u.t, u.peer)
}

func validFloatIPv4(payload string) []byte {
	return ipv4Packet("10.49.0.2", "10.49.0.1", []byte(payload))
}

func TestUDPFloatUnitFreshnessGenerationAndOwnership(t *testing.T) {
	t.Run("fresh_ip_once_and_same_endpoint_race", func(t *testing.T) {
		u := newUDPFloatUnit(t, 21)
		oldRecv := time.Now().Add(-time.Minute)
		u.plane.lastRecv = oldRecv
		frame := u.frame(validFloatIPv4("unit-ip"))
		result, ok := u.process(u.candidate(frame, u.otherAddr, 0))
		if !ok || !result.deliver || !bytes.Equal(result.plain, validFloatIPv4("unit-ip")) {
			t.Fatalf("fresh IP candidate = (%+v, %t)", result, ok)
		}
		if u.destination() != u.otherAddr.String() {
			t.Fatalf("destination = %q, want %q", u.destination(), u.otherAddr)
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 || stats.UDPFloatDrops != 0 {
			t.Fatalf("stats = %+v", stats)
		}
		if !u.plane.lastRecv.After(oldRecv) {
			t.Fatal("accepted candidate did not refresh lastRecv")
		}
		if usage := u.receiver.KeyUsage(); usage.Received != 1 {
			t.Fatalf("replay high after accepted candidate = %d, want 1", usage.Received)
		}
		// Replaying the same candidate from another endpoint is rejected on
		// strict high-water freshness before any second AEAD opening.
		if _, ok := u.process(u.candidate(frame, u.oldAddr, 0)); ok {
			t.Fatal("replayed candidate accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 || stats.UDPFloatDrops != 1 {
			t.Fatalf("stats after replay = %+v", stats)
		}
		if usage := u.receiver.KeyUsage(); usage.Received != 1 {
			t.Fatalf("replay candidate mutated replay high to %d", usage.Received)
		}

		// A queued second candidate for the same now-current endpoint is still
		// authentic fresh data and forwards without another migration count.
		sameFrame := u.frame(validFloatIPv4("same-endpoint-race"))
		result, ok = u.process(u.candidate(sameFrame, u.otherAddr, 0))
		if !ok || !result.deliver {
			t.Fatalf("same-endpoint fresh candidate = (%+v, %t)", result, ok)
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 2 || stats.UDPFloatMigrations != 1 || stats.UDPFloatDrops != 1 {
			t.Fatalf("stats after same-endpoint candidate = %+v", stats)
		}
	})

	t.Run("keepalive_and_expired_invalid_remote", func(t *testing.T) {
		u := newUDPFloatUnit(t, 22)
		oldRecv := time.Now().Add(-time.Minute)
		u.plane.lastRecv = oldRecv
		keepaliveFrame := u.frame([]byte(data.Keepalive))
		result, ok := u.process(u.candidate(keepaliveFrame, u.otherAddr, 0))
		if !ok || !result.keepalive || result.deliver || result.plain != nil {
			t.Fatalf("keepalive candidate = (%+v, %t)", result, ok)
		}
		if u.destination() != u.otherAddr.String() || !u.plane.lastRecv.After(oldRecv) {
			t.Fatalf("keepalive migration destination=%q lastRecv=%v", u.destination(), u.plane.lastRecv)
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 || stats.UDPFloatDrops != 0 {
			t.Fatalf("keepalive stats = %+v", stats)
		}
		lastRecv := u.plane.lastRecv
		expiredFrame := u.frame(validFloatIPv4("expired"))
		if _, ok := u.process(u.candidate(expiredFrame, u.oldAddr, maxUDPFloatCandidateAge+time.Millisecond)); ok {
			t.Fatal("expired candidate accepted")
		}
		if _, ok := u.process(u.candidate(expiredFrame, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, 0)); ok {
			t.Fatal("invalid remote accepted")
		}
		if _, ok := u.process(u.candidate(expiredFrame, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1234}, 0)); ok {
			t.Fatal("non-UDP remote accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 || stats.UDPFloatDrops != 3 {
			t.Fatalf("rejected candidate stats = %+v", stats)
		}
		if !u.plane.lastRecv.Equal(lastRecv) || u.destination() != u.otherAddr.String() {
			t.Fatalf("rejected candidate refreshed liveness or endpoint: %v %q", u.plane.lastRecv, u.destination())
		}
		if usage := u.receiver.KeyUsage(); usage.Received != 1 {
			t.Fatalf("rejected candidates consumed replay ID: %d", usage.Received)
		}
	})
}

func TestUDPFloatUnitRejectsGenerationCollisionAndLifecycle(t *testing.T) {
	t.Run("pending_generation_not_buffered", func(t *testing.T) {
		u := newUDPFloatUnit(t, 31)
		nextKeys := earlyRekeyTestKeys(t, 32)
		if err := u.sender.Promote(1, nextKeys, time.Now().Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		u.plane.pendingKeyID = 1
		frame := u.frame(validFloatIPv4("pending"))
		if _, ok := u.process(u.candidate(frame, u.otherAddr, 0)); ok {
			t.Fatal("pending-generation candidate accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 || stats.UDPFloatDrops != 1 {
			t.Fatalf("pending generation stats = %+v", stats)
		}
		if len(u.plane.early.frames) != 0 || u.plane.channel.KeyUsage().Received != 0 {
			t.Fatalf("pending candidate buffered: early=%d received=%d",
				len(u.plane.early.frames), u.plane.channel.KeyUsage().Received)
		}
		if u.destination() != u.oldAddr.String() {
			t.Fatalf("pending candidate migrated to %q", u.destination())
		}
	})

	t.Run("retiring_generation_rejected_current_accepted", func(t *testing.T) {
		u := newUDPFloatUnit(t, 33)
		retiringFrame := u.frame(validFloatIPv4("retiring"))
		nextKeys := earlyRekeyTestKeys(t, 34)
		expiry := time.Now().Add(time.Minute)
		if err := u.sender.Promote(1, nextKeys, expiry); err != nil {
			t.Fatal(err)
		}
		if err := u.receiver.Promote(1, nextKeys.Peer(), expiry); err != nil {
			t.Fatal(err)
		}
		if _, ok := u.process(u.candidate(retiringFrame, u.otherAddr, 0)); ok {
			t.Fatal("retiring-generation candidate accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 || stats.UDPFloatDrops != 1 {
			t.Fatalf("retiring generation stats = %+v", stats)
		}
		currentFrame := u.frame(validFloatIPv4("current-generation"))
		result, ok := u.process(u.candidate(currentFrame, u.otherAddr, 0))
		if !ok || !result.deliver {
			t.Fatalf("current-generation candidate rejected: %+v %t", result, ok)
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 || stats.UDPFloatDrops != 1 {
			t.Fatalf("current generation stats = %+v", stats)
		}
	})

	t.Run("wire_key_id_with_wrong_crypto_generation", func(t *testing.T) {
		clientKeys := earlyRekeyTestKeys(t, 35)
		serverKeys := earlyRekeyTestKeys(t, 36).Peer()
		u := newUDPFloatUnitWithKeys(t, 7, clientKeys, serverKeys)
		frame := u.frame(validFloatIPv4("wrong-crypto-generation"))
		if _, ok := u.process(u.candidate(frame, u.otherAddr, 0)); ok {
			t.Fatal("candidate with wrong cryptographic keys accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 0 || stats.UDPFloatDrops != 1 {
			t.Fatalf("wrong crypto generation stats = %+v", stats)
		}
		if u.receiver.KeyUsage().Received != 0 || u.destination() != u.oldAddr.String() {
			t.Fatalf("wrong crypto generation consumed replay/migrated: high=%d destination=%q",
				u.receiver.KeyUsage().Received, u.destination())
		}
	})

	t.Run("packet_limit_and_zero_packet_id", func(t *testing.T) {
		keys := earlyRekeyTestKeys(t, 37)
		keys.PacketLimit = 5
		senderKeys := keys
		serverKeys := keys.Peer()
		serverKeys.PacketLimit = 3
		u := newUDPFloatUnitWithKeys(t, 7, senderKeys, serverKeys)
		_ = u.frame(validFloatIPv4("discarded-one"))
		second := u.frame(validFloatIPv4("older"))
		third := u.frame(validFloatIPv4("within-limit"))
		limited := u.frame(validFloatIPv4("over-limit"))
		// limited carries ID 4 (> receiver limit 3).
		if _, ok := u.process(u.candidate(limited, u.otherAddr, 0)); ok {
			t.Fatal("candidate above configured packet limit accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatDrops != 1 {
			t.Fatalf("over-limit stats = %+v", stats)
		}
		result, ok := u.process(u.candidate(third, u.otherAddr, 0))
		if !ok || !result.deliver {
			t.Fatalf("within-limit candidate = %+v %t", result, ok)
		}
		if _, ok := u.process(u.candidate(second, u.oldAddr, 0)); ok {
			t.Fatal("older candidate accepted")
		}
		zero := u.frame(validFloatIPv4("zero-id"))
		zeroCopy := bytes.Clone(zero)
		binary.BigEndian.PutUint32(zeroCopy[4:8], 0)
		if _, ok := u.process(u.candidate(zeroCopy, u.otherAddr, 0)); ok {
			t.Fatal("packet ID zero accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 || stats.UDPFloatDrops != 3 {
			t.Fatalf("limit/zero stats = %+v", stats)
		}
	})

	t.Run("collision_never_evicts_other_owner", func(t *testing.T) {
		u := newUDPFloatUnit(t, 38)
		other := newUDPPeerWithQueue(u.disp, u.otherAddr, addrKey(u.otherAddr), 4)
		u.disp.peers[other.key] = other
		frame := u.frame(validFloatIPv4("collision"))
		if _, ok := u.process(u.candidate(frame, u.otherAddr, 0)); ok {
			t.Fatal("colliding candidate accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 || stats.UDPFloatDrops != 1 {
			t.Fatalf("collision stats = %+v", stats)
		}
		if u.destination() != u.oldAddr.String() {
			t.Fatalf("colliding candidate changed own destination to %q", u.destination())
		}
		u.disp.mu.Lock()
		owner := u.disp.peers[other.key]
		own := u.disp.peers[u.peer.key]
		u.disp.mu.Unlock()
		if owner != other || own != u.peer || u.destination() != u.oldAddr.String() {
			t.Fatalf("collision eviction: owner=%p other=%p own=%p peer=%p", owner, other, own, u.peer)
		}
		if u.receiver.KeyUsage().Received != 0 {
			t.Fatal("collision candidate reached authentication")
		}
	})

	t.Run("selection_to_commit_rechecks_collision_and_cancel", func(t *testing.T) {
		u := newUDPFloatUnit(t, 40)
		if !u.peer.dispatcher.floatEndpointAllowed(u.peer, u.otherAddr) {
			t.Fatal("free target was not selectable")
		}
		other := newUDPPeerWithQueue(u.disp, u.otherAddr, addrKey(u.otherAddr), 4)
		u.disp.peers[other.key] = other
		if changed, committed := u.srv.commitUDPFloatTarget(u.session, u.peer, u.otherAddr); changed || committed {
			t.Fatalf("commit accepted target occupied after selection: %t,%t", changed, committed)
		}
		if u.destination() != u.oldAddr.String() ||
			u.disp.peers[other.key] != other || u.disp.peers[u.peer.key] != u.peer {
			t.Fatalf("occupied commit mutated ownership: destination=%q map=%v", u.destination(), u.disp.peers)
		}
		delete(u.disp.peers, other.key)
		u.cancel(ErrSessionDisconnected)
		if changed, committed := u.srv.commitUDPFloatTarget(u.session, u.peer, u.otherAddr); changed || committed {
			t.Fatalf("commit accepted canceled session after selection: %t,%t", changed, committed)
		}
		if u.destination() != u.oldAddr.String() || u.disp.peers[u.peer.key] != u.peer {
			t.Fatalf("canceled commit mutated ownership: destination=%q map=%v", u.destination(), u.disp.peers)
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 || stats.UDPFloatDrops != 0 {
			t.Fatalf("direct commit recheck mutated stats: %+v", stats)
		}
	})

	t.Run("stale_canceled_stopped_and_missing_registry", func(t *testing.T) {
		u := newUDPFloatUnit(t, 39)
		frame := u.frame(validFloatIPv4("lifecycle"))
		// Missing byPeerID mapping: stale selected session pointer.
		u.srv.sessionsMu.Lock()
		u.srv.byPeerID[u.peerID] = &serverSession{id: 99}
		u.srv.sessionsMu.Unlock()
		if _, ok := u.process(u.candidate(frame, u.otherAddr, 0)); ok {
			t.Fatal("stale session mapping accepted")
		}
		u.srv.sessionsMu.Lock()
		u.srv.byPeerID[u.peerID] = u.session
		u.session.state = sessionClosing
		u.srv.sessionsMu.Unlock()
		if _, ok := u.process(u.candidate(frame, u.otherAddr, 0)); ok {
			t.Fatal("closing session candidate accepted")
		}
		u.srv.sessionsMu.Lock()
		u.session.state = sessionActive
		u.srv.sessionsMu.Unlock()
		u.disp.mu.Lock()
		u.peer.stopped = true
		u.disp.mu.Unlock()
		if _, ok := u.process(u.candidate(frame, u.otherAddr, 0)); ok {
			t.Fatal("stopped peer candidate accepted")
		}
		u.disp.mu.Lock()
		u.peer.stopped = false
		delete(u.disp.peers, u.peer.key)
		u.disp.mu.Unlock()
		if _, ok := u.process(u.candidate(frame, u.otherAddr, 0)); ok {
			t.Fatal("missing dispatcher mapping candidate accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 || stats.UDPFloatDrops != 4 {
			t.Fatalf("lifecycle stats = %+v", stats)
		}
		u.cancel(ErrSessionDisconnected)
		if _, ok := u.process(u.candidate(frame, u.otherAddr, 0)); ok {
			t.Fatal("canceled session candidate accepted")
		}
		if stats := u.srv.Stats(); stats.UDPFloatDrops != 5 {
			t.Fatalf("canceled stats = %+v", stats)
		}
	})
}

func TestUDPFloatUnitPayloadValidationAndReplay(t *testing.T) {
	u := newUDPFloatUnit(t, 41)
	u.receiver.SetRekeyThresholds(0, 1)
	u.session.rotate = make(chan struct{}, 1)
	oldRecv := time.Now().Add(-time.Minute)
	u.plane.lastRecv = oldRecv
	checksDrops := func(checks, migrations, drops uint64) {
		t.Helper()
		stats := u.srv.Stats()
		if stats.UDPFloatChecks != checks || stats.UDPFloatMigrations != migrations || stats.UDPFloatDrops != drops {
			t.Fatalf("stats = %+v, want checks=%d migrations=%d drops=%d", stats, checks, migrations, drops)
		}
	}

	// Tampered frame with a fresh header consumes one authentication attempt
	// but does not consume the packet ID.
	valid := u.frame(validFloatIPv4("tampered-original"))
	tampered := bytes.Clone(valid)
	tampered[len(tampered)-1] ^= 1
	if _, ok := u.process(u.candidate(tampered, u.otherAddr, 0)); ok {
		t.Fatal("tampered candidate accepted")
	}
	checksDrops(1, 0, 1)
	if len(u.session.rotate) != 0 {
		t.Fatal("unauthenticated packet requested rotation")
	}
	if u.receiver.KeyUsage().Received != 0 || !u.plane.lastRecv.Equal(oldRecv) || u.destination() != u.oldAddr.String() {
		t.Fatal("tampered candidate mutated replay, liveness or endpoint")
	}
	// Valid plaintext with unsupported payload shape.
	if _, ok := u.process(u.candidate(u.frame([]byte("not-ip-or-keepalive")), u.otherAddr, 0)); ok {
		t.Fatal("invalid plaintext accepted")
	}
	checksDrops(2, 0, 2)
	select {
	case <-u.session.rotate:
	default:
		t.Fatal("rejected authenticated packet missed rekey threshold")
	}
	// Spoofed assigned source.
	if _, ok := u.process(u.candidate(u.frame(ipv4Packet("10.49.0.99", "10.49.0.1", []byte("spoof"))), u.otherAddr, 0)); ok {
		t.Fatal("spoofed source accepted")
	}
	checksDrops(3, 0, 3)
	// Oversized inner packet.
	if _, ok := u.process(u.candidate(u.frame(ipv4Packet("10.49.0.2", "10.49.0.1", make([]byte, 1500-20+1))), u.otherAddr, 0)); ok {
		t.Fatal("oversized payload accepted")
	}
	checksDrops(4, 0, 4)
	if u.receiver.KeyUsage().Received != 4 || !u.plane.lastRecv.Equal(oldRecv) || u.destination() != u.oldAddr.String() {
		t.Fatalf("rejected valid ciphertexts updated high/liveness/endpoint: high=%d lastRecv=%v dest=%q",
			u.receiver.KeyUsage().Received, u.plane.lastRecv, u.destination())
	}
	// A later fresh packet (next ID after the rejected valid ciphertexts)
	// still migrates and can forward.
	if _, ok := u.process(u.candidate(u.frame(validFloatIPv4("after-rejects")), u.otherAddr, 0)); ok != true {
		t.Fatal("fresh candidate after rejections failed")
	}
	checksDrops(5, 1, 4)
	if u.destination() != u.otherAddr.String() || u.plane.lastRecv.Equal(oldRecv) {
		t.Fatal("accepted candidate after rejections did not migrate/refresh liveness")
	}
}

func newFloatAdmission(rate, burst float64) *admissionLimiter {
	return &admissionLimiter{
		maxPending: 4, globalRate: rate, globalBurst: burst,
		perIPRate: rate, perIPBurst: burst,
		ipIndex: make(map[netip.Addr]int), cookiePolicy: CookieAuto,
	}
}

func TestUDPFloatCandidateWaitsBehindPromotedFrames(t *testing.T) {
	u := newUDPFloatUnit(t, 61)
	pipe, peerPipe := testkit.PacketPipe(4, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = pipe.Close()
		_ = peerPipe.Close()
	})
	mux, err := control.NewMux(pipe, control.Protection{}, transport.DefaultPacketSize, true, 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mux.Close)
	u.session.mux = mux
	u.session.rotate = make(chan struct{}, 1)
	promotedFrame := u.frame(validFloatIPv4("promoted-first"))
	candidateFrame := u.frame(validFloatIPv4("candidate-second"))
	u.plane.promoted <- bytes.Clone(promotedFrame)
	u.session.floatCandidates <- u.candidate(candidateFrame, u.otherAddr, 0)

	recorder := &recordingTunnel{writes: make(chan []byte, 4)}
	workerCtx, stopWorker := context.WithCancel(u.ctx)
	workerDone := make(chan struct{})
	var stopOnce sync.Once
	stopAndJoin := func() {
		stopOnce.Do(func() {
			stopWorker()
			select {
			case <-workerDone:
			case <-time.After(3 * time.Second):
				t.Error("readNetwork worker did not stop")
			}
		})
	}
	t.Cleanup(stopAndJoin)
	go func() {
		defer close(workerDone)
		u.plane.readNetwork(workerCtx, u.session, recorder, func(error) {})
	}()
	readPayload := func() string {
		t.Helper()
		select {
		case packet := <-recorder.writes:
			if len(packet) < 20 {
				t.Fatalf("forwarded packet too short: %d", len(packet))
			}
			return string(packet[20:])
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for forwarded packet")
			return ""
		}
	}
	if got := readPayload(); got != "promoted-first" {
		t.Fatalf("first forwarded payload = %q, want promoted-first", got)
	}
	if got := readPayload(); got != "candidate-second" {
		t.Fatalf("second forwarded payload = %q, want candidate-second", got)
	}
	waitFloatStats(t, u.srv, "candidate processed after promoted batch", func(stats ServerStats) bool {
		return stats.UDPFloatChecks == 1 && stats.UDPFloatMigrations == 1 && stats.UDPFloatDrops == 0
	})
	if u.destination() != u.otherAddr.String() {
		t.Fatalf("candidate destination = %q, want %q", u.destination(), u.otherAddr)
	}
	waitForTestCondition(t, 3*time.Second, "readNetwork forwarded RX packets", func() bool {
		return u.session.rxPackets.Load() == 2
	})
	stopAndJoin()
}

type floatFairnessGate struct {
	entered    chan struct{}
	release    chan struct{}
	enterOnce  sync.Once
	releaseOne sync.Once
}

func newFloatFairnessGate() *floatFairnessGate {
	return &floatFairnessGate{entered: make(chan struct{}), release: make(chan struct{})}
}

func (g *floatFairnessGate) markEntered() { g.enterOnce.Do(func() { close(g.entered) }) }
func (g *floatFairnessGate) releaseGate() { g.releaseOne.Do(func() { close(g.release) }) }

func (g *floatFairnessGate) waitEntered(t *testing.T, description string) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", description)
	}
}

type floatFairnessTunnel struct {
	writes chan []byte
	mu     sync.Mutex
	gates  map[string]*floatFairnessGate
}

func newFloatFairnessTunnel() *floatFairnessTunnel {
	return &floatFairnessTunnel{writes: make(chan []byte, 32), gates: make(map[string]*floatFairnessGate)}
}

func (t *floatFairnessTunnel) addGate(payload string) *floatFairnessGate {
	gate := newFloatFairnessGate()
	t.mu.Lock()
	t.gates[payload] = gate
	t.mu.Unlock()
	return gate
}

func (t *floatFairnessTunnel) releaseAll() {
	t.mu.Lock()
	for _, gate := range t.gates {
		gate.releaseGate()
	}
	t.mu.Unlock()
}

func (t *floatFairnessTunnel) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func (t *floatFairnessTunnel) WritePacket(ctx context.Context, packet []byte) error {
	var gate *floatFairnessGate
	if len(packet) >= 20 {
		t.mu.Lock()
		gate = t.gates[string(packet[20:])]
		t.mu.Unlock()
	}
	if gate != nil {
		gate.markEntered()
		select {
		case <-gate.release:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	select {
	case t.writes <- bytes.Clone(packet):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *floatFairnessTunnel) Close() error { return nil }

func startFloatFairnessWorker(t *testing.T, u *udpFloatUnit, tunnel *floatFairnessTunnel) (transport.PacketConn, func()) {
	t.Helper()
	pipe, peerPipe := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = pipe.Close()
		_ = peerPipe.Close()
	})
	mux, err := control.NewMux(pipe, control.Protection{}, transport.DefaultPacketSize, true, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(mux.Close)
	u.session.mux = mux
	u.session.rotate = make(chan struct{}, 1)
	workerCtx, stopWorker := context.WithCancel(u.ctx)
	workerDone := make(chan struct{})
	var stopOnce sync.Once
	join := func() {
		stopOnce.Do(func() {
			stopWorker()
			select {
			case <-workerDone:
			case <-time.After(3 * time.Second):
				t.Error("readNetwork worker did not stop")
			}
			tunnel.releaseAll()
		})
	}
	t.Cleanup(join)
	go func() {
		defer close(workerDone)
		u.plane.readNetwork(workerCtx, u.session, tunnel, func(error) {})
	}()
	return peerPipe, join
}

func injectFloatFairnessBound(t *testing.T, u *udpFloatUnit, peerPipe transport.PacketConn, frame []byte, want int) {
	t.Helper()
	writeCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	if err := peerPipe.WritePacket(writeCtx, bytes.Clone(frame)); err != nil {
		t.Fatalf("inject ordinary bound frame: %v", err)
	}
	waitForTestCondition(t, 3*time.Second, "ordinary bound frame queued in mux", func() bool {
		return len(u.session.mux.Data()) == want
	})
}

func enqueueFloatFairnessCandidate(t *testing.T, u *udpFloatUnit, remote *net.UDPAddr, frame []byte) {
	t.Helper()
	select {
	case u.session.floatCandidates <- u.candidate(frame, remote, 0):
	default:
		t.Fatal("fairness candidate slot unexpectedly full")
	}
}

func readFloatFairnessWrites(t *testing.T, tunnel *floatFairnessTunnel, count int, timeout time.Duration) []string {
	t.Helper()
	payloads := make([]string, 0, count)
	deadline := time.After(timeout)
	for len(payloads) < count {
		select {
		case packet := <-tunnel.writes:
			if len(packet) < 20 {
				t.Fatalf("fairness write too short: %d", len(packet))
			}
			payloads = append(payloads, string(packet[20:]))
		case <-deadline:
			t.Fatalf("timed out waiting for fairness writes: got %v, want %d", payloads, count)
		}
	}
	return payloads
}

func expectFloatFairnessOrder(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("forwarded order = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("forwarded order = %v, want %v", got, want)
		}
	}
}

func TestUDPFloatFairnessCoordinatesBoundAndCandidateProgress(t *testing.T) {
	t.Run("alternating_sustained_readiness", func(t *testing.T) {
		u := newUDPFloatUnit(t, 71)
		tunnel := newFloatFairnessTunnel()
		peerPipe, join := startFloatFairnessWorker(t, u, tunnel)
		gateC1 := tunnel.addGate("c1")
		gateB1 := tunnel.addGate("b1")
		gateC2 := tunnel.addGate("c2")
		gateB2 := tunnel.addGate("b2")
		gateC3 := tunnel.addGate("c3")
		frameC1 := u.frame(validFloatIPv4("c1"))
		frameB1 := u.frame(validFloatIPv4("b1"))
		frameC2 := u.frame(validFloatIPv4("c2"))
		frameB2 := u.frame(validFloatIPv4("b2"))
		frameC3 := u.frame(validFloatIPv4("c3"))

		enqueueFloatFairnessCandidate(t, u, u.otherAddr, frameC1)
		gateC1.waitEntered(t, "first candidate tunnel write")
		injectFloatFairnessBound(t, u, peerPipe, frameB1, 1)
		enqueueFloatFairnessCandidate(t, u, u.otherAddr, frameC2)
		gateC1.releaseGate()
		gateB1.waitEntered(t, "bound frame after first candidate")
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 || stats.UDPFloatDrops != 0 {
			t.Fatalf("second candidate opened before ready bound frame: %+v", stats)
		}
		injectFloatFairnessBound(t, u, peerPipe, frameB2, 1)
		gateB1.releaseGate()
		gateC2.waitEntered(t, "second candidate allowed after bound frame")
		enqueueFloatFairnessCandidate(t, u, u.otherAddr, frameC3)
		gateC2.releaseGate()
		gateB2.waitEntered(t, "second bound frame after second candidate")
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 2 || stats.UDPFloatDrops != 0 {
			t.Fatalf("third candidate opened before second ready bound frame: %+v", stats)
		}
		gateB2.releaseGate()
		gateC3.waitEntered(t, "candidate-only fallthrough progress")
		gateC3.releaseGate()

		expectFloatFairnessOrder(t,
			readFloatFairnessWrites(t, tunnel, 5, 3*time.Second),
			"c1", "b1", "c2", "b2", "c3")
		waitFloatStats(t, u.srv, "alternating fairness stats", func(stats ServerStats) bool {
			return stats.UDPFloatChecks == 3 && stats.UDPFloatMigrations == 1 && stats.UDPFloatDrops == 0
		})
		waitForTestCondition(t, 3*time.Second, "alternating fairness RX accounting", func() bool {
			return u.session.rxPackets.Load() == 5
		})
		if u.destination() != u.otherAddr.String() {
			t.Fatalf("alternating fairness destination=%q", u.destination())
		}
		join()
	})

	t.Run("queued_rejected_candidate_does_not_precede_bound", func(t *testing.T) {
		u := newUDPFloatUnit(t, 72)
		tunnel := newFloatFairnessTunnel()
		peerPipe, join := startFloatFairnessWorker(t, u, tunnel)
		gateC1 := tunnel.addGate("c1")
		gateB1 := tunnel.addGate("b1")
		frameC1 := u.frame(validFloatIPv4("c1"))
		frameB1 := u.frame(validFloatIPv4("b1"))
		badCandidate := u.frame([]byte("not-an-ip-payload"))
		enqueueFloatFairnessCandidate(t, u, u.otherAddr, frameC1)
		gateC1.waitEntered(t, "accepted candidate tunnel write")
		injectFloatFairnessBound(t, u, peerPipe, frameB1, 1)
		enqueueFloatFairnessCandidate(t, u, u.otherAddr, badCandidate)
		gateC1.releaseGate()
		gateB1.waitEntered(t, "bound frame before queued rejected candidate")
		if stats := u.srv.Stats(); stats.UDPFloatChecks != 1 || stats.UDPFloatDrops != 0 {
			t.Fatalf("queued rejected candidate preceded ready bound frame: %+v", stats)
		}
		gateB1.releaseGate()
		waitFloatStats(t, u.srv, "queued rejected candidate processed after bound", func(stats ServerStats) bool {
			return stats.UDPFloatChecks == 2 && stats.UDPFloatDrops == 1 && stats.UDPFloatMigrations == 1
		})
		expectFloatFairnessOrder(t,
			readFloatFairnessWrites(t, tunnel, 2, 3*time.Second), "c1", "b1")
		select {
		case extra := <-tunnel.writes:
			t.Fatalf("rejected candidate was forwarded: %q", extra[20:])
		case <-time.After(100 * time.Millisecond):
		}
		join()
	})

	t.Run("candidate_only_progress", func(t *testing.T) {
		u := newUDPFloatUnit(t, 73)
		tunnel := newFloatFairnessTunnel()
		_, join := startFloatFairnessWorker(t, u, tunnel)
		for i := range 3 {
			payload := fmt.Sprintf("candidate-only-%d", i)
			enqueueFloatFairnessCandidate(t, u, u.otherAddr, u.frame(validFloatIPv4(payload)))
			expectFloatFairnessOrder(t,
				readFloatFairnessWrites(t, tunnel, 1, 3*time.Second), payload)
		}
		waitFloatStats(t, u.srv, "candidate-only progress stats", func(stats ServerStats) bool {
			return stats.UDPFloatChecks == 3 && stats.UDPFloatMigrations == 1 && stats.UDPFloatDrops == 0
		})
		waitForTestCondition(t, 3*time.Second, "candidate-only RX accounting", func() bool {
			return u.session.rxPackets.Load() == 3
		})
		join()
	})

	t.Run("ordinary_only_progress", func(t *testing.T) {
		u := newUDPFloatUnit(t, 74)
		tunnel := newFloatFairnessTunnel()
		peerPipe, join := startFloatFairnessWorker(t, u, tunnel)
		frames := make([][]byte, 3)
		names := make([]string, len(frames))
		for i := range frames {
			names[i] = fmt.Sprintf("ordinary-only-%d", i)
			frames[i] = u.frame(validFloatIPv4(names[i]))
		}
		writeCtx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		for _, frame := range frames {
			if err := peerPipe.WritePacket(writeCtx, bytes.Clone(frame)); err != nil {
				cancel()
				t.Fatalf("inject ordinary-only frame: %v", err)
			}
		}
		cancel()
		expectFloatFairnessOrder(t,
			readFloatFairnessWrites(t, tunnel, 3, 3*time.Second),
			names...)
		waitFloatStats(t, u.srv, "ordinary-only progress stats", func(stats ServerStats) bool {
			return stats.UDPFloatChecks == 0 && stats.UDPFloatMigrations == 0 && stats.UDPFloatDrops == 0
		})
		waitForTestCondition(t, 3*time.Second, "ordinary-only RX accounting", func() bool {
			return u.session.rxPackets.Load() == 3
		})
		join()
	})

	t.Run("promoted_before_bound_and_candidate", func(t *testing.T) {
		u := newUDPFloatUnit(t, 75)
		tunnel := newFloatFairnessTunnel()
		peerPipe, join := startFloatFairnessWorker(t, u, tunnel)
		gatePromoted := tunnel.addGate("promoted-first")
		promotedFrame := u.frame(validFloatIPv4("promoted-first"))
		candidateFrame := u.frame(validFloatIPv4("candidate-second"))
		boundFrame := u.frame(validFloatIPv4("bound-third"))
		u.plane.promoted <- bytes.Clone(promotedFrame)
		enqueueFloatFairnessCandidate(t, u, u.otherAddr, candidateFrame)
		gatePromoted.waitEntered(t, "promoted frame tunnel write")
		injectFloatFairnessBound(t, u, peerPipe, boundFrame, 1)
		gatePromoted.releaseGate()
		expectFloatFairnessOrder(t,
			readFloatFairnessWrites(t, tunnel, 3, 3*time.Second),
			"promoted-first", "candidate-second", "bound-third")
		waitFloatStats(t, u.srv, "promoted-before-either stats", func(stats ServerStats) bool {
			return stats.UDPFloatChecks == 1 && stats.UDPFloatMigrations == 1 && stats.UDPFloatDrops == 0
		})
		join()
	})
}

func TestUDPFloatRekeyRolloverUsesFloatedEndpoint(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.MaxSessions = 2
	cfg.AllowUDPFloat = true
	cfg.RekeyInterval = 100 * time.Millisecond
	srv, port, device, serverApp := startTestServer(t, "udp", cfg)
	rekeys := make(chan uint8, 16)
	srv.rekeyDone = func(_ uint64, keyID uint8) {
		select {
		case rekeys <- keyID:
		default:
		}
	}
	running := startAuthTestServer(t, srv, device)
	dialer := newSwitchableUDPDialer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	clientCfg := testClientConfig(pki, "udp", port)
	clientCfg.Dialer = dialer
	rc := startRunningClient(t, clientCfg)
	tr := dialer.controller(t)
	var initial SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "rollover float session active", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == rc.info.PeerID && snapshot.Online {
				initial = snapshot
				return true
			}
		}
		return false
	})
	_, originalPeer := floatSessionPeer(t, srv, rc.info.PeerID)
	checkBidirectional(t, rc, serverApp, "rollover-before")
	waitRekey := func(want uint8) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case keyID := <-rekeys:
				if keyID >= want {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for rekey key ID %d", want)
			}
		}
	}
	waitRekey(1)
	checkBidirectional(t, rc, serverApp, "rollover-after-key1")
	endpointB := floatFreeUDPAddr(t, "udp4", net.IPv4(127, 0, 0, 1))
	if err := tr.switchEndpoint(endpointB); err != nil {
		t.Fatalf("switch endpoint after key1: %v", err)
	}
	checkBidirectional(t, rc, serverApp, "float-after-key1")
	waitFloatStats(t, srv, "migration after key1", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 1
	})
	waitFloatDestination(t, srv, rc.info.PeerID, endpointB.String())
	waitRekey(2)
	checkBidirectional(t, rc, serverApp, "rollover-after-key2")
	endpointC := floatFreeUDPAddr(t, "udp4", net.IPv4(127, 0, 0, 1))
	if err := tr.switchEndpoint(endpointC); err != nil {
		t.Fatalf("switch endpoint after key2: %v", err)
	}
	checkBidirectional(t, rc, serverApp, "float-after-key2")
	waitFloatStats(t, srv, "migration after key2", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 2
	})
	waitFloatDestination(t, srv, rc.info.PeerID, endpointC.String())
	live := waitSessionSnapshot(t, srv, initial.ID, "rollover float accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 5 && s.TXPackets == 5
	})
	_, peer := floatSessionPeer(t, srv, rc.info.PeerID)
	if peer != originalPeer || !sameSessionIdentity(initial, live) ||
		live.EarlyRekeyDrops != 0 || live.AuthenticationDrops != 0 || live.InvalidPayloadDrops != 0 ||
		len(srv.Sessions()) != 1 {
		t.Fatalf("rollover changed float session: initial=%+v live=%+v peer=%p/%p sessions=%+v",
			initial, live, originalPeer, peer, srv.Sessions())
	}
	rc.stop()
	running.stop(t, context.Canceled)
	waitEmptySessionState(t, srv, "rollover float cleanup")
}

func TestUDPFloatProtectedControlAdmissionUnchangedAndNoVerifiedIPPollution(t *testing.T) {
	pki := testPKI(t)
	staticKey := generateStaticKeyV1(t)
	serverV2, clientV2, err := control.GenerateTLSCryptV2Keys([]byte("a10-protected"))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name       string
		serverCtrl ControlProtection
		clientCtrl client.ControlProtection
	}{
		{"plain_forced_cookie", ControlProtection{}, client.ControlProtection{}},
		{"tls_crypt_forced_cookie",
			ControlProtection{Mode: ControlTLSCrypt, Key: staticKey},
			client.ControlProtection{Mode: client.ControlTLSCrypt, Key: staticKey}},
		{"tls_crypt_v2_forced_cookie",
			ControlProtection{Mode: ControlTLSCryptV2, Key: serverV2},
			client.ControlProtection{Mode: client.ControlTLSCryptV2, Key: clientV2}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.ClientIP = netip.Addr{}
			cfg.MaxSessions = 2
			cfg.AllowUDPFloat = true
			cfg.Control = tc.serverCtrl
			cfg.CookiePolicy = CookieForced
			cfg.MaxAdmissionsPerSec = 8
			cfg.AdmissionBurst = 8
			srv, port, running, serverApp := startFloatRunningServer(t, "udp", cfg)
			clientCfg := testClientConfig(pki, "udp", port)
			clientCfg.Control = tc.clientCtrl
			rc := startRunningClient(t, clientCfg)
			var initial SessionSnapshot
			waitForTestCondition(t, 3*time.Second, "protected float session active", func() bool {
				for _, snapshot := range srv.Sessions() {
					if snapshot.PeerID == rc.info.PeerID && snapshot.Online {
						initial = snapshot
						return true
					}
				}
				return false
			})
			checkBidirectional(t, rc, serverApp, "protected-before-candidate")
			before := waitSessionSnapshot(t, srv, initial.ID, "protected accounting before candidate", func(s SessionSnapshot) bool {
				return s.RXPackets == 1 && s.TXPackets == 1
			})
			cookiesBefore := srv.statelessCookiesSent.Load()
			if cookiesBefore == 0 {
				t.Fatal("CookieForced did not issue a stateless UDP cookie during initial control")
			}
			preAuthBefore := srv.preAuthOpens.Load()
			_, peakBefore, trackedBefore, rateBefore, _ := srv.admission.stats()

			attacker := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 2))
			serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
			writeFloatFrame(t, attacker, serverAddr, []byte{byte(wire.DataV2) << 3})
			unknown := make([]byte, 40)
			binary.BigEndian.PutUint32(unknown, uint32(wire.DataV2)<<27|0xfffffe)
			binary.BigEndian.PutUint32(unknown[4:], 1)
			writeFloatFrame(t, attacker, serverAddr, unknown)
			waitFloatStats(t, srv, "protected float cheap rejections", func(stats ServerStats) bool {
				return stats.UDPFloatDrops == 2
			})

			// A candidate naming the active peer passes cheap filters and the
			// float bucket, then fails AEAD in the existing worker. It must not
			// enter initial admission, pre-auth crypto, cookie accounting or the
			// verified-IP table.
			candidate := make([]byte, 48)
			binary.BigEndian.PutUint32(candidate, uint32(wire.DataV2)<<27|(initial.PeerID&0xffffff))
			binary.BigEndian.PutUint32(candidate[4:], 1_000_000)
			writeFloatFrame(t, attacker, serverAddr, candidate)
			stats := waitFloatStats(t, srv, "protected float auth attempt", func(stats ServerStats) bool {
				return stats.UDPFloatChecks == 1 && stats.UDPFloatDrops == 3
			})
			if stats.UDPFloatMigrations != 0 {
				t.Fatalf("protected candidate migrated: %+v", stats)
			}
			pending, peakPending, trackedIPs, rateLimited, _ := srv.admission.stats()
			if pending != 0 || peakPending != peakBefore || trackedIPs != trackedBefore ||
				rateLimited != rateBefore || srv.preAuthOpens.Load() != preAuthBefore ||
				srv.statelessCookiesSent.Load() != cookiesBefore {
				t.Fatalf("float candidate changed initial admission budgets: pending=%d peak=%d->%d tracked=%d->%d rate=%d->%d preAuth=%d->%d cookies=%d->%d",
					pending, peakBefore, peakPending, trackedBefore, trackedIPs, rateBefore, rateLimited,
					preAuthBefore, srv.preAuthOpens.Load(), cookiesBefore, srv.statelessCookiesSent.Load())
			}
			after := sessionSnapshotByID(t, srv, initial.ID)
			if !after.Online || !sameSessionIdentity(before, after) ||
				after.RXPackets != before.RXPackets || after.TXPackets != before.TXPackets ||
				after.AuthenticationDrops != 0 || after.InvalidPayloadDrops != 0 {
				t.Fatalf("protected candidate mutated session: before=%+v after=%+v", before, after)
			}
			checkBidirectional(t, rc, serverApp, "protected-after-candidate")
			live := waitSessionSnapshot(t, srv, initial.ID, "protected recovery accounting", func(s SessionSnapshot) bool {
				return s.RXPackets == 2 && s.TXPackets == 2
			})
			if len(srv.Sessions()) != 1 || !sameSessionIdentity(before, live) || live.AuthenticationDrops != 0 {
				t.Fatalf("protected session state after candidate = %+v sessions=%+v", live, srv.Sessions())
			}
			rc.stop()
			running.stop(t, context.Canceled)
		})
	}
}

func TestUDPFloatAdmissionBucketChargesBeforeEnqueue(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.MaxAdmissionsPerSec = 1
	cfg.AdmissionBurst = 1
	env := startRawFloatEnv(t, pki, cfg)
	raw := env.raw
	_, peer := floatSessionPeer(t, env.srv, raw.peerID)
	originalDestination := floatPeerDestination(t, peer)
	_, peakBefore, trackedBefore, rateBefore, _ := env.srv.admission.stats()

	// Malformed and unknown-Peer-ID candidates are cheap and consume no bucket.
	attacker := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 2))
	writeFloatFrame(t, attacker, env.serverAddr, []byte{byte(wire.DataV2) << 3})
	unknown := make([]byte, 40)
	binary.BigEndian.PutUint32(unknown, uint32(wire.DataV2)<<27|0xfffffe)
	binary.BigEndian.PutUint32(unknown[4:], 1)
	writeFloatFrame(t, attacker, env.serverAddr, unknown)
	waitFloatStats(t, env.srv, "unknown/malformed float drops", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 2
	})

	// First valid candidate receives the burst-1 token and migrates.
	endpointB := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 2))
	frameB := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("bucket-first")))
	writeFloatFrame(t, endpointB, env.serverAddr, frameB)
	env.readTunnelPayload("bucket-first")
	stats := env.waitStats("first budgeted migration", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 1
	})
	if stats.UDPFloatChecks != 1 || stats.UDPFloatDrops != 2 {
		t.Fatalf("stats after first budgeted candidate = %+v", stats)
	}
	waitFloatDestination(t, env.srv, raw.peerID, endpointB.LocalAddr().String())

	// Second fresh candidate immediately after is denied by the empty bucket
	// before copy/acceptance, so its checks do not increase.
	endpointC := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 2))
	frameC := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("bucket-refill")))
	writeFloatFrame(t, endpointC, env.serverAddr, frameC)
	stats = env.waitStats("budget denial before enqueue", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 3
	})
	if stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 {
		t.Fatalf("budget denial stats = %+v", stats)
	}
	if got := floatSessionDestination(t, env.srv, raw.peerID); got != endpointB.LocalAddr().String() {
		t.Fatalf("budget-denied candidate migrated to %q", got)
	}
	expectNoFloatPacket(t, env.serverApp, 100*time.Millisecond, "budget-denied candidate delivery")

	// After configured 1/sec refill, the exact same denied frame (never copied
	// or parsed by the worker) is accepted and forwarded.
	time.Sleep(1100 * time.Millisecond)
	writeFloatFrame(t, endpointC, env.serverAddr, frameC)
	env.readTunnelPayload("bucket-refill")
	stats = env.waitStats("refilled migration", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 2
	})
	if stats.UDPFloatChecks != 2 || stats.UDPFloatDrops != 3 {
		t.Fatalf("refilled migration stats = %+v", stats)
	}
	waitFloatDestination(t, env.srv, raw.peerID, endpointC.LocalAddr().String())

	pending, peakPending, trackedIPs, rateLimited, _ := env.srv.admission.stats()
	if pending != 0 || peakPending != peakBefore || trackedIPs != trackedBefore || rateLimited != rateBefore {
		t.Fatalf("float budget traffic changed admission state: pending=%d peak=%d->%d tracked=%d->%d rate=%d->%d",
			pending, peakBefore, peakPending, trackedBefore, trackedIPs, rateBefore, rateLimited)
	}
	if got := floatSessionDestination(t, env.srv, raw.peerID); got == originalDestination {
		t.Fatalf("peer did not move from original destination %q", got)
	}
	env.close()
	env.running.stop(t, context.Canceled)
}

func TestUDPFloatCollisionWithSameUserDuplicateAllow(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.Gateway = netip.MustParsePrefix("10.49.0.1/29")
	cfg.ClientIP = netip.Addr{}
	cfg.MaxSessions = 2
	cfg.DuplicatePolicy = DuplicateAllow
	cfg.AllowUDPFloat = true
	cfg.RekeyInterval = -1
	srv, port, device, serverApp := startTestServer(t, "udp", cfg)
	running := startAuthTestServer(t, srv, device)
	rawA := dialRawClient(t, "udp", port, pki)
	t.Cleanup(rawA.close)
	rawB := dialRawClient(t, "udp", port, pki)
	t.Cleanup(rawB.close)
	rawA.sendKeyMethodAndPush(t, "udp")
	rawB.sendKeyMethodAndPush(t, "udp")
	var sessions []SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "two duplicate-user float sessions", func() bool {
		sessions = srv.Sessions()
		return len(sessions) == 2 && sessions[0].Online && sessions[1].Online &&
			sessions[0].UserID == sessions[1].UserID &&
			sessions[0].PeerID != sessions[1].PeerID
	})
	var snapA, snapB SessionSnapshot
	for _, snapshot := range sessions {
		switch snapshot.PeerID {
		case rawA.peerID:
			snapA = snapshot
		case rawB.peerID:
			snapB = snapshot
		}
	}
	if snapA.ID == 0 || snapB.ID == 0 || rawA.clientIP == rawB.clientIP {
		t.Fatalf("duplicate-user sessions not isolated: %+v %+v", snapA, snapB)
	}
	rawA.sendPacket(t, ipv4Packet(rawA.clientIP, rawA.gatewayIP, []byte("A-before")))
	rawB.sendPacket(t, ipv4Packet(rawB.clientIP, rawB.gatewayIP, []byte("B-before")))
	buf := make([]byte, 2048)
	readCtx, cancelRead := context.WithTimeout(t.Context(), 3*time.Second)
	seen := map[string]bool{}
	for range 2 {
		n, err := serverApp.ReadPacket(readCtx, buf)
		if err != nil {
			cancelRead()
			t.Fatal(err)
		}
		seen[string(buf[20:n])] = true
	}
	cancelRead()
	if !seen["A-before"] || !seen["B-before"] {
		t.Fatalf("initial duplicate-user traffic = %v", seen)
	}
	liveA := waitSessionSnapshot(t, srv, snapA.ID, "A accounting before collision", func(s SessionSnapshot) bool {
		return s.RXPackets == 1
	})
	liveB := waitSessionSnapshot(t, srv, snapB.ID, "B accounting before collision", func(s SessionSnapshot) bool {
		return s.RXPackets == 1
	})
	_, peerA := floatSessionPeer(t, srv, rawA.peerID)
	_, peerB := floatSessionPeer(t, srv, rawB.peerID)
	destA := floatPeerDestination(t, peerA)
	destB := floatPeerDestination(t, peerB)
	if destA == destB {
		t.Fatalf("duplicate-user sessions share outer endpoint %q", destA)
	}

	// Select session A and target B's active endpoint with a valid fresh A
	// packet. Endpoint ownership must reject the collision without evicting B.
	remoteB := floatPeerRemote(t, peerB)
	collisionFrame := sealFloatFrame(t, rawA.channel,
		ipv4Packet(rawA.clientIP, rawA.gatewayIP, []byte("A-collides-with-B")))
	sessionA, _ := floatSessionPeer(t, srv, rawA.peerID)
	waitForTestCondition(t, 3*time.Second, "A candidate slot ready", func() bool {
		return len(sessionA.floatCandidates) == 0
	})
	select {
	case sessionA.floatCandidates <- udpFloatCandidate{
		packet: bytes.Clone(collisionFrame), remote: remoteB, receivedAt: time.Now(),
	}:
	default:
		t.Fatal("collision candidate slot unexpectedly full")
	}
	stats := waitFloatStats(t, srv, "same-user endpoint collision rejection", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 1
	})
	if stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 {
		t.Fatalf("collision stats = %+v", stats)
	}
	waitForTestCondition(t, 3*time.Second, "collision leaves both endpoints owned by original peers", func() bool {
		return floatPeerDestination(t, peerA) == destA && floatPeerDestination(t, peerB) == destB
	})
	peerA.dispatcher.mu.Lock()
	ownerA := peerA.dispatcher.peers[addrKey(remoteB)]
	ownA := peerA.dispatcher.peers[peerA.key]
	ownB := peerA.dispatcher.peers[peerB.key]
	count := len(peerA.dispatcher.peers)
	peerA.dispatcher.mu.Unlock()
	if ownerA != peerB || ownA != peerA || ownB != peerB || count != 2 {
		t.Fatalf("collision ownership changed: target=%p B=%p A=%p ownA=%p ownB=%p count=%d",
			ownerA, peerB, peerA, ownA, ownB, count)
	}
	expectNoFloatPacket(t, serverApp, 100*time.Millisecond, "colliding A frame forwarded")
	afterA := sessionSnapshotByID(t, srv, liveA.ID)
	afterB := sessionSnapshotByID(t, srv, liveB.ID)
	if !sameSessionIdentity(liveA, afterA) || !sameSessionIdentity(liveB, afterB) ||
		afterA.RXPackets != 1 || afterB.RXPackets != 1 ||
		afterA.AuthenticationDrops != 0 || afterB.AuthenticationDrops != 0 {
		t.Fatalf("collision changed session accounting: A=%+v->%+v B=%+v->%+v", liveA, afterA, liveB, afterB)
	}

	// Both sessions remain healthy on their own endpoints.
	rawA.sendPacket(t, ipv4Packet(rawA.clientIP, rawA.gatewayIP, []byte("A-after")))
	rawB.sendPacket(t, ipv4Packet(rawB.clientIP, rawB.gatewayIP, []byte("B-after")))
	readCtx, cancelRead = context.WithTimeout(t.Context(), 3*time.Second)
	for range 2 {
		n, err := serverApp.ReadPacket(readCtx, buf)
		if err != nil {
			cancelRead()
			t.Fatal(err)
		}
		seen[string(buf[20:n])] = true
	}
	cancelRead()
	if !seen["A-after"] || !seen["B-after"] {
		t.Fatalf("post-collision traffic = %v", seen)
	}
	waitSessionSnapshot(t, srv, snapA.ID, "A post-collision accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 2
	})
	waitSessionSnapshot(t, srv, snapB.ID, "B post-collision accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 2
	})
	if !srv.DisconnectSession(snapA.ID) || !srv.DisconnectSession(snapB.ID) {
		t.Fatal("DisconnectSession rejected colliding sessions")
	}
	rawA.close()
	rawB.close()
	waitEmptySessionState(t, srv, "collision sessions cleanup")
	running.stop(t, context.Canceled)
}

func TestUDPFloatReusedPeerIDStaleCiphertextRejected(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.MaxSessions = 1
	cfg.AllowUDPFloat = true
	cfg.RekeyInterval = -1
	finals := make(chan SessionSnapshot, 4)
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finals <- snapshot }
	srv, port, device, serverApp := startTestServer(t, "udp", cfg)
	running := startAuthTestServer(t, srv, device)

	rawA := dialRawClient(t, "udp", port, pki)
	rawA.sendKeyMethodAndPush(t, "udp")
	var first SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "first peer-ID session active", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == rawA.peerID && snapshot.Online {
				first = snapshot
				return true
			}
		}
		return false
	})
	staleFrame := sealFloatFrame(t, rawA.channel,
		ipv4Packet(rawA.clientIP, rawA.gatewayIP, []byte("stale-old-peer-id")))
	peerIDA := rawA.peerID
	rawA.close()
	if !srv.DisconnectSession(first.ID) {
		t.Fatal("DisconnectSession rejected first session")
	}
	select {
	case final := <-finals:
		if final.ID != first.ID || final.Online {
			t.Fatalf("first final snapshot = %+v", final)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first final snapshot missing")
	}
	waitEmptySessionState(t, srv, "first peer-ID session cleanup")

	rawB := dialRawClient(t, "udp", port, pki)
	t.Cleanup(rawB.close)
	rawB.sendKeyMethodAndPush(t, "udp")
	var second SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "reused peer-ID session active", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == rawB.peerID && snapshot.Online {
				second = snapshot
				return true
			}
		}
		return false
	})
	if rawB.peerID != peerIDA {
		t.Fatalf("second session peer ID = %d, want reused %d", rawB.peerID, peerIDA)
	}
	if second.ID == first.ID || second.ConnectedAt.IsZero() {
		t.Fatalf("reused Peer-ID session not fresh: first=%+v second=%+v", first, second)
	}
	_, peerB := floatSessionPeer(t, srv, rawB.peerID)
	destinationB := floatPeerDestination(t, peerB)

	// Deliver a fresh-header frame sealed with the disconnected session's
	// keys and the reused Peer-ID. It must fail real AEAD under session B.
	alt := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	writeFloatFrame(t, alt, serverAddr, staleFrame)
	stats := waitFloatStats(t, srv, "reused Peer-ID stale ciphertext rejection", func(stats ServerStats) bool {
		return stats.UDPFloatChecks == 1 && stats.UDPFloatDrops == 1
	})
	if stats.UDPFloatMigrations != 0 {
		t.Fatalf("reused Peer-ID stale frame migrated: %+v", stats)
	}
	waitForTestCondition(t, 3*time.Second, "reused Peer-ID endpoint unchanged", func() bool {
		return floatPeerDestination(t, peerB) == destinationB
	})
	expectNoFloatPacket(t, serverApp, 100*time.Millisecond, "stale Peer-ID ciphertext forwarded")
	afterStale := sessionSnapshotByID(t, srv, second.ID)
	if !sameSessionIdentity(second, afterStale) || afterStale.RXPackets != 0 ||
		afterStale.AuthenticationDrops != 0 || afterStale.InvalidPayloadDrops != 0 {
		t.Fatalf("reused Peer-ID session mutated by stale ciphertext: %+v", afterStale)
	}
	// Session B still authenticates its own fresh packets on its endpoint.
	rawB.sendPacket(t, ipv4Packet(rawB.clientIP, rawB.gatewayIP, []byte("B-fresh")))
	buf := make([]byte, 2048)
	readCtx, cancelRead := context.WithTimeout(t.Context(), 3*time.Second)
	n, err := serverApp.ReadPacket(readCtx, buf)
	cancelRead()
	if err != nil || string(buf[20:n]) != "B-fresh" {
		t.Fatalf("fresh B packet after stale rejection = %d %v", n, err)
	}
	waitSessionSnapshot(t, srv, second.ID, "fresh B accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 1
	})
	if !srv.DisconnectSession(second.ID) {
		t.Fatal("DisconnectSession rejected reused Peer-ID session")
	}
	rawB.close()
	waitEmptySessionState(t, srv, "reused Peer-ID cleanup")
	running.stop(t, context.Canceled)
}

func TestUDPFloatShutdownDrainsCandidatesAndReservesEndpoint(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.AllowUDPFloat = true
	cfg.RekeyInterval = -1
	deviceRaw, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = serverApp.Close()
	})
	gated := &gatedWriteTunnel{
		device: deviceRaw, matchPayload: []byte("hold-candidate"),
		entered: make(chan struct{}), cancelObserved: make(chan struct{}),
		releaseGate: make(chan struct{}),
	}
	type callbackResult struct {
		snapshot SessionSnapshot
		drops    uint64
	}
	callbackCh := make(chan callbackResult, 2)
	var server *Server
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) {
		callbackCh <- callbackResult{snapshot: snapshot, drops: server.Stats().UDPFloatDrops}
	}
	server, port := authTestServer(t, "udp", cfg)
	running := startAuthTestServer(t, server, gated)
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gated.releaseGate) }) }
	t.Cleanup(release)

	raw := dialRawClient(t, "udp", port, pki)
	t.Cleanup(raw.close)
	raw.sendKeyMethodAndPush(t, "udp")
	var initial SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "gated float session active", func() bool {
		for _, snapshot := range server.Sessions() {
			if snapshot.PeerID == raw.peerID && snapshot.Online {
				initial = snapshot
				return true
			}
		}
		return false
	})
	if err := raw.raw.WritePacket(t.Context(),
		sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("hold-candidate")))); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gated.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("readNetwork worker did not block in tunnel write")
	}
	session, peer := floatSessionPeer(t, server, raw.peerID)
	oldKey := peer.key
	oldRemote := floatPeerRemote(t, peer)
	peer.dispatcher.mu.Lock()
	reservedBefore := peer.dispatcher.peers[oldKey] == peer
	peer.dispatcher.mu.Unlock()
	if !reservedBefore {
		t.Fatal("endpoint not reserved before shutdown")
	}
	if replacement, ok := peer.dispatcher.registerPeer(oldRemote); ok || replacement != nil {
		t.Fatal("duplicate endpoint registration succeeded while peer reserved")
	}
	dropsBefore := server.Stats().UDPFloatDrops
	session.floatCandidates <- udpFloatCandidate{
		packet: bytes.Clone(sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("queued-before-close")))),
		remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43001}, receivedAt: time.Now(),
	}
	if !server.DisconnectSession(initial.ID) {
		t.Fatal("DisconnectSession rejected gated session")
	}
	select {
	case <-gated.cancelObserved:
	case <-time.After(3 * time.Second):
		t.Fatal("gated worker did not observe shutdown cancellation")
	}
	// While the worker is still joined, closing must already stop accepting
	// candidates into the session but retain endpoint ownership.
	waitForTestCondition(t, 3*time.Second, "closing session unpublished while worker gated", func() bool {
		server.sessionsMu.RLock()
		_, inByPeer := server.byPeerID[raw.peerID]
		state := session.state
		server.sessionsMu.RUnlock()
		return !inByPeer && state == sessionClosing
	})
	waitForTestCondition(t, 3*time.Second, "peer stopped while worker remains gated", func() bool {
		peer.dispatcher.mu.Lock()
		defer peer.dispatcher.mu.Unlock()
		return peer.dispatcher.peers[oldKey] == peer && peer.stopped
	})
	peer.dispatcher.mu.Lock()
	stillMapped := peer.dispatcher.peers[oldKey] == peer
	stopped := peer.stopped
	peer.dispatcher.mu.Unlock()
	if !stillMapped || !stopped {
		t.Fatalf("endpoint reservation during worker join: mapped=%t stopped=%t", stillMapped, stopped)
	}
	if replacement, ok := peer.dispatcher.registerPeer(oldRemote); ok || replacement != nil {
		t.Fatal("closing peer endpoint was released before worker join")
	}
	// A new candidate for this closing session is rejected at registry lookup
	// while the already-queued candidate remains for shutdown drain.
	alt := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	writeFloatFrame(t, alt, serverAddr, sealFloatFrame(t, raw.channel,
		ipv4Packet("10.49.0.2", "10.49.0.1", []byte("candidate-while-closing"))))
	waitForTestCondition(t, 3*time.Second, "closing session candidate rejected", func() bool {
		return server.Stats().UDPFloatDrops == dropsBefore+1
	})
	if len(session.floatCandidates) != 1 {
		t.Fatalf("closing candidate queue length = %d, want 1", len(session.floatCandidates))
	}
	select {
	case result := <-callbackCh:
		t.Fatalf("final callback ran before worker join/candidate drain: %+v", result)
	default:
	}

	release()
	var result callbackResult
	select {
	case result = <-callbackCh:
	case <-time.After(5 * time.Second):
		t.Fatal("gated session final callback missing")
	}
	if result.snapshot.ID != initial.ID || result.snapshot.Online ||
		result.snapshot.RXPackets != 0 || result.snapshot.ForwardingWriteDrops != 1 {
		t.Fatalf("gated final snapshot = %+v", result.snapshot)
	}
	if result.drops != dropsBefore+2 {
		t.Fatalf("drops accounted before final callback = %d, want %d (before=%d)",
			result.drops, dropsBefore+2, dropsBefore)
	}
	select {
	case extra := <-callbackCh:
		t.Fatalf("duplicate final callback: %+v", extra)
	default:
	}
	waitEmptySessionState(t, server, "gated float session cleanup")
	peer.dispatcher.mu.Lock()
	remaining := peer.dispatcher.peers[oldKey]
	peerCount := len(peer.dispatcher.peers)
	peer.dispatcher.mu.Unlock()
	if remaining != nil || peerCount != 0 {
		t.Fatalf("endpoint mapping retained after cleanup: remaining=%v count=%d", remaining, peerCount)
	}
	finalAfter := sessionSnapshotLocked(session)
	if finalAfter != result.snapshot {
		t.Fatalf("final snapshot mutated after callback: before=%+v after=%+v", result.snapshot, finalAfter)
	}
	if got := server.Stats().UDPFloatDrops; got != result.drops {
		t.Fatalf("float drops mutated after final snapshot: callback=%d now=%d", result.drops, got)
	}
	raw.close()
	running.stop(t, context.Canceled)
}

func TestUDPFloatActiveSessionIsolation(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.MaxSessions = 2
	cfg.AllowUDPFloat = true
	cfg.DuplicatePolicy = DuplicateAllow
	cfg.RekeyInterval = -1
	srv, port, running, serverApp := startFloatRunningServer(t, "udp", cfg)
	dialerA := newSwitchableUDPDialer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	cfgA := testClientConfig(pki, "udp", port)
	cfgA.Dialer = dialerA
	a := startRunningClient(t, cfgA)
	b := startRunningClient(t, testClientConfig(pki, "udp", port))
	var initialA, initialB SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "two float isolation sessions active", func() bool {
		sessions := srv.Sessions()
		if len(sessions) != 2 {
			return false
		}
		for _, snapshot := range sessions {
			switch snapshot.PeerID {
			case a.info.PeerID:
				initialA = snapshot
			case b.info.PeerID:
				initialB = snapshot
			}
		}
		return initialA.Online && initialB.Online
	})
	checkBidirectional(t, a, serverApp, "isolation-a-before")
	checkBidirectional(t, b, serverApp, "isolation-b-before")
	beforeA := waitSessionSnapshot(t, srv, initialA.ID, "A accounting before float", func(s SessionSnapshot) bool {
		return s.RXPackets == 1 && s.TXPackets == 1
	})
	beforeB := waitSessionSnapshot(t, srv, initialB.ID, "B accounting before A float", func(s SessionSnapshot) bool {
		return s.RXPackets == 1 && s.TXPackets == 1
	})
	_, peerB := floatSessionPeer(t, srv, b.info.PeerID)
	destB := floatPeerDestination(t, peerB)
	tr := dialerA.controller(t)
	if err := tr.switchEndpoint(floatFreeUDPAddr(t, "udp4", net.IPv4(127, 0, 0, 1))); err != nil {
		t.Fatalf("switch A endpoint: %v", err)
	}
	checkBidirectional(t, a, serverApp, "isolation-a-after")
	waitFloatStats(t, srv, "A isolated migration", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 1 && stats.UDPFloatDrops == 0
	})
	afterA := waitSessionSnapshot(t, srv, initialA.ID, "A accounting after float", func(s SessionSnapshot) bool {
		return s.RXPackets == 2 && s.TXPackets == 2
	})
	if !sameSessionIdentity(beforeA, afterA) {
		t.Fatalf("A identity changed: before=%+v after=%+v", beforeA, afterA)
	}
	afterB := sessionSnapshotByID(t, srv, initialB.ID)
	if !sameSessionIdentity(beforeB, afterB) || afterB != beforeB ||
		floatPeerDestination(t, peerB) != destB {
		t.Fatalf("B mutated by A float: before=%+v after=%+v dest=%q/%q",
			beforeB, afterB, destB, floatPeerDestination(t, peerB))
	}
	checkBidirectional(t, b, serverApp, "isolation-b-after-a")
	waitSessionSnapshot(t, srv, initialB.ID, "B accounting after own traffic", func(s SessionSnapshot) bool {
		return s.RXPackets == 2 && s.TXPackets == 2
	})
	// A rejected candidate for A from a random endpoint doesn't affect B.
	alt := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	bad := make([]byte, 48)
	binary.BigEndian.PutUint32(bad, uint32(wire.DataV2)<<27|(initialA.PeerID&0xffffff))
	binary.BigEndian.PutUint32(bad[4:], 2)
	writeFloatFrame(t, alt, serverAddr, bad)
	waitFloatStats(t, srv, "A rejected candidate", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 1
	})
	if got := sessionSnapshotByID(t, srv, initialB.ID); got.RXPackets != 2 || got.TXPackets != 2 ||
		got.AuthenticationDrops != 0 || got.InvalidPayloadDrops != 0 || !sameSessionIdentity(beforeB, got) {
		t.Fatalf("B mutated by A rejected candidate: %+v", got)
	}
	// B continues unaffected.
	checkBidirectional(t, b, serverApp, "isolation-b-after-reject")
	waitSessionSnapshot(t, srv, initialB.ID, "B final isolation accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 3 && s.TXPackets == 3
	})
	running.stop(t, context.Canceled)
	a.stop()
	b.stop()
	waitEmptySessionState(t, srv, "isolation sessions cleanup")
}

func TestUDPFloatControlledPressureProgressAndBounds(t *testing.T) {
	pki := testPKI(t)
	staticKey := generateStaticKeyV1(t)
	cfg := testServerConfig(t, pki)
	cfg.Gateway = netip.MustParsePrefix("10.49.0.1/29")
	cfg.ClientIP = netip.Addr{}
	cfg.MaxSessions = 2
	cfg.DuplicatePolicy = DuplicateAllow
	cfg.AllowUDPFloat = true
	cfg.Control = ControlProtection{Mode: ControlTLSCrypt, Key: staticKey}
	cfg.CookiePolicy = CookieForced
	cfg.MaxAdmissionsPerSec = 400
	cfg.AdmissionBurst = 32
	cfg.RekeyInterval = -1
	finals := make(chan SessionSnapshot, 4)
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finals <- snapshot }
	srv, port, running, serverApp := startFloatRunningServer(t, "udp", cfg)
	dialerA := newSwitchableUDPDialer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	clientControl := client.ControlProtection{Mode: client.ControlTLSCrypt, Key: staticKey}
	cfgA := testClientConfig(pki, "udp", port)
	cfgA.Control = clientControl
	cfgA.Dialer = dialerA
	a := startRunningClient(t, cfgA)
	cfgB := testClientConfig(pki, "udp", port)
	cfgB.Control = clientControl
	b := startRunningClient(t, cfgB)
	var initialA, initialB SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "two pressure sessions active", func() bool {
		sessions := srv.Sessions()
		if len(sessions) != 2 {
			return false
		}
		for _, snapshot := range sessions {
			switch snapshot.PeerID {
			case a.info.PeerID:
				initialA = snapshot
			case b.info.PeerID:
				initialB = snapshot
			}
		}
		return initialA.Online && initialB.Online
	})
	sessionA, peerA := floatSessionPeer(t, srv, a.info.PeerID)
	_, peerB := floatSessionPeer(t, srv, b.info.PeerID)
	destA, destB := floatPeerDestination(t, peerA), floatPeerDestination(t, peerB)
	_, peakBefore, trackedBefore, rateBefore, _ := srv.admission.stats()
	preAuthBefore := srv.preAuthOpens.Load()
	cookiesBefore := srv.statelessCookiesSent.Load()
	statsBefore := srv.Stats()

	targetFrame := make([]byte, 48)
	binary.BigEndian.PutUint32(targetFrame, uint32(wire.DataV2)<<27|(a.info.PeerID&0xffffff))
	binary.BigEndian.PutUint32(targetFrame[4:], 1_000_000)
	unknownFrame := make([]byte, 40)
	binary.BigEndian.PutUint32(unknownFrame, uint32(wire.DataV2)<<27|0xfffffe)
	binary.BigEndian.PutUint32(unknownFrame[4:], 1_000_000)
	attacker := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 2))
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	producerCtx, stopProducer := context.WithTimeout(t.Context(), 30*time.Second)
	var sent atomic.Int64
	started := make(chan struct{})
	producerDone := make(chan struct{})
	var producerErr error
	pressureStart := time.Now()
	t.Cleanup(func() {
		stopProducer()
		select {
		case <-producerDone:
		case <-time.After(3 * time.Second):
			t.Error("controlled pressure producer did not join during cleanup")
		}
	})
	go func() {
		defer close(producerDone)
		var startOnce sync.Once
		for n := int64(0); ; n++ {
			select {
			case <-producerCtx.Done():
				return
			default:
			}
			frame := targetFrame
			if n%4 == 3 {
				frame = unknownFrame
			}
			if _, err := attacker.WriteTo(frame, serverAddr); err != nil {
				if producerCtx.Err() == nil {
					producerErr = err
				}
				return
			}
			sent.Add(1)
			startOnce.Do(func() { close(started) })
			select {
			case <-producerCtx.Done():
				return
			case <-time.After(time.Millisecond):
			}
		}
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("controlled pressure producer did not start")
	}

	// Keep both the targeted and unrelated sessions exchanging real bound
	// traffic while invalid candidates and unknown IDs are actively arriving.
	for round := range 5 {
		sentBefore := sent.Load()
		checkBidirectional(t, a, serverApp, fmt.Sprintf("pressure-a-%d", round))
		checkBidirectional(t, b, serverApp, fmt.Sprintf("pressure-b-%d", round))
		if got := len(sessionA.floatCandidates); got > cap(sessionA.floatCandidates) || got > 1 {
			t.Fatalf("candidate slot exceeded bound during pressure: %d", got)
		}
		time.Sleep(10 * time.Millisecond)
		if err := producerCtx.Err(); err != nil {
			t.Fatalf("pressure producer expired before measured round %d: %v", round, err)
		}
		select {
		case <-producerDone:
			t.Fatalf("pressure producer exited before measured round %d: %v", round, producerErr)
		default:
		}
		if sent.Load() <= sentBefore {
			t.Fatalf("pressure producer did not advance during measured round %d", round)
		}
	}
	sentDuringRounds := sent.Load()
	if sentDuringRounds < 5 {
		t.Fatalf("pressure producer sent too few frames during rounds: %d", sentDuringRounds)
	}
	if err := producerCtx.Err(); err != nil {
		t.Fatalf("pressure producer exited before rounds completed: %v", err)
	}
	waitSessionSnapshot(t, srv, initialA.ID, "target pressure accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 5 && s.TXPackets == 5
	})
	waitSessionSnapshot(t, srv, initialB.ID, "unrelated pressure accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 5 && s.TXPackets == 5
	})
	select {
	case early := <-finals:
		t.Fatalf("unexpected session close during pressure: %+v", early)
	default:
	}
	stopProducer()
	select {
	case <-producerDone:
		if producerErr != nil {
			t.Fatalf("pressure producer error: %v", producerErr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pressure producer did not join")
	}
	// Let the finite accepted queue drain before measuring the token budget.
	waitForTestCondition(t, 2*time.Second, "pressure candidate queue drained", func() bool {
		return len(sessionA.floatCandidates) == 0
	})
	time.Sleep(50 * time.Millisecond)
	elapsed := time.Since(pressureStart)
	statsAfter := srv.Stats()
	checks := statsAfter.UDPFloatChecks - statsBefore.UDPFloatChecks
	drops := statsAfter.UDPFloatDrops - statsBefore.UDPFloatDrops
	if checks == 0 || drops == 0 || statsAfter.UDPFloatMigrations != statsBefore.UDPFloatMigrations {
		t.Fatalf("controlled pressure float stats: before=%+v after=%+v", statsBefore, statsAfter)
	}
	maxChecks := uint64(cfg.AdmissionBurst) +
		uint64(math.Ceil(float64(cfg.MaxAdmissionsPerSec)*elapsed.Seconds())) + 4
	if checks > maxChecks {
		t.Fatalf("FloatChecks=%d exceeded burst+rate*elapsed bound=%d (elapsed=%s)", checks, maxChecks, elapsed)
	}
	if floatPeerDestination(t, peerA) != destA || floatPeerDestination(t, peerB) != destB {
		t.Fatal("rejected pressure candidates changed an endpoint")
	}
	liveA := sessionSnapshotByID(t, srv, initialA.ID)
	liveB := sessionSnapshotByID(t, srv, initialB.ID)
	if !liveA.Online || !liveB.Online || !sameSessionIdentity(initialA, liveA) ||
		!sameSessionIdentity(initialB, liveB) ||
		liveA.RXPackets != 5 || liveA.TXPackets != 5 ||
		liveB.RXPackets != 5 || liveB.TXPackets != 5 ||
		liveA.AuthenticationDrops != 0 || liveB.AuthenticationDrops != 0 ||
		liveA.InvalidPayloadDrops != 0 || liveB.InvalidPayloadDrops != 0 {
		t.Fatalf("pressure mutated session state: A=%+v B=%+v", liveA, liveB)
	}
	pending, peakAfter, trackedAfter, rateAfter, _ := srv.admission.stats()
	if pending != 0 || peakAfter != peakBefore || trackedAfter != trackedBefore ||
		rateAfter != rateBefore || srv.preAuthOpens.Load() != preAuthBefore ||
		srv.statelessCookiesSent.Load() != cookiesBefore || len(srv.Sessions()) != 2 {
		t.Fatalf("pressure changed admission state: pending=%d peak=%d->%d tracked=%d->%d rate=%d->%d preAuth=%d->%d cookies=%d->%d sessions=%d",
			pending, peakBefore, peakAfter, trackedBefore, trackedAfter, rateBefore, rateAfter,
			preAuthBefore, srv.preAuthOpens.Load(), cookiesBefore, srv.statelessCookiesSent.Load(), len(srv.Sessions()))
	}

	// After pressure stops and the existing bucket refills, genuine fresh
	// authenticated traffic migrates the targeted session and both sessions
	// continue bidirectional traffic cleanly.
	tr := dialerA.controller(t)
	if err := tr.switchEndpoint(floatFreeUDPAddr(t, "udp4", net.IPv4(127, 0, 0, 1))); err != nil {
		t.Fatalf("switch endpoint after pressure: %v", err)
	}
	checkBidirectional(t, a, serverApp, "pressure-after-refill-a")
	waitFloatStats(t, srv, "migration after pressure refill", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == statsBefore.UDPFloatMigrations+1
	})
	if got := floatSessionDestination(t, srv, a.info.PeerID); got == destA {
		t.Fatalf("target endpoint did not move after pressure: %q", got)
	}
	afterRefillA := waitSessionSnapshot(t, srv, initialA.ID, "after pressure refill accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 6 && s.TXPackets == 6
	})
	if !sameSessionIdentity(initialA, afterRefillA) || floatSessionDestination(t, srv, b.info.PeerID) != destB {
		t.Fatalf("post-pressure migration changed identity/isolation: %+v", afterRefillA)
	}
	if stats := srv.Stats(); stats.UDPFloatDrops != statsAfter.UDPFloatDrops {
		t.Fatalf("post-pressure genuine candidate altered drop count: before=%d after=%d",
			statsAfter.UDPFloatDrops, stats.UDPFloatDrops)
	}
	running.stop(t, context.Canceled)
	a.stop()
	b.stop()
	waitEmptySessionState(t, srv, "pressure sessions cleanup")
}

func TestUDPFloatUnitRemoteValidation(t *testing.T) {
	valid := []*net.UDPAddr{
		{IP: net.IPv4(127, 0, 0, 1), Port: 1194},
		{IP: net.ParseIP("127.0.0.1"), Port: 1194},
		{IP: net.ParseIP("::1"), Port: 65535},
		{IP: net.ParseIP("fe80::1"), Port: 1194, Zone: "eth0"},
	}
	for _, remote := range valid {
		got, ok := validateUDPFloatRemote(remote)
		if !ok || got == remote || got.Port != remote.Port || got.Zone != remote.Zone ||
			!bytes.Equal(got.IP, remote.IP[len(remote.IP)-len(got.IP):]) {
			t.Fatalf("valid remote %+v => %+v, %t", remote, got, ok)
		}
		got.IP[0] ^= 0xff
		if bytes.Equal(got.IP, remote.IP[len(remote.IP)-len(got.IP):]) {
			t.Fatalf("validated remote aliases input IP: %+v", remote)
		}
	}
	invalid := []net.Addr{
		nil,
		&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194},
		&net.UDPAddr{Port: 1194},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 65536},
		&net.UDPAddr{IP: net.IPv4zero, Port: 1194},
		&net.UDPAddr{IP: net.ParseIP("0.0.0.0"), Port: 1194},
		&net.UDPAddr{IP: net.ParseIP("::"), Port: 1194},
		&net.UDPAddr{IP: net.IPv4(224, 0, 0, 1), Port: 1194},
		&net.UDPAddr{IP: net.ParseIP("ff02::1"), Port: 1194},
		&net.UDPAddr{IP: net.IPv4bcast, Port: 1194},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194, Zone: "zone-on-v4"},
		&net.UDPAddr{IP: net.IP{1, 2, 3}, Port: 1194},
	}
	for _, remote := range invalid {
		if got, ok := validateUDPFloatRemote(remote); ok || got != nil {
			t.Fatalf("invalid remote %#v => %+v, %t", remote, got, ok)
		}
	}
}

func TestUDPFloatUnitHandlerAdmissionBudgetAndCopy(t *testing.T) {
	t.Run("cheap_rejections_do_not_charge_bucket_or_registries", func(t *testing.T) {
		u := newUDPFloatUnit(t, 51)
		lim := newFloatAdmission(1, 1)
		u.srv.admission = lim
		validFrame := u.frame(validFloatIPv4("handler-valid"))

		malformed := []byte{byte(wire.DataV2) << 3}
		u.srv.handleUDPFloatCandidate(malformed, u.otherAddr)
		unknown := bytes.Clone(validFrame)
		binary.BigEndian.PutUint32(unknown, uint32(wire.DataV2)<<27|0xfffffe)
		u.srv.handleUDPFloatCandidate(unknown, u.otherAddr)
		u.srv.handleUDPFloatCandidate(validFrame, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		other := newUDPPeerWithQueue(u.disp, u.otherAddr, addrKey(u.otherAddr), 4)
		u.disp.peers[other.key] = other
		u.srv.handleUDPFloatCandidate(validFrame, u.otherAddr)
		u.disp.mu.Lock()
		delete(u.disp.peers, other.key)
		u.disp.mu.Unlock()
		u.srv.sessionsMu.Lock()
		u.session.state = sessionClosing
		u.srv.sessionsMu.Unlock()
		u.srv.handleUDPFloatCandidate(validFrame, u.oldAddr)
		u.srv.sessionsMu.Lock()
		u.session.state = sessionActive
		u.srv.sessionsMu.Unlock()

		if stats := u.srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 || stats.UDPFloatDrops != 5 {
			t.Fatalf("cheap rejection stats = %+v", stats)
		}
		lim.mu.Lock()
		bucketTouched := !lim.udpFloat.last.IsZero() || lim.udpFloat.tokens != 0
		pending, tracked := lim.pending, len(lim.ipRing)
		lim.mu.Unlock()
		if bucketTouched || pending != 0 || tracked != 0 {
			t.Fatalf("cheap rejections charged state: bucket=%t pending=%d tracked=%d", bucketTouched, pending, tracked)
		}
	})

	t.Run("slot_full_does_not_charge_budget", func(t *testing.T) {
		u := newUDPFloatUnit(t, 52)
		lim := newFloatAdmission(1, 1)
		u.srv.admission = lim
		u.session.floatCandidates <- udpFloatCandidate{packet: []byte{1}, remote: u.oldAddr, receivedAt: time.Now()}
		u.srv.handleUDPFloatCandidate(u.frame(validFloatIPv4("slot-full")), u.otherAddr)
		if stats := u.srv.Stats(); stats.UDPFloatDrops != 1 || stats.UDPFloatChecks != 0 {
			t.Fatalf("slot-full stats = %+v", stats)
		}
		lim.mu.Lock()
		bucketTouched := !lim.udpFloat.last.IsZero() || lim.udpFloat.tokens != 0
		lim.mu.Unlock()
		if bucketTouched {
			t.Fatal("slot-full rejection charged float token bucket")
		}
		if len(u.session.floatCandidates) != 1 {
			t.Fatalf("slot-full changed queue length to %d", len(u.session.floatCandidates))
		}
	})

	t.Run("copies_only_after_budget_detaches_and_bounds_enqueue", func(t *testing.T) {
		u := newUDPFloatUnit(t, 53)
		lim := newFloatAdmission(1, 1)
		u.srv.admission = lim
		remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 41001}
		frame := u.frame(validFloatIPv4("handler-copy"))
		u.srv.handleUDPFloatCandidate(frame, remote)
		if stats := u.srv.Stats(); stats.UDPFloatDrops != 0 || stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 {
			t.Fatalf("successful enqueue stats = %+v", stats)
		}
		if len(u.session.floatCandidates) != 1 {
			t.Fatalf("candidate queue length = %d, want 1", len(u.session.floatCandidates))
		}
		lim.mu.Lock()
		tokens := lim.udpFloat.tokens
		lim.mu.Unlock()
		if tokens != 0 {
			t.Fatalf("float bucket tokens after enqueue = %v, want 0", tokens)
		}
		frame[0] ^= 0xff
		remote.IP[0], remote.Port = 10, 1
		candidate := <-u.session.floatCandidates
		sealed := u.frame(validFloatIPv4("unused"))
		_ = sealed
		if candidate.receivedAt.IsZero() || len(candidate.packet) == 0 ||
			candidate.packet[0] == frame[0] || candidate.remote.String() == remote.String() {
			t.Fatalf("candidate was not detached: %+v", candidate)
		}
		candidateRemote, ok := candidate.remote.(*net.UDPAddr)
		if !ok || candidateRemote.Port != 41001 || !candidateRemote.IP.Equal(net.IPv4(127, 0, 0, 1)) {
			t.Fatalf("detached candidate remote = %#v", candidate.remote)
		}
		// The bucket is empty: even with an empty slot, a second candidate is
		// rejected before packet copy/acceptance.
		second := u.frame(validFloatIPv4("handler-budget-denied"))
		u.srv.handleUDPFloatCandidate(second, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 41002})
		if len(u.session.floatCandidates) != 0 {
			t.Fatal("budget-denied candidate was enqueued")
		}
		if stats := u.srv.Stats(); stats.UDPFloatDrops != 1 || stats.UDPFloatChecks != 0 {
			t.Fatalf("budget denial stats = %+v", stats)
		}
		// Simulate token refill and verify the exact same denied frame can then
		// be accepted and enqueued (it was never copied or authenticated).
		lim.mu.Lock()
		lim.udpFloat.tokens = 1
		lim.udpFloat.last = time.Now()
		lim.mu.Unlock()
		u.srv.handleUDPFloatCandidate(second, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2), Port: 41002})
		if len(u.session.floatCandidates) != 1 {
			t.Fatalf("refilled candidate queue length = %d, want 1", len(u.session.floatCandidates))
		}
		if stats := u.srv.Stats(); stats.UDPFloatDrops != 1 {
			t.Fatalf("refilled stats = %+v", stats)
		}
	})

	t.Run("canceled_and_stale_registry_reject_without_bucket", func(t *testing.T) {
		u := newUDPFloatUnit(t, 54)
		lim := newFloatAdmission(1, 1)
		u.srv.admission = lim
		u.srv.sessionsMu.Lock()
		delete(u.srv.byPeerID, u.peerID)
		u.srv.sessionsMu.Unlock()
		frame := u.frame(validFloatIPv4("handler-canceled"))
		u.srv.handleUDPFloatCandidate(frame, u.otherAddr)
		u.srv.sessionsMu.Lock()
		u.srv.byPeerID[u.peerID] = u.session
		u.srv.sessionsMu.Unlock()
		u.cancel(ErrSessionDisconnected)
		u.srv.handleUDPFloatCandidate(frame, u.otherAddr)
		if stats := u.srv.Stats(); stats.UDPFloatDrops != 2 || stats.UDPFloatChecks != 0 {
			t.Fatalf("canceled/stale handler stats = %+v", stats)
		}
		lim.mu.Lock()
		bucketTouched := !lim.udpFloat.last.IsZero() || lim.udpFloat.tokens != 0
		lim.mu.Unlock()
		if bucketTouched || len(u.session.floatCandidates) != 0 {
			t.Fatalf("canceled/stale rejection charged state: bucket=%t len=%d",
				bucketTouched, len(u.session.floatCandidates))
		}
	})

	t.Run("serialized_enqueue_rechecks_endpoint_and_peer_state", func(t *testing.T) {
		u := newUDPFloatUnit(t, 55)
		candidate := udpFloatCandidate{packet: []byte{1}, remote: u.otherAddr, receivedAt: time.Now()}
		targetKey := addrKey(u.otherAddr)
		enqueue := func() bool {
			u.srv.sessionsMu.RLock()
			defer u.srv.sessionsMu.RUnlock()
			return u.disp.tryEnqueueFloatCandidateLocked(u.session, u.peer, targetKey, candidate)
		}
		if !enqueue() || len(u.session.floatCandidates) != 1 {
			t.Fatal("valid serialized enqueue failed")
		}
		<-u.session.floatCandidates
		// Same as current endpoint is a stale selection, not a new endpoint.
		if u.disp.tryEnqueueFloatCandidateLocked(u.session, u.peer, u.peer.key, candidate) {
			t.Fatal("stale current-endpoint selection enqueued")
		}
		// Occupied endpoint collision.
		other := newUDPPeerWithQueue(u.disp, u.otherAddr, targetKey, 4)
		u.disp.peers[targetKey] = other
		if enqueue() {
			t.Fatal("collision enqueue accepted")
		}
		delete(u.disp.peers, targetKey)
		// Stopped peer.
		u.disp.mu.Lock()
		u.peer.stopped = true
		u.disp.mu.Unlock()
		if enqueue() {
			t.Fatal("stopped peer enqueue accepted")
		}
		u.disp.mu.Lock()
		u.peer.stopped = false
		u.disp.mu.Unlock()
		// Stale dispatcher mapping.
		u.disp.mu.Lock()
		delete(u.disp.peers, u.peer.key)
		u.disp.mu.Unlock()
		if enqueue() {
			t.Fatal("stale mapping enqueue accepted")
		}
		if len(u.session.floatCandidates) != 0 {
			t.Fatalf("rejected serialized enqueues queued %d candidates", len(u.session.floatCandidates))
		}
	})
}

func TestUDPFloatUnitTokenBucketsAreIndependent(t *testing.T) {
	lim := newFloatAdmission(2, 2)
	now := time.Unix(1000, 0)
	remote := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194}
	if !lim.allowRate(remote, now) || !lim.allowRate(remote, now) || lim.allowRate(remote, now) {
		t.Fatal("global/per-IP bucket burst/rate mismatch")
	}
	if !lim.allowPreAuth(now) || !lim.allowPreAuth(now) || lim.allowPreAuth(now) {
		t.Fatal("pre-auth bucket was affected by global bucket or burst/rate mismatch")
	}
	if !lim.allowUDPFloat(now) || !lim.allowUDPFloat(now) || lim.allowUDPFloat(now) {
		t.Fatal("float bucket was affected by pre-auth bucket or burst/rate mismatch")
	}
	if !lim.allowUDPFloat(now.Add(500 * time.Millisecond)) {
		t.Fatal("float bucket did not refill at configured rate")
	}
	if lim.allowPreAuth(now) {
		t.Fatal("float refill changed pre-auth bucket")
	}
	if !lim.allowPreAuth(now.Add(500 * time.Millisecond)) {
		t.Fatal("pre-auth bucket did not refill independently")
	}
}

type floatPacketWrite struct {
	packet []byte
	addr   net.Addr
}

type floatWriteResult struct {
	n   int
	err error
}

type floatTimeoutError struct{}

func (floatTimeoutError) Error() string   { return "i/o timeout" }
func (floatTimeoutError) Timeout() bool   { return true }
func (floatTimeoutError) Temporary() bool { return true }

type floatBlockingWriteConn struct {
	entered   chan floatPacketWrite
	release   chan floatWriteResult
	closed    chan struct{}
	closeOnce sync.Once

	mu         sync.Mutex
	deadline   time.Time
	deadlineCh chan struct{}
}

func newFloatBlockingWriteConn() *floatBlockingWriteConn {
	return &floatBlockingWriteConn{
		entered:    make(chan floatPacketWrite, 1),
		release:    make(chan floatWriteResult, 1),
		closed:     make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
}

func (c *floatBlockingWriteConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *floatBlockingWriteConn) WriteTo(packet []byte, remote net.Addr) (int, error) {
	select {
	case c.entered <- floatPacketWrite{packet: bytes.Clone(packet), addr: cloneAddr(remote)}:
	case <-c.closed:
		return 0, net.ErrClosed
	}
	for {
		c.mu.Lock()
		deadline, changed := c.deadline, c.deadlineCh
		c.mu.Unlock()
		var timer *time.Timer
		var expired <-chan time.Time
		if !deadline.IsZero() {
			delay := time.Until(deadline)
			if delay <= 0 {
				return 0, floatTimeoutError{}
			}
			timer = time.NewTimer(delay)
			expired = timer.C
		}
		select {
		case result := <-c.release:
			if timer != nil {
				timer.Stop()
			}
			return result.n, result.err
		case <-c.closed:
			if timer != nil {
				timer.Stop()
			}
			return 0, net.ErrClosed
		case <-changed:
			if timer != nil {
				timer.Stop()
			}
		case <-expired:
			return 0, floatTimeoutError{}
		}
	}
}

func (c *floatBlockingWriteConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func waitFloatWriteEntered(t *testing.T, c *floatBlockingWriteConn, label string) floatPacketWrite {
	t.Helper()
	select {
	case write := <-c.entered:
		return write
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
		return floatPacketWrite{}
	}
}

func waitFloatWriteDone(t *testing.T, done <-chan error, label string) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", label)
		return nil
	}
}

func (c *floatBlockingWriteConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194}
}

func (c *floatBlockingWriteConn) SetDeadline(deadline time.Time) error {
	return c.SetWriteDeadline(deadline)
}

func (c *floatBlockingWriteConn) SetReadDeadline(time.Time) error { return nil }

func (c *floatBlockingWriteConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.deadline = deadline
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
	c.mu.Unlock()
	return nil
}

func TestUDPFloatUnitDispatcherOwnershipAndWrites(t *testing.T) {
	ctx := t.Context()
	oldAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42001}
	newAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42002}
	thirdAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42003}
	fourthAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 42004}

	t.Run("migrate_release_exact_owner_and_collisions", func(t *testing.T) {
		disp := newUDPDispatcher(ctx, newFloatBlockingWriteConn(), transport.DefaultPacketSize)
		peerA := newUDPPeerWithQueue(disp, oldAddr, addrKey(oldAddr), 4)
		disp.peers[peerA.key] = peerA
		changed, committed := disp.migratePeer(peerA, newAddr, ctx)
		if !changed || !committed || disp.peers[addrKey(oldAddr)] != nil ||
			disp.peers[addrKey(newAddr)] != peerA || peerA.key != addrKey(newAddr) ||
			floatPeerDestination(t, peerA) != newAddr.String() {
			t.Fatalf("first migration = %t,%t peer=%+v map=%v", changed, committed, peerA, disp.peers)
		}
		changed, committed = disp.migratePeer(peerA, newAddr, ctx)
		if changed || !committed {
			t.Fatalf("same endpoint migration = %t,%t, want false,true", changed, committed)
		}
		peerB := newUDPPeerWithQueue(disp, oldAddr, addrKey(oldAddr), 4)
		disp.peers[peerB.key] = peerB
		changed, committed = disp.migratePeer(peerA, oldAddr, ctx)
		if changed || committed || disp.peers[addrKey(oldAddr)] != peerB ||
			disp.peers[addrKey(newAddr)] != peerA {
			t.Fatalf("collision migration = %t,%t map=%v", changed, committed, disp.peers)
		}
		changed, committed = disp.migratePeer(peerA, thirdAddr, ctx)
		if !changed || !committed || disp.peers[addrKey(newAddr)] != nil ||
			disp.peers[addrKey(thirdAddr)] != peerA || len(disp.peers) != 2 {
			t.Fatalf("second migration = %t,%t map=%v", changed, committed, disp.peers)
		}
		disp.release(peerA)
		if disp.peers[addrKey(thirdAddr)] != nil || disp.peers[addrKey(oldAddr)] != peerB || len(disp.peers) != 1 {
			t.Fatalf("release removed wrong owner: %v", disp.peers)
		}
		disp.peers[addrKey(fourthAddr)] = peerA
		disp.release(peerA)
		if disp.peers[addrKey(fourthAddr)] != peerA {
			t.Fatal("release deleted mapping no longer pointing to exact peer")
		}
		delete(disp.peers, addrKey(fourthAddr))
		disp.release(peerA)

		peerA.stopped = true
		if _, ok := disp.migratePeer(peerA, fourthAddr, ctx); ok {
			t.Fatal("stopped peer migrated")
		}
		peerA.stopped = false
		disp.peers[peerA.key] = peerB
		if _, ok := disp.migratePeer(peerA, fourthAddr, ctx); ok {
			t.Fatal("stale mapping peer migrated")
		}
		disp.release(peerA)
		if disp.peers[peerA.key] != peerB {
			t.Fatal("release deleted a mapping pointing to another owner")
		}
		disp.peers[peerA.key] = peerA
		canceled, cancel := context.WithCancel(ctx)
		cancel()
		if _, ok := disp.migratePeer(peerA, fourthAddr, canceled); ok {
			t.Fatal("canceled session peer migrated")
		}
		if _, ok := disp.migratePeer(peerA, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, ctx); ok {
			t.Fatal("invalid remote migrated")
		}
		dispCtx, cancelDisp := context.WithCancel(ctx)
		cancelDisp()
		disp.ctx = dispCtx
		if _, ok := disp.migratePeer(peerA, fourthAddr, ctx); ok {
			t.Fatal("dispatcher-canceled peer migrated")
		}
	})

	t.Run("write_snapshots_destination_and_inflight_old_write_finishes", func(t *testing.T) {
		socket := newFloatBlockingWriteConn()
		disp := newUDPDispatcher(ctx, socket, transport.DefaultPacketSize)
		peer := newUDPPeer(disp, oldAddr)
		disp.peers[peer.key] = peer
		defer peer.Close()
		defer socket.Close()
		firstDone := make(chan error, 1)
		go func() { firstDone <- peer.WritePacket(ctx, []byte("old-frame")) }()
		first := waitFloatWriteEntered(t, socket, "first blocked write")
		if first.addr.String() != oldAddr.String() || string(first.packet) != "old-frame" {
			t.Fatalf("first write request = %q to %v", first.packet, first.addr)
		}
		// Migration must complete while socket I/O is blocked: WritePacket must
		// not hold dispatcher.mu across WriteTo.
		changed, committed := disp.migratePeer(peer, newAddr, ctx)
		if !changed || !committed {
			t.Fatalf("migration during in-flight write = %t,%t", changed, committed)
		}
		socket.release <- floatWriteResult{n: len("old-frame")}
		if err := waitFloatWriteDone(t, firstDone, "first write completion"); err != nil {
			t.Fatalf("in-flight old-endpoint write = %v", err)
		}
		secondDone := make(chan error, 1)
		go func() { secondDone <- peer.WritePacket(ctx, []byte("new-frame")) }()
		second := waitFloatWriteEntered(t, socket, "second blocked write")
		if second.addr.String() != newAddr.String() {
			t.Fatalf("second write destination = %v, want %v", second.addr, newAddr)
		}
		socket.release <- floatWriteResult{n: len("new-frame")}
		if err := waitFloatWriteDone(t, secondDone, "second write completion"); err != nil {
			t.Fatalf("new-endpoint write = %v", err)
		}
	})

	t.Run("write_cancellation_short_write_and_error_behavior", func(t *testing.T) {
		socket := newFloatBlockingWriteConn()
		disp := newUDPDispatcher(ctx, socket, transport.DefaultPacketSize)
		peer := newUDPPeer(disp, oldAddr)
		defer peer.Close()
		defer socket.Close()

		writeDone := make(chan error, 1)
		writeCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() { writeDone <- peer.WritePacket(writeCtx, []byte("cancel-frame")) }()
		_ = waitFloatWriteEntered(t, socket, "canceled blocked write")
		cancel()
		if err := waitFloatWriteDone(t, writeDone, "canceled write completion"); !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled blocked UDP write = %v, want context.Canceled", err)
		}

		shortDone := make(chan error, 1)
		go func() { shortDone <- peer.WritePacket(ctx, []byte("short")) }()
		_ = waitFloatWriteEntered(t, socket, "short blocked write")
		socket.release <- floatWriteResult{n: 2}
		if err := waitFloatWriteDone(t, shortDone, "short write completion"); !errors.Is(err, io.ErrShortWrite) {
			t.Fatalf("short UDP write = %v, want io.ErrShortWrite", err)
		}
		terminal := errors.New("terminal udp write failure")
		errorDone := make(chan error, 1)
		go func() { errorDone <- peer.WritePacket(ctx, []byte("error")) }()
		_ = waitFloatWriteEntered(t, socket, "error blocked write")
		socket.release <- floatWriteResult{err: terminal}
		if err := waitFloatWriteDone(t, errorDone, "error write completion"); !errors.Is(err, terminal) {
			t.Fatalf("UDP write error = %v, want %v", err, terminal)
		}
	})

	t.Run("stop_enqueue_race_drains_and_rejects_late_producers", func(t *testing.T) {
		for iteration := range 50 {
			socket := newFloatBlockingWriteConn()
			disp := newUDPDispatcher(ctx, socket, transport.DefaultPacketSize)
			peer := newUDPPeerWithQueue(disp, oldAddr, addrKey(oldAddr), 4)
			peer.enqueue([]byte("pre"))
			start := make(chan struct{})
			var wg sync.WaitGroup
			for range 8 {
				wg.Go(func() {
					<-start
					for i := range 40 {
						peer.enqueue([]byte(fmt.Sprintf("producer-%d-%d", iteration, i)))
					}
				})
			}
			close(start)
			peer.stop()
			peer.stop()
			wg.Wait()
			disp.mu.Lock()
			stopped := peer.stopped
			queued := len(peer.queue)
			disp.mu.Unlock()
			if !stopped || queued != 0 {
				t.Fatalf("iteration %d stopped=%t queued=%d", iteration, stopped, queued)
			}
			peer.enqueue([]byte("after-stop"))
			disp.mu.Lock()
			queued = len(peer.queue)
			disp.mu.Unlock()
			if queued != 0 {
				t.Fatalf("iteration %d enqueued after stop: %d", iteration, queued)
			}
			// No reader ran. Every datagram was rejected or drained exactly once.
			full, shutdown := disp.queueDrops.full.Load(), disp.queueDrops.shutdown.Load()
			if full+shutdown != 1+8*40+1 {
				t.Fatalf("iteration %d: full=%d shutdown=%d", iteration, full, shutdown)
			}
			if _, err := peer.ReadPacket(ctx, make([]byte, 16)); !errors.Is(err, net.ErrClosed) {
				t.Fatalf("iteration %d ReadPacket after stop = %v", iteration, err)
			}
			_ = peer.Close()
		}
	})
}

func TestUDPFloatDisabledPinsEndpointAndRejectsTCP(t *testing.T) {
	pki := testPKI(t)
	t.Run("tcp_rejected_before_ownership", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.AllowUDPFloat = true
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		if srv, err := NewTCP(cfg, listener); !errors.Is(err, ErrConfig) || srv != nil {
			_ = listener.Close()
			t.Fatalf("NewTCP(AllowUDPFloat) = (%v, %v), want ErrConfig", srv, err)
		}
		// The rejected constructor must not close the caller-owned listener.
		conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
		if err != nil {
			_ = listener.Close()
			t.Fatalf("rejected NewTCP closed caller listener: %v", err)
		}
		_ = conn.Close()
		_ = listener.Close()
	})

	t.Run("disabled_udp_pins_source_endpoint", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.MaxSessions = 2
		srv, port, running, serverApp := startFloatRunningServer(t, "udp", cfg)
		dialer := newSwitchableUDPDialer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		clientCfg := testClientConfig(pki, "udp", port)
		clientCfg.Dialer = dialer
		rc := startRunningClient(t, clientCfg)
		tr := dialer.controller(t)
		var initial SessionSnapshot
		waitForTestCondition(t, 3*time.Second, "pinned UDP session active", func() bool {
			for _, snapshot := range srv.Sessions() {
				if snapshot.PeerID == rc.info.PeerID && snapshot.Online {
					initial = snapshot
					return true
				}
			}
			return false
		})
		_, peer := floatSessionPeer(t, srv, rc.info.PeerID)
		oldRemote := floatPeerRemote(t, peer)
		oldDestination := oldRemote.String()
		checkBidirectional(t, rc, serverApp, "pinned-before")
		before := waitSessionSnapshot(t, srv, initial.ID, "pinned accounting before rebind", func(s SessionSnapshot) bool {
			return s.RXPackets == 1 && s.TXPackets == 1
		})

		newAddr := floatFreeUDPAddr(t, "udp4", net.IPv4(127, 0, 0, 1))
		if err := tr.switchEndpoint(newAddr); err != nil {
			t.Fatalf("switch pinned client endpoint: %v", err)
		}
		if err := rc.app.WritePacket(t.Context(), ipv4Packet(rc.info.Tunnel.IPv4.Addr().String(), "10.49.0.1", []byte("pinned-drop"))); err != nil {
			t.Fatal(err)
		}
		expectNoFloatPacket(t, serverApp, 150*time.Millisecond, "float-disabled endpoint change")
		if got := floatPeerDestination(t, peer); got != oldDestination {
			t.Fatalf("float-disabled endpoint changed to %q, want %q", got, oldDestination)
		}
		after := sessionSnapshotByID(t, srv, initial.ID)
		if !after.Online || !sameSessionIdentity(before, after) ||
			after.RXPackets != before.RXPackets || after.TXPackets != before.TXPackets ||
			after.AuthenticationDrops != before.AuthenticationDrops {
			t.Fatalf("float-disabled candidate mutated session: before=%+v after=%+v", before, after)
		}
		if stats := srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 || stats.UDPFloatDrops != 0 {
			t.Fatalf("float-disabled stats = %+v, want all zero", stats)
		}

		// Unbound DATA_V2 traffic must not enter initial admission when Float
		// is disabled either.
		_, peakBefore, trackedBefore, rateBefore, _ := srv.admission.stats()
		attacker := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 2))
		serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
		unbound := make([]byte, 48)
		binary.BigEndian.PutUint32(unbound, uint32(wire.DataV2)<<27|100)
		binary.BigEndian.PutUint32(unbound[4:], 1)
		writeFloatFrame(t, attacker, serverAddr, unbound)
		time.Sleep(30 * time.Millisecond)
		pending, peakPending, trackedIPs, rateLimited, _ := srv.admission.stats()
		if pending != 0 || peakPending != peakBefore || trackedIPs != trackedBefore ||
			rateLimited != rateBefore || srv.activeSessionCount() != 1 {
			t.Fatalf("disabled unbound DATA_V2 entered admission: pending=%d peak=%d->%d tracked=%d->%d rate=%d->%d active=%d",
				pending, peakBefore, peakPending, trackedBefore, trackedIPs, rateBefore, rateLimited, srv.activeSessionCount())
		}

		// The still-live pinned session recovers when the client returns to its
		// original source endpoint.
		if err := tr.switchEndpoint(oldRemote); err != nil {
			t.Fatalf("restore pinned client endpoint: %v", err)
		}
		checkBidirectional(t, rc, serverApp, "pinned-restored")
		live := waitSessionSnapshot(t, srv, initial.ID, "pinned accounting after restore", func(s SessionSnapshot) bool {
			return s.RXPackets == 2 && s.TXPackets == 2
		})
		if !sameSessionIdentity(before, live) || len(srv.Sessions()) != 1 {
			t.Fatalf("pinned session identity changed: before=%+v live=%+v sessions=%+v", before, live, srv.Sessions())
		}
		rc.stop()
		running.stop(t, context.Canceled)
	})
}

type rawFloatEnv struct {
	t          *testing.T
	pki        testkit.PKI
	srv        *Server
	port       uint16
	serverApp  transport.PacketConn
	device     *countedTunnel
	running    *runningAuthServer
	raw        *rawClient
	serverAddr *net.UDPAddr
	initial    SessionSnapshot
	closeOnce  sync.Once
}

func startRawFloatEnv(t *testing.T, pki testkit.PKI, cfg Config) *rawFloatEnv {
	t.Helper()
	cfg.AllowUDPFloat = true
	if cfg.RekeyInterval == 0 {
		cfg.RekeyInterval = -1
	}
	srv, port, device, serverApp := startTestServer(t, "udp", cfg)
	running := startAuthTestServer(t, srv, device)
	raw := dialRawClient(t, "udp", port, pki)
	env := &rawFloatEnv{
		t: t, pki: pki, srv: srv, port: port, serverApp: serverApp, device: device,
		running: running, raw: raw,
		serverAddr: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)},
	}
	t.Cleanup(env.close)
	raw.sendKeyMethodAndPush(t, "udp")
	waitForTestCondition(t, 3*time.Second, "raw float session active", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == raw.peerID && snapshot.Online {
				env.initial = snapshot
				return true
			}
		}
		return false
	})
	return env
}

func (e *rawFloatEnv) close() {
	e.closeOnce.Do(func() {
		if e.raw != nil {
			e.raw.close()
		}
	})
}

func (e *rawFloatEnv) currentSnapshot() SessionSnapshot {
	e.t.Helper()
	return waitSessionSnapshot(e.t, e.srv, e.initial.ID, "raw float session snapshot", func(s SessionSnapshot) bool {
		return s.ID == e.initial.ID
	})
}

func (e *rawFloatEnv) waitStats(description string, predicate func(ServerStats) bool) ServerStats {
	e.t.Helper()
	return waitFloatStats(e.t, e.srv, description, predicate)
}

func (e *rawFloatEnv) readTunnelPayload(want string) {
	e.t.Helper()
	buf := make([]byte, 2048)
	readCtx, cancel := context.WithTimeout(e.t.Context(), 3*time.Second)
	defer cancel()
	n, err := e.serverApp.ReadPacket(readCtx, buf)
	if err != nil {
		e.t.Fatalf("server tunnel read for %q: %v", want, err)
	}
	if n < 20 || string(buf[20:n]) != want {
		e.t.Fatalf("server tunnel payload = %q, want %q", buf[min(20, n):n], want)
	}
}

func (e *rawFloatEnv) writeDownlink(payload string, conn *net.UDPConn) {
	e.t.Helper()
	packet := ipv4Packet("10.49.0.1", "10.49.0.2", []byte(payload))
	if err := e.serverApp.WritePacket(e.t.Context(), packet); err != nil {
		e.t.Fatalf("server tunnel write: %v", err)
	}
	got := readFloatDataOnSocket(e.t, conn, e.raw.channel, 3*time.Second)
	if !bytes.Equal(got, packet) {
		e.t.Fatalf("floated downlink = %x, want %x", got, packet)
	}
}

func TestUDPFloatAuthorizesFreshPayloadAndKeepaliveOnly(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	env := startRawFloatEnv(t, pki, cfg)
	raw := env.raw
	env.raw.sendPacket(t, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("before")))
	env.readTunnelPayload("before")
	before := waitSessionSnapshot(t, env.srv, env.initial.ID, "accounting before float", func(s SessionSnapshot) bool {
		return s.RXPackets == 1 && s.TXPackets == 0
	})

	// A fresh authenticated IPv4 packet from an unseen source endpoint both
	// authorizes migration and is forwarded/counted exactly once.
	altB := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	frame := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("migrate-ip")))
	writeFloatFrame(t, altB, env.serverAddr, frame)
	env.readTunnelPayload("migrate-ip")
	stats := env.waitStats("fresh payload migration", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 1
	})
	if stats.UDPFloatChecks != 1 || stats.UDPFloatDrops != 0 {
		t.Fatalf("stats after fresh-payload migration = %+v", stats)
	}
	waitFloatDestination(t, env.srv, raw.peerID, altB.LocalAddr().String())
	live := waitSessionSnapshot(t, env.srv, env.initial.ID, "accounting after payload migration", func(s SessionSnapshot) bool {
		return s.RXPackets == 2
	})
	wantRX := uint64(len(ipv4Packet("10.49.0.2", "10.49.0.1", []byte("before"))) +
		len(ipv4Packet("10.49.0.2", "10.49.0.1", []byte("migrate-ip"))))
	if !sameSessionIdentity(before, live) || live.RXPackets != 2 || live.RXBytes != wantRX ||
		live.TXPackets != before.TXPackets || live.TXBytes != before.TXBytes ||
		live.AuthenticationDrops != 0 || live.InvalidPayloadDrops != 0 || live.SourceOwnershipDrops != 0 {
		t.Fatalf("payload migration accounting = %+v (before=%+v)", live, before)
	}
	env.writeDownlink("reply-ip", altB)
	withReply := waitSessionSnapshot(t, env.srv, env.initial.ID, "TX accounting after floated downlink", func(s SessionSnapshot) bool {
		return s.TXPackets == 1
	})
	if withReply.TXBytes != uint64(len(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("reply-ip")))) {
		t.Fatalf("floated TX bytes = %+v", withReply)
	}

	// Exact keepalive authenticates migration without billing RX/TX or payload
	// bytes, and subsequent server traffic uses the keepalive endpoint.
	altC := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	keepaliveFrame := sealFloatFrame(t, raw.channel, []byte(data.Keepalive))
	writeFloatFrame(t, altC, env.serverAddr, keepaliveFrame)
	stats = env.waitStats("keepalive migration", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 2
	})
	if stats.UDPFloatChecks != 2 || stats.UDPFloatDrops != 0 {
		t.Fatalf("stats after keepalive migration = %+v", stats)
	}
	waitFloatDestination(t, env.srv, raw.peerID, altC.LocalAddr().String())
	afterKeepalive := sessionSnapshotByID(t, env.srv, env.initial.ID)
	if !sameSessionIdentity(withReply, afterKeepalive) ||
		afterKeepalive.RXPackets != withReply.RXPackets || afterKeepalive.RXBytes != withReply.RXBytes ||
		afterKeepalive.TXPackets != withReply.TXPackets || afterKeepalive.TXBytes != withReply.TXBytes ||
		afterKeepalive.InvalidPayloadDrops != 0 || afterKeepalive.AuthenticationDrops != 0 {
		t.Fatalf("keepalive migration changed accounting: before=%+v after=%+v", withReply, afterKeepalive)
	}
	env.writeDownlink("reply-keepalive", altC)
	afterKeepaliveReply := waitSessionSnapshot(t, env.srv, env.initial.ID, "TX after keepalive downlink", func(s SessionSnapshot) bool {
		return s.TXPackets == 2
	})
	if afterKeepaliveReply.RXPackets != 2 || afterKeepaliveReply.RXBytes != wantRX {
		t.Fatalf("keepalive billed RX payload: %+v", afterKeepaliveReply)
	}

	// A valid AEAD frame with plaintext other than exact keepalive or assigned
	// inner IP is rejected without migration, liveness accounting or delivery.
	altD := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	invalidFrame := sealFloatFrame(t, raw.channel, []byte("plaintext-not-an-ip-packet"))
	writeFloatFrame(t, altD, env.serverAddr, invalidFrame)
	stats = env.waitStats("invalid plaintext float rejection", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 1
	})
	if stats.UDPFloatChecks != 3 || stats.UDPFloatMigrations != 2 {
		t.Fatalf("stats after invalid plaintext = %+v", stats)
	}
	if got := floatSessionDestination(t, env.srv, raw.peerID); got != altC.LocalAddr().String() {
		t.Fatalf("invalid plaintext migrated endpoint to %q", got)
	}
	afterInvalid := sessionSnapshotByID(t, env.srv, env.initial.ID)
	if !sameSessionIdentity(afterKeepaliveReply, afterInvalid) ||
		afterInvalid.RXPackets != afterKeepaliveReply.RXPackets ||
		afterInvalid.TXPackets != afterKeepaliveReply.TXPackets ||
		afterInvalid.InvalidPayloadDrops != 0 || afterInvalid.AuthenticationDrops != 0 ||
		afterInvalid.SourceOwnershipDrops != 0 {
		t.Fatalf("rejected candidate billed session counters: before=%+v after=%+v", afterKeepaliveReply, afterInvalid)
	}
	expectNoFloatPacket(t, env.serverApp, 100*time.Millisecond, "invalid float candidate delivery")

	// A modified keepalive is likewise rejected rather than forwarded.
	modified := sealFloatFrame(t, raw.channel, append([]byte(data.Keepalive[:len(data.Keepalive)-1]), data.Keepalive[len(data.Keepalive)-1]^1))
	writeFloatFrame(t, altD, env.serverAddr, modified)
	stats = env.waitStats("modified keepalive rejection", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 2
	})
	if stats.UDPFloatChecks != 4 || stats.UDPFloatMigrations != 2 {
		t.Fatalf("stats after modified keepalive = %+v", stats)
	}

	// The session remains healthy and a later fresh IP packet migrates again.
	finalFrame := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("after-invalid")))
	writeFloatFrame(t, altD, env.serverAddr, finalFrame)
	env.readTunnelPayload("after-invalid")
	stats = env.waitStats("migration after rejected candidates", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 3
	})
	if stats.UDPFloatChecks != 5 || stats.UDPFloatDrops != 2 {
		t.Fatalf("final stats = %+v", stats)
	}
	waitFloatDestination(t, env.srv, raw.peerID, altD.LocalAddr().String())
	finalSnapshot := waitSessionSnapshot(t, env.srv, env.initial.ID, "final live accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 3
	})
	if !sameSessionIdentity(before, finalSnapshot) || finalSnapshot.RXPackets != 3 ||
		finalSnapshot.RXBytes != wantRX+uint64(len(ipv4Packet("10.49.0.2", "10.49.0.1", []byte("after-invalid")))) ||
		finalSnapshot.TXPackets != 2 {
		t.Fatalf("final snapshot after invalid candidates = %+v", finalSnapshot)
	}
	env.close()
	env.running.stop(t, context.Canceled)
}

func TestUDPFloatRejectsReplayFreshnessMalformedAndSpoofedPayload(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	env := startRawFloatEnv(t, pki, cfg)
	raw := env.raw
	_, initialPeer := floatSessionPeer(t, env.srv, raw.peerID)
	originalDestination := floatPeerDestination(t, initialPeer)
	raw.sendPacket(t, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("initial")))
	env.readTunnelPayload("initial")
	before := waitSessionSnapshot(t, env.srv, env.initial.ID, "initial raw accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 1
	})

	olderA := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("older-a")))
	olderB := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("older-b")))
	newer := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("newer-high")))
	if err := raw.raw.WritePacket(t.Context(), newer); err != nil {
		t.Fatal(err)
	}
	env.readTunnelPayload("newer-high")
	afterNewer := waitSessionSnapshot(t, env.srv, env.initial.ID, "high-water accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 2
	})

	alt := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	writeFloatFrame(t, alt, env.serverAddr, olderA)
	writeFloatFrame(t, alt, env.serverAddr, olderB)
	writeFloatFrame(t, alt, env.serverAddr, newer)
	waitFloatStats(t, env.srv, "older unseen and duplicate fresh rejections", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 3
	})
	if stats := env.srv.Stats(); stats.UDPFloatChecks != 0 || stats.UDPFloatMigrations != 0 {
		t.Fatalf("older/replay candidates reached crypto: %+v", stats)
	}

	// Packet ID zero is rejected before authentication.
	zeroFrame := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("zero")))
	zeroCopy := bytes.Clone(zeroFrame)
	binary.BigEndian.PutUint32(zeroCopy[4:8], 0)
	writeFloatFrame(t, alt, env.serverAddr, zeroCopy)

	// Malformed short DATA_V2 frame.
	writeFloatFrame(t, alt, env.serverAddr, []byte{byte(wire.DataV2) << 3})

	// Tampered AEAD ciphertext with a fresh wire header consumes one check.
	tampered := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("tampered")))
	tampered = bytes.Clone(tampered)
	tampered[len(tampered)-1] ^= 1
	writeFloatFrame(t, alt, env.serverAddr, tampered)

	// Unknown Peer-ID is a cheap drop and does not consume crypto.
	wrongPeer := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("wrong-peer")))
	wrongPeer = bytes.Clone(wrongPeer)
	binary.BigEndian.PutUint32(wrongPeer, uint32(wire.DataV2)<<27|0xfffffe)
	writeFloatFrame(t, alt, env.serverAddr, wrongPeer)

	// Wrong wire key ID is rejected at freshness before authentication.
	wrongKey := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("wrong-key")))
	wrongKey = bytes.Clone(wrongKey)
	wrongKey[0] = wrongKey[0]&^7 | 1
	writeFloatFrame(t, alt, env.serverAddr, wrongKey)

	stats := waitFloatStats(t, env.srv, "malformed/freshness drop accounting", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 8
	})
	if stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 0 {
		t.Fatalf("stats after freshness/malformed/tamper cases = %+v", stats)
	}

	// Valid AEAD with non-IP, non-keepalive plaintext.
	writeFloatFrame(t, alt, env.serverAddr, sealFloatFrame(t, raw.channel, []byte("not-an-ip-payload")))
	stats = waitFloatStats(t, env.srv, "invalid plaintext rejection", func(stats ServerStats) bool {
		return stats.UDPFloatChecks == 2 && stats.UDPFloatDrops == 9
	})
	// Valid AEAD with spoofed assigned source.
	writeFloatFrame(t, alt, env.serverAddr, sealFloatFrame(t, raw.channel,
		ipv4Packet("10.49.0.99", "10.49.0.1", []byte("spoof-source"))))
	stats = waitFloatStats(t, env.srv, "spoofed source rejection", func(stats ServerStats) bool {
		return stats.UDPFloatChecks == 3 && stats.UDPFloatDrops == 10
	})
	// Valid AEAD with an inner packet larger than server MTU.
	writeFloatFrame(t, alt, env.serverAddr, sealFloatFrame(t, raw.channel,
		ipv4Packet("10.49.0.2", "10.49.0.1", make([]byte, 1500-20+1))))
	stats = waitFloatStats(t, env.srv, "oversized payload rejection", func(stats ServerStats) bool {
		return stats.UDPFloatChecks == 4 && stats.UDPFloatDrops == 11
	})
	if stats.UDPFloatMigrations != 0 {
		t.Fatalf("stats after payload rejections = %+v", stats)
	}
	_, rejectedPeer := floatSessionPeer(t, env.srv, raw.peerID)
	if got := floatPeerDestination(t, rejectedPeer); got != originalDestination {
		t.Fatalf("rejected candidates changed endpoint to %q, want %q", got, originalDestination)
	}
	afterRejects := sessionSnapshotByID(t, env.srv, env.initial.ID)
	if !sameSessionIdentity(before, afterRejects) || afterRejects.RXPackets != 2 ||
		afterRejects.RXBytes != afterNewer.RXBytes ||
		afterRejects.AuthenticationDrops != 0 || afterRejects.InvalidPayloadDrops != 0 ||
		afterRejects.SourceOwnershipDrops != 0 {
		t.Fatalf("rejected candidates mutated session accounting: before=%+v after=%+v", afterNewer, afterRejects)
	}
	expectNoFloatPacket(t, env.serverApp, 100*time.Millisecond, "rejected float candidates")

	// Fresh authenticated valid IP packet still migrates and forwards once.
	writeFloatFrame(t, alt, env.serverAddr, sealFloatFrame(t, raw.channel,
		ipv4Packet("10.49.0.2", "10.49.0.1", []byte("after-rejects"))))
	env.readTunnelPayload("after-rejects")
	stats = waitFloatStats(t, env.srv, "migration after rejected traffic", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 1
	})
	if stats.UDPFloatChecks != 5 || stats.UDPFloatDrops != 11 {
		t.Fatalf("stats after recovery = %+v", stats)
	}
	waitFloatDestination(t, env.srv, raw.peerID, alt.LocalAddr().String())
	final := waitSessionSnapshot(t, env.srv, env.initial.ID, "recovery accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 3
	})
	if !sameSessionIdentity(before, final) || final.AuthenticationDrops != 0 ||
		final.InvalidPayloadDrops != 0 || final.SourceOwnershipDrops != 0 {
		t.Fatalf("recovery session snapshot = %+v", final)
	}
	env.close()
	env.running.stop(t, context.Canceled)
}

func TestUDPFloatRejectedCandidatesDoNotRefreshLiveness(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.AllowUDPFloat = true
	cfg.PingInterval = 10 * time.Second
	cfg.PingTimeout = time.Second
	cfg.RekeyInterval = -1
	srv, port, device, _ := startTestServer(t, "udp", cfg)
	exits := make(chan sessionExit, 2)
	srv.sessionDone = func(exit sessionExit) { exits <- exit }
	running := startAuthTestServer(t, srv, device)
	raw := dialRawClient(t, "udp", port, pki)
	var closeOnce sync.Once
	closeRaw := func() { closeOnce.Do(raw.close) }
	t.Cleanup(closeRaw)
	raw.sendKeyMethodAndPush(t, "udp")
	var initial SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "liveness float session active", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == raw.peerID && snapshot.Online {
				initial = snapshot
				return true
			}
		}
		return false
	})
	alt := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}

	deadline := time.NewTimer(4 * time.Second)
	defer deadline.Stop()
	for {
		select {
		case exit := <-exits:
			if !errors.Is(exit.Err, ErrPeerTimeout) || exit.UserID != initial.UserID {
				t.Fatalf("liveness session exit = %+v, want ErrPeerTimeout", exit)
			}
			goto exited
		case <-deadline.C:
			t.Fatalf("liveness session did not expire within deadline; stats=%+v sessions=%+v",
				srv.Stats(), srv.Sessions())
		default:
		}
		frame := sealFloatFrame(t, raw.channel, []byte("authenticated-invalid-liveness-payload"))
		writeFloatFrame(t, alt, serverAddr, frame)
		time.Sleep(75 * time.Millisecond)
	}
exited:
	stats := srv.Stats()
	if stats.UDPFloatMigrations != 0 || stats.UDPFloatChecks == 0 || stats.UDPFloatDrops == 0 {
		t.Fatalf("rejected liveness candidates stats = %+v", stats)
	}
	select {
	case extra := <-exits:
		t.Fatalf("duplicate timeout exit: %+v", extra)
	default:
	}
	waitEmptySessionState(t, srv, "liveness float session cleanup")
	closeRaw()
	running.stop(t, context.Canceled)
}

func TestUDPFloatFailedTunnelWriteCommitsEndpointWithoutRX(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.AllowUDPFloat = true
	cfg.RekeyInterval = -1
	finals := make(chan SessionSnapshot, 2)
	cfg.OnSessionClosed = func(snapshot SessionSnapshot) { finals <- snapshot }
	srv, port := authTestServer(t, "udp", cfg)
	deviceRaw, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = serverApp.Close()
	})
	failing := &failingWriteTunnel{
		device: deviceRaw, match: []byte("migrate-write-fail"),
		err: errors.New("tunnel write refused during float"),
	}
	exits := make(chan sessionExit, 2)
	srv.sessionDone = func(exit sessionExit) { exits <- exit }
	running := startAuthTestServer(t, srv, failing)
	raw := dialRawClient(t, "udp", port, pki)
	t.Cleanup(raw.close)
	raw.sendKeyMethodAndPush(t, "udp")
	var initial SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "failed-write float session active", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == raw.peerID && snapshot.Online {
				initial = snapshot
				return true
			}
		}
		return false
	})
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	alt := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	payload := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("migrate-write-fail"))
	writeFloatFrame(t, alt, serverAddr, sealFloatFrame(t, raw.channel, payload))
	var final SessionSnapshot
	select {
	case final = <-finals:
	case <-time.After(5 * time.Second):
		t.Fatalf("failed-write final snapshot missing; sessions=%+v stats=%+v", srv.Sessions(), srv.Stats())
	}
	if final.ID != initial.ID || final.Online || final.RXPackets != 0 || final.RXBytes != 0 ||
		final.ForwardingWriteDrops != 1 || final.InvalidPayloadDrops != 0 ||
		final.AuthenticationDrops != 0 || final.SourceOwnershipDrops != 0 {
		t.Fatalf("failed-write final snapshot = %+v", final)
	}
	stats := srv.Stats()
	if stats.UDPFloatMigrations != 1 || stats.UDPFloatChecks != 1 || stats.UDPFloatDrops != 0 {
		t.Fatalf("failed-write float stats = %+v", stats)
	}
	select {
	case exit := <-exits:
		if exit.ID != initial.ID {
			t.Fatalf("failed-write exit = %+v", exit)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("failed-write session exit missing")
	}
	waitEmptySessionState(t, srv, "failed-write float cleanup")
	raw.close()
	running.stop(t, context.Canceled)
}

func TestUDPFloatRekeyAllowsCurrentRejectsPendingAndRetiring(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.AllowUDPFloat = true
	cfg.RekeyInterval = -1
	srv, port, device, serverApp := startTestServer(t, "udp", cfg)
	rekeys := make(chan uint8, 4)
	srv.rekeyDone = func(_ uint64, keyID uint8) {
		select {
		case rekeys <- keyID:
		default:
		}
	}
	running := startAuthTestServer(t, srv, device)

	dialer := newSwitchableUDPDialer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	rawPC, err := dialer.DialPacket(t.Context(), "udp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	tr := dialer.controller(t)
	raw := dialRawClientOnTransport(t, rawPC, pki)
	var closeOnce sync.Once
	closeRaw := func() { closeOnce.Do(raw.close) }
	t.Cleanup(closeRaw)
	raw.sendKeyMethodAndPush(t, "udp")
	var initial SessionSnapshot
	waitForTestCondition(t, 3*time.Second, "rekey float session active", func() bool {
		for _, snapshot := range srv.Sessions() {
			if snapshot.PeerID == raw.peerID && snapshot.Online {
				initial = snapshot
				return true
			}
		}
		return false
	})
	raw.sendPacket(t, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("before-rekey")))
	buf := make([]byte, 2048)
	readCtx, cancelRead := context.WithTimeout(t.Context(), 3*time.Second)
	if n, err := serverApp.ReadPacket(readCtx, buf); err != nil || string(buf[20:n]) != "before-rekey" {
		cancelRead()
		t.Fatalf("before-rekey read = %d %v", n, err)
	}
	cancelRead()
	before := waitSessionSnapshot(t, srv, initial.ID, "before rekey accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 1
	})

	// Start a peer-initiated rekey and complete TLS while retaining the
	// pending key exchange. A current-generation packet from a new endpoint
	// may migrate during the pending rekey.
	rekeyStream, rekeyTLS, rekeyReader := raw.startRekey(t, "udp")
	t.Cleanup(rekeyStream.Close)
	nextKeys := raw.nextGenerationKeys(t, rekeyTLS)
	retiringFrame := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("retiring")))
	duringRekeyFrame := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("during-rekey")))
	endpointB := floatFreeUDPAddr(t, "udp4", net.IPv4(127, 0, 0, 1))
	if err := tr.switchEndpoint(endpointB); err != nil {
		t.Fatalf("switch endpoint during rekey: %v", err)
	}
	if err := raw.raw.WritePacket(t.Context(), duringRekeyFrame); err != nil {
		t.Fatal(err)
	}
	readCtx, cancelRead = context.WithTimeout(t.Context(), 3*time.Second)
	if n, err := serverApp.ReadPacket(readCtx, buf); err != nil || string(buf[20:n]) != "during-rekey" {
		cancelRead()
		t.Fatalf("during-rekey read = %d %v", n, err)
	}
	cancelRead()
	stats := waitFloatStats(t, srv, "migration during pending rekey", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 1
	})
	waitFloatDestination(t, srv, raw.peerID, endpointB.String())
	if stats.UDPFloatChecks != 1 || stats.UDPFloatDrops != 0 {
		t.Fatalf("during-rekey float stats = %+v", stats)
	}

	// A packet using the pending generation must not migrate and must not be
	// buffered into the early-rekey queue.
	if err := raw.channel.Promote(1, nextKeys, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	pendingFrame := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("pending-gen")))
	endpointD := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	writeFloatFrame(t, endpointD, serverAddr, pendingFrame)
	stats = waitFloatStats(t, srv, "pending generation rejection", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 1
	})
	if stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 {
		t.Fatalf("pending generation float stats = %+v", stats)
	}
	if got := sessionSnapshotByID(t, srv, initial.ID); got.EarlyRekeyDrops != 0 {
		t.Fatalf("pending float candidate entered early-rekey buffer: %+v", got)
	}

	// Complete the key-method exchange and wait for real promotion.
	writeRawKeyMethodRequest(t, rekeyTLS, "udp", "", "")
	readRawKeyMethodReply(t, rekeyReader)
	drainCtx, cancelDrain := context.WithTimeout(t.Context(), 3*time.Second)
	if err := rekeyStream.Drain(drainCtx); err != nil {
		cancelDrain()
		t.Fatalf("rekey stream drain: %v", err)
	}
	cancelDrain()
	select {
	case keyID := <-rekeys:
		if keyID != 1 {
			t.Fatalf("promoted key ID = %d, want 1", keyID)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("rekey did not promote")
	}
	afterPromotion := sessionSnapshotByID(t, srv, initial.ID)
	if afterPromotion.EarlyRekeyDrops != 0 || !afterPromotion.Online {
		t.Fatalf("session after promotion = %+v", afterPromotion)
	}

	// Once promoted, the old wire key ID is retiring and cannot authorize a
	// float even though OpenOwned would still accept it as bound traffic.
	endpointE := listenFloatUDP(t, "udp4", net.IPv4(127, 0, 0, 1))
	writeFloatFrame(t, endpointE, serverAddr, retiringFrame)
	stats = waitFloatStats(t, srv, "retiring generation rejection", func(stats ServerStats) bool {
		return stats.UDPFloatDrops == 2
	})
	if stats.UDPFloatChecks != 1 || stats.UDPFloatMigrations != 1 {
		t.Fatalf("retiring generation float stats = %+v", stats)
	}
	waitFloatDestination(t, srv, raw.peerID, endpointB.String())

	// A packet from the new current generation can migrate after rekey.
	newGenerationFrame := sealFloatFrame(t, raw.channel, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("new-generation")))
	writeFloatFrame(t, endpointE, serverAddr, newGenerationFrame)
	readCtx, cancelRead = context.WithTimeout(t.Context(), 3*time.Second)
	if n, err := serverApp.ReadPacket(readCtx, buf); err != nil || string(buf[20:n]) != "new-generation" {
		cancelRead()
		t.Fatalf("new-generation read = %d %v", n, err)
	}
	cancelRead()
	stats = waitFloatStats(t, srv, "new generation migration", func(stats ServerStats) bool {
		return stats.UDPFloatMigrations == 2
	})
	if stats.UDPFloatChecks != 2 || stats.UDPFloatDrops != 2 {
		t.Fatalf("new-generation float stats = %+v", stats)
	}
	waitFloatDestination(t, srv, raw.peerID, endpointE.LocalAddr().String())
	final := waitSessionSnapshot(t, srv, initial.ID, "post-rekey float accounting", func(s SessionSnapshot) bool {
		return s.RXPackets == 3
	})
	if !sameSessionIdentity(before, final) || !final.Online || final.EarlyRekeyDrops != 0 ||
		final.AuthenticationDrops != 0 || final.InvalidPayloadDrops != 0 {
		t.Fatalf("post-rekey float session = %+v (before=%+v)", final, before)
	}
	closeRaw()
	running.stop(t, context.Canceled)
	waitEmptySessionState(t, srv, "rekey float cleanup")
}

func dialRawClientOnTransport(t *testing.T, raw transport.PacketConn, pki testkit.PKI) *rawClient {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	mux, err := control.NewMux(raw, control.Protection{}, transport.DefaultPacketSize, true, 0)
	if err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	stream, err := mux.StartInitial()
	if err != nil {
		mux.Close()
		_ = raw.Close()
		t.Fatal(err)
	}
	client := &rawClient{raw: raw, mux: mux, stream: stream}
	if err := stream.WaitReady(ctx); err != nil {
		client.close()
		t.Fatal(err)
	}
	client.local, client.peer = stream.KeyContext()
	identity, err := tls.X509KeyPair(pki.Client.Certificate, pki.Client.PrivateKey)
	if err != nil {
		client.close()
		t.Fatal(err)
	}
	tlsConfig := &tls.Config{
		RootCAs: testCAPool(t, pki), ServerName: testkit.TestServerName,
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{identity},
	}
	client.tlsConfig = tlsConfig.Clone()
	client.tls = tls.Client(stream.Conn(), tlsConfig)
	if err := client.tls.HandshakeContext(ctx); err != nil {
		client.close()
		t.Fatal(err)
	}
	client.reader = bufio.NewReaderSize(client.tls, 4096)
	return client
}

func floatSessionPeer(t *testing.T, srv *Server, peerID uint32) (*serverSession, *udpPeer) {
	t.Helper()
	srv.sessionsMu.RLock()
	session := srv.byPeerID[peerID]
	var peer *udpPeer
	if session != nil {
		peer, _ = session.raw.(*udpPeer)
	}
	srv.sessionsMu.RUnlock()
	if session == nil || peer == nil {
		t.Fatalf("active UDP session for peer %d not found", peerID)
	}
	return session, peer
}

func waitFloatDestination(t *testing.T, srv *Server, peerID uint32, want string) {
	t.Helper()
	waitForTestCondition(t, 3*time.Second, "UDP float endpoint "+want, func() bool {
		_, peer := floatSessionPeer(t, srv, peerID)
		return floatPeerDestination(t, peer) == want
	})
}

func dualStackUDPAvailable(t *testing.T) bool {
	t.Helper()
	socket, err := net.ListenPacket("udp", "[::]:0")
	if err != nil {
		return false
	}
	defer socket.Close()
	port := socket.LocalAddr().(*net.UDPAddr).Port
	conn, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		return false
	}
	defer conn.Close()
	if _, err := conn.Write([]byte{1}); err != nil {
		return false
	}
	_ = socket.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
	buf := make([]byte, 16)
	n, _, err := socket.ReadFrom(buf)
	return err == nil && n == 1
}

func floatPeerDestination(t *testing.T, peer *udpPeer) string {
	t.Helper()
	peer.dispatcher.mu.Lock()
	defer peer.dispatcher.mu.Unlock()
	if peer.remote == nil {
		return ""
	}
	return peer.remote.String()
}

func floatSessionDestination(t *testing.T, srv *Server, peerID uint32) string {
	t.Helper()
	_, peer := floatSessionPeer(t, srv, peerID)
	return floatPeerDestination(t, peer)
}

func listenFloatUDP(t *testing.T, network string, ip net.IP) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip, Port: 0})
	if err != nil {
		t.Skipf("%s local address %v unavailable: %v", network, ip, err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func writeFloatFrame(t *testing.T, conn *net.UDPConn, server net.Addr, frame []byte) {
	t.Helper()
	if _, err := conn.WriteTo(frame, server); err != nil {
		t.Fatalf("write float frame to %v: %v", server, err)
	}
}

func sealFloatFrame(t *testing.T, channel *data.Channel, payload []byte) []byte {
	t.Helper()
	frame, err := channel.Seal(payload)
	if err != nil {
		t.Fatalf("seal float frame: %v", err)
	}
	return frame
}

func readFloatDataOnSocket(t *testing.T, conn *net.UDPConn, channel *data.Channel, timeout time.Duration) []byte {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, transport.DefaultPacketSize)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			t.Fatalf("read floated server data on %v: %v", conn.LocalAddr(), err)
		}
		if n == 0 || (buf[0]>>3) != byte(wire.DataV2) {
			continue
		}
		plain, err := channel.Open(bytes.Clone(buf[:n]), time.Now())
		if err != nil {
			t.Fatalf("open floated server data frame: %v", err)
		}
		return plain
	}
}

func expectNoFloatPacket(t *testing.T, serverApp transport.PacketConn, timeout time.Duration, description string) {
	t.Helper()
	readCtx, cancel := context.WithTimeout(t.Context(), timeout)
	defer cancel()
	buf := make([]byte, 2048)
	if n, err := serverApp.ReadPacket(readCtx, buf); err == nil {
		t.Fatalf("%s: unexpected tunnel packet (%d bytes)", description, n)
	}
}

var _ = data.Keepalive
var _ = fmt.Sprintf
