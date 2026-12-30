package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

type packetConnResult struct {
	data []byte
	from net.Addr
	err  error
}

type scriptedPacketConn struct {
	mu          sync.Mutex
	reads       chan packetConnResult
	writes      chan packetConnResult
	deadline    time.Time
	closed      chan struct{}
	closeOnce   sync.Once
	writeResult *packetConnResult
}

func newScriptedPacketConn() *scriptedPacketConn {
	return &scriptedPacketConn{
		reads: make(chan packetConnResult, 4), writes: make(chan packetConnResult, 4),
		closed: make(chan struct{}),
	}
}

func (c *scriptedPacketConn) ReadFrom(dst []byte) (int, net.Addr, error) {
	select {
	case result := <-c.reads:
		if result.err != nil {
			return 0, nil, result.err
		}
		return copy(dst, result.data), result.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *scriptedPacketConn) WriteTo(packet []byte, remote net.Addr) (int, error) {
	c.mu.Lock()
	result := c.writeResult
	c.mu.Unlock()
	if result != nil {
		return int(result.data[0]), result.err
	}
	select {
	case response := <-c.writes:
		return int(response.data[0]), response.err
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *scriptedPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *scriptedPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194}
}

func (c *scriptedPacketConn) SetDeadline(deadline time.Time) error {
	return c.SetWriteDeadline(deadline)
}

func (c *scriptedPacketConn) SetReadDeadline(time.Time) error { return nil }

func (c *scriptedPacketConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.deadline = deadline
	c.mu.Unlock()
	return nil
}

func runTestUDPDispatcher(t *testing.T, dispatcher *udpDispatcher) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- dispatcher.readLoop() }()
	select {
	case err := <-done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("dispatcher did not return a terminal error")
		return nil
	}
}

func TestUDPDispatcherDiscardsWrapperTruncationAndReportsTerminalErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := newScriptedPacketConn()
	dispatcher := newUDPDispatcher(ctx, socket, transport.DefaultPacketSize)
	defer socket.Close()
	socket.reads <- packetConnResult{err: io.ErrShortBuffer}
	terminal := errors.New("terminal socket error")
	socket.reads <- packetConnResult{err: terminal}
	if err := runTestUDPDispatcher(t, dispatcher); !errors.Is(err, terminal) {
		t.Fatalf("dispatcher error = %v", err)
	}
}

// A real client and server can complete admission over an in-memory datagram
// pipe while ReadFrom remains independently interruptible with a chosen error.
type udpPipeSocket struct {
	*scriptedPacketConn
	pipe    transport.PacketConn
	readCtx context.Context
}

func (c *udpPipeSocket) ReadFrom(buf []byte) (int, net.Addr, error) {
	n, err := c.pipe.ReadPacket(c.readCtx, buf)
	if cause := context.Cause(c.readCtx); cause != nil {
		return 0, nil, cause
	}
	return n, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8000}, err
}

func (c *udpPipeSocket) WriteTo(packet []byte, _ net.Addr) (int, error) {
	if err := c.pipe.WritePacket(context.Background(), packet); err != nil {
		return 0, err
	}
	return len(packet), nil
}

func (c *udpPipeSocket) Close() error { return c.pipe.Close() }

type udpFailingTunnel struct {
	transport.PacketConn
	fail chan error
}

func (d *udpFailingTunnel) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case err := <-d.fail:
		return 0, err
	}
}

func TestUDPReadFailureCleanup(t *testing.T) {
	for _, source := range []string{"socket", "tunnel", "peer"} {
		t.Run(source, func(t *testing.T) { testUDPReadFailure(t, source) })
	}
}

func testUDPReadFailure(t *testing.T, source string) {
	pki := testPKI(t)
	readCtx, failRead := context.WithCancelCause(t.Context())
	defer failRead(context.Canceled)
	pipe, remote := testkit.PacketPipe(32, transport.DefaultPacketSize)
	defer remote.Close()
	socket := &udpPipeSocket{newScriptedPacketConn(), pipe, readCtx}
	srv, err := NewUDP(testServerConfig(t, pki), socket)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	device, app := testkit.PacketPipe(4, transport.DefaultPacketSize)
	defer device.Close()
	defer app.Close()
	tunnel := &udpFailingTunnel{device, make(chan error, 1)}
	exits := make(chan sessionExit, 1)
	srv.sessionDone = func(exit sessionExit) { exits <- exit }
	done := make(chan error, 1)
	go func() { done <- srv.Start(t.Context(), tunnel) }()
	client := dialRawClientOnTransport(t, remote, pki)
	defer client.close()
	client.sendKeyMethodAndPush(t, "udp")
	waitForTestCondition(t, 3*time.Second, "active UDP session", func() bool { return srv.activeSessionCount() == 1 })
	session, peer := floatSessionPeer(t, srv, client.peerID)
	if source == "peer" {
		// A failed peer read must still retire its session while the shared
		// dispatcher remains blocked waiting for another datagram.
		peer.stop()
		select {
		case exit := <-exits:
			if exit.ID != session.id || exit.Err == nil {
				t.Fatalf("unexpected peer read failure: %+v", exit)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("session did not retire after peer read failure")
		}
		if !serverSessionStateEmpty(srv) || peer.dispatcher.peerCount() != 0 || peer.dispatcher.ctx.Err() != nil {
			t.Fatal("peer read failure left reservations or stopped the server")
		}
		return
	}
	terminal := errors.New("permanent " + source + " read failure")
	if source == "socket" {
		failRead(terminal)
	} else {
		tunnel.fail <- terminal
	}
	select {
	case err := <-done:
		if !errors.Is(err, terminal) {
			t.Fatalf("Start = %v, want %v", err, terminal)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Start did not return the read failure")
	}
	select {
	case exit := <-exits:
		if exit.ID != session.id || !errors.Is(exit.Err, terminal) {
			t.Fatalf("session exit = %+v, want %v", exit, terminal)
		}
	default:
		t.Fatal("Start returned before active session cleanup")
	}
	if !serverSessionStateEmpty(srv) || peer.dispatcher.peerCount() != 0 {
		t.Fatal("active UDP peer or reservation survived read failure")
	}
}

func TestUDPQueueDropsBeforeMux(t *testing.T) {
	var srv Server
	dispatcher := newUDPDispatcher(t.Context(), nil, transport.DefaultPacketSize)
	dispatcher.queueDrops = &srv.udpQueueDrops
	dispatcher.queueSize = 1
	peer, ok := dispatcher.registerPeer(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9000})
	if !ok {
		t.Fatal("peer registration failed")
	}
	peer.enqueue([]byte("first"))
	peer.enqueue([]byte("overflow"))
	if got := srv.Stats(); got != (ServerStats{UDPQueueFullDrops: 1}) {
		t.Fatalf("before stop: %+v", got)
	}
	peer.stop()
	if got := srv.Stats(); got != (ServerStats{UDPQueueFullDrops: 1, UDPQueueShutdownDrops: 1}) {
		t.Fatalf("after drain: %+v", got)
	}
	peer.enqueue([]byte("stopped"))
	peer.Close()
	peer.Close()
	if got := srv.Stats(); got != (ServerStats{UDPQueueFullDrops: 1, UDPQueueShutdownDrops: 2}) {
		t.Fatalf("after close: %+v", got)
	}
	if len(peer.queue) != 0 || dispatcher.peerCount() != 0 {
		t.Fatal("closed queue retained packets or endpoint ownership")
	}
}

func TestUDPPeerChecksShortWriteAndReturnsWriteErrors(t *testing.T) {
	socket := newScriptedPacketConn()
	defer socket.Close()
	dispatcher := newUDPDispatcher(t.Context(), socket, transport.DefaultPacketSize)
	peer := newUDPPeer(dispatcher, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194})
	defer peer.Close()
	socket.writeResult = &packetConnResult{data: []byte{2}, err: nil}
	if err := peer.WritePacket(t.Context(), []byte("abc")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short WriteTo error = %v", err)
	}
	terminal := errors.New("terminal write error")
	socket.writeResult = &packetConnResult{data: []byte{0}, err: terminal}
	if err := peer.WritePacket(t.Context(), []byte("abc")); !errors.Is(err, terminal) {
		t.Fatalf("WriteTo error = %v", err)
	}
}

func TestNativeUDPOversizedDatagramsDoNotTerminateAdmissionOrSession(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewUDP(cfg, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serverDevice, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	defer serverDevice.Close()
	defer serverApp.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = server.Start(ctx, serverDevice) }()
	serverAddr := socket.LocalAddr()
	attacker, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	oversized := make([]byte, 20_000)
	if _, err := attacker.WriteTo(oversized, serverAddr); err != nil {
		t.Fatal(err)
	}

	c, err := client.New(testClientConfig(pki, "udp", uint16(serverAddr.(*net.UDPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Connect(t.Context()); err != nil {
		t.Fatalf("valid candidate after oversized datagram: %v", err)
	}
	clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	defer clientDevice.Close()
	defer clientApp.Close()
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	go func() { _ = c.Run(runCtx, clientDevice) }()

	buf := make([]byte, 2048)
	for i, payload := range []string{"before", "after"} {
		if i == 1 {
			if _, err := attacker.WriteTo(oversized, serverAddr); err != nil {
				t.Fatal(err)
			}
		}
		if err := clientApp.WritePacket(t.Context(), ipv4Packet("10.49.0.2", "10.49.0.1", []byte(payload))); err != nil {
			t.Fatal(err)
		}
		readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
		n, err := serverApp.ReadPacket(readCtx, buf)
		readCancel()
		if err != nil || string(buf[20:n]) != payload {
			t.Fatalf("valid packet %q failed after oversized datagram: %v", payload, err)
		}
	}
}

func TestUDPDispatcherNativeAddrPortDispatchMigrateAndRelease(t *testing.T) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()

	client1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client1.Close()

	client2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer client2.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	disp := newUDPDispatcher(ctx, serverConn, transport.DefaultPacketSize)
	unbound := make(chan net.Addr, 4)
	disp.onUnbound = func(_ []byte, remote net.Addr) {
		unbound <- remote
	}
	loopDone := make(chan error, 1)
	go func() { loopDone <- disp.readLoop() }()
	defer func() {
		cancel()
		_ = serverConn.Close()
		<-loopDone
	}()

	peer, ok := disp.registerPeer(client1.LocalAddr())
	if !ok {
		t.Fatal("failed to register native UDP peer")
	}
	defer peer.Close()

	// Bound read via ReadFromUDPAddrPort + byAddrPort fast path.
	if _, err := client1.WriteToUDP([]byte("bound-one"), serverConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	readCtx, readCancel := context.WithTimeout(ctx, 2*time.Second)
	n, err := peer.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[:n]) != "bound-one" {
		t.Fatalf("bound read = (%q, %v)", buf[:n], err)
	}

	// Outbound write via WriteToUDPAddrPort + lock-free endpoint snapshot.
	if err := peer.WritePacket(ctx, []byte("reply-one")); err != nil {
		t.Fatal(err)
	}
	_ = client1.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = client1.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "reply-one" {
		t.Fatalf("client1 reply = (%q, %v)", buf[:n], err)
	}

	// Migrate endpoint and verify both byAddrPort and atomic endpoint update.
	changed, committed := disp.migratePeer(peer, client2.LocalAddr(), ctx)
	if !changed || !committed {
		t.Fatalf("migratePeer = (%t, %t)", changed, committed)
	}
	if _, err := client2.WriteToUDP([]byte("bound-two"), serverConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	readCtx, readCancel = context.WithTimeout(ctx, 2*time.Second)
	n, err = peer.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || string(buf[:n]) != "bound-two" {
		t.Fatalf("migrated bound read = (%q, %v)", buf[:n], err)
	}
	if err := peer.WritePacket(ctx, []byte("reply-two")); err != nil {
		t.Fatal(err)
	}
	_ = client2.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = client2.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != "reply-two" {
		t.Fatalf("client2 reply = (%q, %v)", buf[:n], err)
	}

	// Old client1 endpoint must now be treated as unbound.
	if _, err := client1.WriteToUDP([]byte("now-unbound"), serverConn.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	select {
	case from := <-unbound:
		if from.String() != client1.LocalAddr().String() {
			t.Fatalf("unbound remote = %v, want %v", from, client1.LocalAddr())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("old migrated endpoint did not route to onUnbound")
	}

	// Closing peer releases both peers and byAddrPort maps cleanly.
	_ = peer.Close()
	disp.mu.Lock()
	peersLen, apLen := len(disp.peers), len(disp.byAddrPort)
	disp.mu.Unlock()
	if peersLen != 0 || apLen != 0 {
		t.Fatalf("dispatcher maps retained entries after close: peers=%d byAddrPort=%d", peersLen, apLen)
	}

	// Verify dual-stack [::] socket normalizes IPv4-mapped IPv6 peers consistently
	// across ReadFromUDPAddrPort, byAddrPort lookup and WriteToUDPAddrPort.
	t.Run("dual_stack_ipv4_mapped_peer", func(t *testing.T) {
		dualConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv6zero})
		if err != nil {
			t.Skipf("dual-stack IPv6 UDP unavailable: %v", err)
		}
		defer dualConn.Close()
		dualPort := dualConn.LocalAddr().(*net.UDPAddr).Port

		v4Client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		defer v4Client.Close()

		dCtx, dCancel := context.WithCancel(t.Context())
		defer dCancel()
		dualDisp := newUDPDispatcher(dCtx, dualConn, transport.DefaultPacketSize)
		dualUnbound := make(chan net.Addr, 2)
		dualDisp.onUnbound = func(_ []byte, remote net.Addr) { dualUnbound <- remote }
		dualDone := make(chan error, 1)
		go func() { dualDone <- dualDisp.readLoop() }()
		defer func() {
			dCancel()
			_ = dualConn.Close()
			<-dualDone
		}()

		dstV4 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: dualPort}
		if _, err := v4Client.WriteToUDP([]byte("hello-dual"), dstV4); err != nil {
			t.Fatal(err)
		}
		var discovered net.Addr
		select {
		case discovered = <-dualUnbound:
		case <-time.After(2 * time.Second):
			t.Fatal("dual-stack socket did not report unbound IPv4 peer")
		}
		dualPeer, ok := dualDisp.registerPeer(discovered)
		if !ok {
			t.Fatalf("failed to register dual-stack IPv4 peer %v", discovered)
		}
		defer dualPeer.Close()

		if _, err := v4Client.WriteToUDP([]byte("bound-dual"), dstV4); err != nil {
			t.Fatal(err)
		}
		rCtx, rCancel := context.WithTimeout(dCtx, 2*time.Second)
		n, err := dualPeer.ReadPacket(rCtx, buf)
		rCancel()
		if err != nil || string(buf[:n]) != "bound-dual" {
			t.Fatalf("dual-stack bound read = (%q, %v)", buf[:n], err)
		}
		if err := dualPeer.WritePacket(dCtx, []byte("reply-dual")); err != nil {
			t.Fatalf("dual-stack WriteToUDPAddrPort failed: %v", err)
		}
		_ = v4Client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _, err = v4Client.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != "reply-dual" {
			t.Fatalf("dual-stack client reply = (%q, %v)", buf[:n], err)
		}
	})
}

type scriptedDeadlinePacketConn struct {
	mu           sync.Mutex
	deadline     time.Time
	deadlineCh   chan struct{}
	setErr       func(deadline time.Time, call int) error
	setCalls     int
	writeCalls   int
	blockNext    bool
	writeEntered chan struct{}
	closed       chan struct{}
	closeOnce    sync.Once
}

func newScriptedDeadlinePacketConn() *scriptedDeadlinePacketConn {
	return &scriptedDeadlinePacketConn{
		deadlineCh:   make(chan struct{}),
		writeEntered: make(chan struct{}, 4),
		closed:       make(chan struct{}),
	}
}

func (c *scriptedDeadlinePacketConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *scriptedDeadlinePacketConn) WriteTo(packet []byte, _ net.Addr) (int, error) {
	c.mu.Lock()
	c.writeCalls++
	block := c.blockNext
	dl := c.deadline
	ch := c.deadlineCh
	c.mu.Unlock()
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, osErrDeadline
	}
	if !block {
		return len(packet), nil
	}
	select {
	case c.writeEntered <- struct{}{}:
	default:
	}
	for {
		c.mu.Lock()
		dl = c.deadline
		ch = c.deadlineCh
		c.mu.Unlock()
		if !dl.IsZero() && !time.Now().Before(dl) {
			return 0, osErrDeadline
		}
		select {
		case <-ch:
		case <-c.closed:
			return 0, net.ErrClosed
		}
	}
}

func (c *scriptedDeadlinePacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *scriptedDeadlinePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194}
}

func (c *scriptedDeadlinePacketConn) SetDeadline(t time.Time) error { return c.SetWriteDeadline(t) }
func (c *scriptedDeadlinePacketConn) SetReadDeadline(time.Time) error {
	return nil
}

func (c *scriptedDeadlinePacketConn) SetWriteDeadline(t time.Time) error {
	c.mu.Lock()
	c.setCalls++
	call := c.setCalls
	hook := c.setErr
	if hook != nil {
		if err := hook(t, call); err != nil {
			c.mu.Unlock()
			return err
		}
	}
	c.deadline = t
	close(c.deadlineCh)
	c.deadlineCh = make(chan struct{})
	c.mu.Unlock()
	return nil
}

func (c *scriptedDeadlinePacketConn) writeCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.writeCalls
}

func (c *scriptedDeadlinePacketConn) currentDeadline() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.deadline
}

func TestUDPPeerWriteDeadlineErrorsAndCrossPeerReset(t *testing.T) {
	addrA := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51001}
	addrB := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51002}

	t.Run("preflight_deadline_error_prevents_write", func(t *testing.T) {
		sock := newScriptedDeadlinePacketConn()
		t.Cleanup(func() { _ = sock.Close() })
		want := errors.New("set write deadline unsupported")
		sock.setErr = func(time.Time, int) error { return want }
		disp := newUDPDispatcher(t.Context(), sock, transport.DefaultPacketSize)
		peer := newUDPPeer(disp, addrA)
		t.Cleanup(func() { _ = peer.Close() })
		if err := peer.WritePacket(t.Context(), []byte("payload")); !errors.Is(err, want) {
			t.Fatalf("preflight deadline error = %v, want %v", err, want)
		}
		if sock.writeCount() != 0 {
			t.Fatalf("WriteTo called %d times after preflight deadline failure, want 0", sock.writeCount())
		}
	})

	t.Run("blocked_timeout_unblocks_and_resets_deadline", func(t *testing.T) {
		sock := newScriptedDeadlinePacketConn()
		t.Cleanup(func() { _ = sock.Close() })
		disp := newUDPDispatcher(t.Context(), sock, transport.DefaultPacketSize)
		peerA, ok := disp.registerPeer(addrA)
		if !ok {
			t.Fatal("register peerA failed")
		}
		t.Cleanup(func() { _ = peerA.Close() })

		sock.mu.Lock()
		sock.blockNext = true
		sock.mu.Unlock()
		timeoutCtx, timeoutCancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		t.Cleanup(timeoutCancel)
		done := make(chan error, 1)
		go func() { done <- peerA.WritePacket(timeoutCtx, []byte("timeout")) }()
		select {
		case <-sock.writeEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("blocked timeout write did not enter WriteTo")
		}
		select {
		case err := <-done:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("blocked timeout write = %v, want DeadlineExceeded", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("blocked timeout write did not return")
		}
		if sock.writeCount() != 1 {
			t.Fatalf("timeout write calls = %d, want 1", sock.writeCount())
		}
		if stale := sock.currentDeadline(); !stale.IsZero() {
			t.Fatalf("stale deadline left after timeout: %v", stale)
		}
	})

	t.Run("blocked_cancel_releases_gate_for_peer_b_and_stateless", func(t *testing.T) {
		sock := newScriptedDeadlinePacketConn()
		t.Cleanup(func() { _ = sock.Close() })
		disp := newUDPDispatcher(t.Context(), sock, transport.DefaultPacketSize)
		peerA, ok := disp.registerPeer(addrA)
		if !ok {
			t.Fatal("register peerA failed")
		}
		t.Cleanup(func() { _ = peerA.Close() })
		peerB, ok := disp.registerPeer(addrB)
		if !ok {
			t.Fatal("register peerB failed")
		}
		t.Cleanup(func() { _ = peerB.Close() })

		sock.mu.Lock()
		sock.blockNext = true
		sock.mu.Unlock()
		cancelCtx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		doneA := make(chan error, 1)
		go func() { doneA <- peerA.WritePacket(cancelCtx, []byte("cancel-a")) }()
		select {
		case <-sock.writeEntered:
		case <-time.After(2 * time.Second):
			t.Fatal("peerA did not enter WriteTo")
		}
		if sock.writeCount() != 1 {
			t.Fatalf("peerA write calls before cancel = %d, want 1", sock.writeCount())
		}
		select {
		case err := <-doneA:
			t.Fatalf("peerA returned before cancellation: %v", err)
		default:
		}
		cancel()
		select {
		case err := <-doneA:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("canceled peerA write = %v, want Canceled", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("peerA did not unblock after cancel")
		}
		if stale := sock.currentDeadline(); !stale.IsZero() {
			t.Fatalf("stale deadline left after cancel: %v", stale)
		}

		sock.mu.Lock()
		sock.blockNext = false
		sock.mu.Unlock()
		if err := peerB.WritePacket(t.Context(), []byte("peer-b")); err != nil {
			t.Fatalf("peerB write after peerA cancel failed: %v", err)
		}
		if sock.writeCount() != 2 {
			t.Fatalf("write calls after peerB = %d, want 2", sock.writeCount())
		}
		disp.writeStateless([]byte("stateless"), addrB)
		if sock.writeCount() != 3 {
			t.Fatalf("write calls after writeStateless = %d, want 3", sock.writeCount())
		}
		if stale := sock.currentDeadline(); !stale.IsZero() {
			t.Fatalf("stale deadline left after writeStateless: %v", stale)
		}
	})

	t.Run("reset_deadline_error_surfaced_and_next_write_recovers", func(t *testing.T) {
		sock := newScriptedDeadlinePacketConn()
		t.Cleanup(func() { _ = sock.Close() })
		resetErr := errors.New("reset write deadline failed")
		var failReset atomic.Bool
		failReset.Store(true)
		sock.setErr = func(dl time.Time, _ int) error {
			if dl.IsZero() && failReset.CompareAndSwap(true, false) {
				return resetErr
			}
			return nil
		}
		disp := newUDPDispatcher(t.Context(), sock, transport.DefaultPacketSize)
		peer := newUDPPeer(disp, addrA)
		t.Cleanup(func() { _ = peer.Close() })

		ctxWithDL, cancel := context.WithTimeout(t.Context(), time.Second)
		t.Cleanup(cancel)
		if err := peer.WritePacket(ctxWithDL, []byte("first")); !errors.Is(err, resetErr) {
			t.Fatalf("reset deadline error = %v, want %v", err, resetErr)
		}
		// Next normal write resets the deadline cleanly and succeeds.
		if err := peer.WritePacket(t.Context(), []byte("second")); err != nil {
			t.Fatalf("subsequent write after reset error failed: %v", err)
		}
		if sock.writeCount() != 2 {
			t.Fatalf("recovery write calls = %d, want 2", sock.writeCount())
		}
		if after := sock.currentDeadline(); !after.IsZero() {
			t.Fatalf("deadline not cleared on recovery write: %v", after)
		}
	})
}

type customNonUDPAddr string

func (a customNonUDPAddr) Network() string { return "custom" }
func (a customNonUDPAddr) String() string  { return string(a) }

func TestUDPDispatcherOwnershipCollisionReleaseAndConcurrentLifecycle(t *testing.T) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer serverConn.Close()
	sink1, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink1.Close()
	sink2, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink2.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	disp := newUDPDispatcher(ctx, serverConn, transport.DefaultPacketSize)

	addr1 := sink1.LocalAddr().(*net.UDPAddr)
	mapped1 := &net.UDPAddr{IP: addr1.IP.To16(), Port: addr1.Port}
	addr2 := sink2.LocalAddr().(*net.UDPAddr)

	// Invalid native endpoints (port zero, out-of-range port, IPv4 zone, invalid IP,
	// nil or non-UDP addr) must be rejected without populating either map.
	for _, invalid := range []net.Addr{
		nil,
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 70000},
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 51000, Zone: "eth0"},
		&net.UDPAddr{IP: []byte{1, 2, 3}, Port: 51000},
		customNonUDPAddr("peer-x"),
	} {
		if p, ok := disp.registerPeer(invalid); ok || p != nil {
			t.Fatalf("native registerPeer accepted invalid endpoint %#v", invalid)
		}
	}
	disp.mu.Lock()
	if len(disp.peers) != 0 || len(disp.byAddrPort) != 0 {
		disp.mu.Unlock()
		t.Fatalf("invalid native registrations left map entries: peers=%d byAddrPort=%d", len(disp.peers), len(disp.byAddrPort))
	}
	disp.mu.Unlock()

	peer1, ok := disp.registerPeer(addr1)
	if !ok {
		t.Fatal("initial registerPeer failed")
	}
	// Invalid native migration target must fail and preserve both original mappings.
	origKey, origAP := peer1.key, peer1.addrPort
	for _, invalidTarget := range []net.Addr{
		&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0},
		customNonUDPAddr("invalid-target"),
	} {
		if changed, committed := disp.migratePeerKey(peer1, invalidTarget, addrKey(invalidTarget), ctx); changed || committed {
			t.Fatalf("native migratePeerKey accepted invalid target %#v", invalidTarget)
		}
	}
	disp.mu.Lock()
	if disp.peers[origKey] != peer1 || disp.byAddrPort[origAP] != peer1 || len(disp.peers) != 1 || len(disp.byAddrPort) != 1 {
		disp.mu.Unlock()
		t.Fatal("invalid native migration altered original peer mappings")
	}
	disp.mu.Unlock()

	// Valid IPv6 loopback endpoint registers in both maps cleanly.
	v6Addr := &net.UDPAddr{IP: net.IPv6loopback, Port: 51999}
	v6Peer, ok := disp.registerPeer(v6Addr)
	if !ok || !v6Peer.hasAddr {
		t.Fatal("valid IPv6 native registerPeer failed")
	}
	_ = v6Peer.Close()

	// Alternate IPv4-mapped IPv6 representation of the same canonical endpoint must collide.
	if dup, ok := disp.registerPeer(mapped1); ok || dup != nil {
		t.Fatal("alternate IPv4-mapped address registered a duplicate owner")
	}
	peer2, ok := disp.registerPeer(addr2)
	if !ok {
		t.Fatal("second registerPeer failed")
	}
	if changed, committed := disp.migratePeer(peer2, mapped1, ctx); changed || committed {
		t.Fatalf("migratePeer collided onto canonical owner: (%t, %t)", changed, committed)
	}

	// Release and re-register peer1 cleanly.
	_ = peer1.Close()
	reRegistered, ok := disp.registerPeer(mapped1)
	if !ok || reRegistered == nil {
		t.Fatal("re-registration after release failed")
	}

	// Concurrent WritePacket, migratePeer and Close must remain race-free and leave empty maps.
	var wg sync.WaitGroup
	wg.Go(func() {
		for range 50 {
			_ = reRegistered.WritePacket(ctx, []byte("concurrent-write"))
		}
	})
	wg.Go(func() {
		for i := range 25 {
			target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 52000 + i}
			_, _ = disp.migratePeer(reRegistered, target, ctx)
		}
	})
	wg.Go(func() {
		time.Sleep(time.Millisecond)
		_ = reRegistered.Close()
	})
	wg.Wait()
	_ = peer2.Close()

	disp.mu.Lock()
	peersLen, apLen := len(disp.peers), len(disp.byAddrPort)
	disp.mu.Unlock()
	if peersLen != 0 || apLen != 0 {
		t.Fatalf("maps retained entries after concurrent lifecycle: peers=%d byAddrPort=%d", peersLen, apLen)
	}
}

func BenchmarkUDPDispatcherNativeWritePacket(b *testing.B) {
	serverConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer serverConn.Close()
	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer sinkConn.Close()
	go func() {
		var buf [2048]byte
		for {
			if _, _, err := sinkConn.ReadFromUDPAddrPort(buf[:]); err != nil {
				return
			}
		}
	}()
	ctx, cancel := context.WithCancel(b.Context())
	defer cancel()
	disp := newUDPDispatcher(ctx, serverConn, transport.DefaultPacketSize)
	peer, ok := disp.registerPeer(sinkConn.LocalAddr())
	if !ok {
		b.Fatal("registerPeer failed")
	}
	defer peer.Close()
	payload := make([]byte, 1400)
	if err := peer.WritePacket(ctx, payload); err != nil {
		b.Fatal(err)
	}
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if err := peer.WritePacket(ctx, payload); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
}
