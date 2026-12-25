package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type runningClient struct {
	client *client.Client
	info   client.ControlInfo
	app    transport.PacketConn
	device transport.PacketConn
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
}

func startRunningClient(t *testing.T, cfg client.Config) *runningClient {
	t.Helper()
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(t.Context()); err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	info, ok := c.ControlInfo()
	if !ok {
		_ = c.Close()
		t.Fatal("client connected without control info")
	}
	dev, app := testkit.PacketPipe(16, transport.DefaultPacketSize)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Run(ctx, dev)
	}()
	rc := &runningClient{client: c, info: info, app: app, device: dev, cancel: cancel, done: done}
	t.Cleanup(rc.stop)
	return rc
}

func (r *runningClient) stop() {
	r.once.Do(func() {
		r.cancel()
		_ = r.client.Close()
		<-r.done
		_ = r.device.Close()
		_ = r.app.Close()
	})
}

func checkBidirectional(t *testing.T, rc *runningClient, serverApp transport.PacketConn, tag string) {
	t.Helper()
	clientIP := rc.info.Tunnel.IPv4.Addr().String()
	gwIP := rc.info.Tunnel.GatewayIPv4.String()
	upMsg := "up:" + tag
	downMsg := "down:" + tag
	if err := rc.app.WritePacket(t.Context(), ipv4Packet(clientIP, gwIP, []byte(upMsg))); err != nil {
		t.Fatalf("client %s write: %v", tag, err)
	}
	buf := make([]byte, 2048)
	rCtx, rCancel := context.WithTimeout(t.Context(), 3*time.Second)
	n, err := serverApp.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || string(buf[20:n]) != upMsg {
		t.Fatalf("server read for %s = %d %q %v", tag, n, buf[min(20, max(n, 0)):max(n, 0)], err)
	}
	if err := serverApp.WritePacket(t.Context(), ipv4Packet(gwIP, clientIP, []byte(downMsg))); err != nil {
		t.Fatalf("server write for %s: %v", tag, err)
	}
	rCtx, rCancel = context.WithTimeout(t.Context(), 3*time.Second)
	n, err = rc.app.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || string(buf[20:n]) != downMsg {
		t.Fatalf("client %s read = %d %q %v", tag, n, buf[min(20, max(n, 0)):max(n, 0)], err)
	}
}

func TestMultiClientConcurrentSessionsIsolationAndCleanup(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.ClientIP = netip.Addr{}
			cfg.AuthMode = CertificateAndPassword
			cfg.MaxSessions = 8
			cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
				return "user:" + req.Username, nil
			}
			srv, port, device, serverApp := startTestServer(t, network, cfg)
			exits := make(chan sessionExit, 8)
			srv.sessionDone = func(exit sessionExit) { exits <- exit }

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			const numClients = 4
			clients := make([]*runningClient, numClients)
			var wg sync.WaitGroup
			for i := range numClients {
				wg.Go(func() {
					cCfg := passwordClientConfig(pki, network, port, fmt.Sprintf("u%d", i), "pass", true)
					clients[i] = startRunningClient(t, cCfg)
				})
			}
			wg.Wait()

			// Every client must have a unique IPv4 address and unique PeerID.
			ips := make(map[netip.Addr]bool)
			peerIDs := make(map[uint32]bool)
			for i, rc := range clients {
				ip := rc.info.Tunnel.IPv4.Addr()
				if ips[ip] {
					t.Fatalf("duplicate client IP %v", ip)
				}
				if peerIDs[rc.info.PeerID] {
					t.Fatalf("duplicate peer ID %d", rc.info.PeerID)
				}
				ips[ip] = true
				peerIDs[rc.info.PeerID] = true
				checkBidirectional(t, rc, serverApp, fmt.Sprintf("c%d-init", i))
			}

			// Spoofing another active client's IP must be dropped without affecting either session.
			spoof := ipv4Packet(clients[1].info.Tunnel.IPv4.Addr().String(), "10.49.0.1", []byte("cross-spoof"))
			if err := clients[0].app.WritePacket(t.Context(), spoof); err != nil {
				t.Fatal(err)
			}
			dropCtx, dropCancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
			if n, err := serverApp.ReadPacket(dropCtx, make([]byte, 2048)); err == nil {
				dropCancel()
				t.Fatalf("cross-session spoofed packet delivered (%d bytes)", n)
			}
			dropCancel()

			// Disconnect client 0 (TCP closes cleanly; UDP expires via short test close or reconnect).
			clients[0].stop()
			if network == "tcp" {
				select {
				case exit := <-exits:
					if exit.UserID != "user:u0" {
						t.Fatalf("unexpected exited user = %+v", exit)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("disconnected TCP session did not exit")
				}
			}

			// All remaining clients must continue exchanging bidirectional traffic uninterrupted.
			for i := 1; i < numClients; i++ {
				checkBidirectional(t, clients[i], serverApp, fmt.Sprintf("c%d-after", i))
			}

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
			for _, rc := range clients {
				rc.stop()
			}
			if srv.activeSessionCount() != 0 || srv.pool.InUse() != 0 || srv.peerIDs.InUse() != 0 {
				t.Fatalf("leaked resources: sessions=%d pool=%d peerIDs=%d",
					srv.activeSessionCount(), srv.pool.InUse(), srv.peerIDs.InUse())
			}
		})
	}
}

func TestDuplicateIdentityPolicyRejectAndAllow(t *testing.T) {
	pki := testPKI(t)

	t.Run("reject_default_and_no_unauthenticated_eviction", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.AuthMode = CertificateAndPassword
		cfg.MaxSessions = 4
		cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
			if string(req.Password) != "good-pass" {
				return "", errors.New("bad password")
			}
			return "acct:" + req.Username, nil
		}
		srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
		candidateErrs := make(chan error, 4)
		srv.candidateDone = func(err error) { candidateErrs <- err }
		exits := make(chan sessionExit, 4)
		srv.sessionDone = func(exit sessionExit) { exits <- exit }

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx, device) }()

		first := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "good-pass", true))
		checkBidirectional(t, first, serverApp, "alice-1")

		// Unauthenticated attempt with same username must fail and NOT evict first.
		bad, err := client.New(passwordClientConfig(pki, "tcp", port, "alice", "wrong-pass", true))
		if err != nil {
			t.Fatal(err)
		}
		if err := bad.Connect(t.Context()); err == nil {
			t.Fatal("wrong password succeeded")
		}
		_ = bad.Close()
		<-candidateErrs

		// Authenticated duplicate attempt for same UserID must be rejected.
		dup, err := client.New(passwordClientConfig(pki, "tcp", port, "alice", "good-pass", true))
		if err != nil {
			t.Fatal(err)
		}
		err = dup.Connect(t.Context())
		_ = dup.Close()
		var typed *client.Error
		if !errors.As(err, &typed) || typed.Code != client.CodeAuthentication {
			t.Fatalf("duplicate client error = %v", err)
		}
		select {
		case cerr := <-candidateErrs:
			if !errors.Is(cerr, ErrDuplicateIdentity) {
				t.Fatalf("duplicate server error = %v, want ErrDuplicateIdentity", cerr)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("missing duplicate rejection event")
		}

		// Original session remains completely healthy.
		checkBidirectional(t, first, serverApp, "alice-still-alive")

		// After original session exits, same UserID can reconnect cleanly.
		first.stop()
		select {
		case <-exits:
		case <-time.After(2 * time.Second):
			t.Fatal("original session did not exit")
		}
		reconnected := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "good-pass", true))
		checkBidirectional(t, reconnected, serverApp, "alice-reconnected")

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown = %v", err)
		}
		reconnected.stop()
	})

	t.Run("allow_policy_distinct_sessions_and_ips", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.ClientIP = netip.Addr{}
		cfg.AuthMode = CertificateAndPassword
		cfg.DuplicatePolicy = DuplicateAllow
		cfg.MaxSessions = 4
		cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
			return "shared-account", nil
		}
		srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- srv.Start(ctx, device) }()

		c1 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
		c2 := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "alice", "pw", true))
		if c1.info.Tunnel.IPv4.Addr() == c2.info.Tunnel.IPv4.Addr() || c1.info.PeerID == c2.info.PeerID {
			t.Fatalf("duplicate-allowed sessions collided: %+v / %+v", c1.info, c2.info)
		}
		checkBidirectional(t, c1, serverApp, "dup-1")
		checkBidirectional(t, c2, serverApp, "dup-2")

		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("server shutdown = %v", err)
		}
		c1.stop()
		c2.stop()
	})
}

func TestIndependentRekeyRolloverAndSimultaneousClose(t *testing.T) {
	pki := testPKI(t)

	for _, network := range []string{"tcp", "udp"} {
		t.Run(network+"/key_rollover_and_peer_isolation", func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.ClientIP = netip.Addr{}
			cfg.AuthMode = CertificateAndPassword
			cfg.MaxSessions = 4
			cfg.RekeyInterval = 120 * time.Millisecond
			cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
				return "user:" + req.Username, nil
			}
			srv, port, device, serverApp := startTestServer(t, network, cfg)
			var mu sync.Mutex
			perSession := make(map[uint64][]uint8)
			rolledOver := make(chan uint64, 1)
			var rollOnce sync.Once
			srv.rekeyDone = func(sessionID uint64, keyID uint8) {
				mu.Lock()
				perSession[sessionID] = append(perSession[sessionID], keyID)
				if len(perSession[sessionID]) >= 9 {
					rollOnce.Do(func() { rolledOver <- sessionID })
				}
				mu.Unlock()
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			c1 := startRunningClient(t, passwordClientConfig(pki, network, port, "rekeyer", "pw", true))
			c2 := startRunningClient(t, passwordClientConfig(pki, network, port, "steady", "pw", true))

			var rolledID uint64
			deadline := time.Now().Add(15 * time.Second)
			for exchanged := 0; rolledID == 0; exchanged++ {
				checkBidirectional(t, c1, serverApp, fmt.Sprintf("during-rollover-%d", exchanged))
				select {
				case rolledID = <-rolledOver:
				default:
					if time.Now().After(deadline) {
						mu.Lock()
						t.Fatalf("key-ID rollover did not complete; seen=%v", perSession)
					}
				}
			}

			mu.Lock()
			got := append([]uint8(nil), perSession[rolledID][:9]...)
			mu.Unlock()
			want := []uint8{1, 2, 3, 4, 5, 6, 7, 1, 2}
			for i := range want {
				if got[i] != want[i] {
					t.Fatalf("key-ID sequence = %v, want prefix %v", got, want)
				}
			}

			checkBidirectional(t, c1, serverApp, "post-rollover")
			checkBidirectional(t, c2, serverApp, "steady-unaffected")

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
			c1.stop()
			c2.stop()
		})

		t.Run(network+"/client_initiated_and_simultaneous_rekey_with_close", func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.ClientIP = netip.Addr{}
			cfg.AuthMode = CertificateAndPassword
			cfg.MaxSessions = 4
			cfg.RekeyInterval = time.Second
			cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
				return "user:" + req.Username, nil
			}
			srv, port, device, serverApp := startTestServer(t, network, cfg)
			rekeyCount := atomic.Int32{}
			ready := make(chan struct{})
			var readyOnce sync.Once
			srv.rekeyDone = func(sessionID uint64, keyID uint8) {
				if rekeyCount.Add(1) >= 2 {
					readyOnce.Do(func() { close(ready) })
				}
			}

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			// Both client and server initiate rekeys at 1s; close c2 mid-flight
			// while c1 completes rekey and keeps forwarding.
			c1Cfg := passwordClientConfig(pki, network, port, "sim1", "pw", true)
			c1Cfg.DisableTimedRekey = false
			c1Cfg.RekeyInterval = time.Second
			c1 := startRunningClient(t, c1Cfg)

			c2Cfg := passwordClientConfig(pki, network, port, "sim2", "pw", true)
			c2Cfg.DisableTimedRekey = false
			c2Cfg.RekeyInterval = time.Second
			c2 := startRunningClient(t, c2Cfg)

			select {
			case <-ready:
			case <-time.After(8 * time.Second):
				t.Fatalf("simultaneous rekeys did not complete (count=%d)", rekeyCount.Load())
			}
			c2.stop()
			checkBidirectional(t, c1, serverApp, "c1-after-c2-close")

			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
			c1.stop()
		})
	}
}

func TestRekeyRejectsChangedIdentityWithoutDisruptingOtherClients(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.AuthMode = CertificateAndPassword
	cfg.MaxSessions = 4
	cfg.RekeyInterval = -1
	var aliceCalls atomic.Int32
	cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
		if req.Username == "alice" {
			if aliceCalls.Add(1) == 1 {
				return "account-alice", nil
			}
			// Simulate account identity mismatch on rekey.
			return "account-other", nil
		}
		return "account-" + req.Username, nil
	}

	srv, port, device, serverApp := startTestServer(t, "tcp", cfg)
	exits := make(chan sessionExit, 4)
	srv.sessionDone = func(exit sessionExit) { exits <- exit }
	var rekeyPromotions atomic.Int32
	srv.rekeyDone = func(uint64, uint8) { rekeyPromotions.Add(1) }
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	// Bob stays healthy throughout.
	bob := startRunningClient(t, passwordClientConfig(pki, "tcp", port, "bob", "pw", true))
	checkBidirectional(t, bob, serverApp, "bob-before")

	// Alice triggers a client-initiated rekey where Authenticate returns a different UserID.
	aliceCfg := passwordClientConfig(pki, "tcp", port, "alice", "pw", true)
	aliceCfg.DisableTimedRekey = false
	aliceCfg.RekeyInterval = time.Second
	alice := startRunningClient(t, aliceCfg)

	select {
	case exit := <-exits:
		if exit.UserID != "account-alice" || !errors.Is(exit.Err, tlscontrol.ErrAuth) {
			t.Fatalf("changed-identity rekey exit = %+v, want account-alice ErrAuth", exit)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("changed-identity rekey was not rejected")
	}

	// No new keys may be promoted on identity mismatch, and Bob stays unaffected.
	if rekeyPromotions.Load() != 0 {
		t.Fatalf("changed-identity rekey promoted %d key generations", rekeyPromotions.Load())
	}
	checkBidirectional(t, bob, serverApp, "bob-after")

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
	alice.stop()
	bob.stop()
}

type transientError struct{}

func (transientError) Error() string   { return "temporary accept error" }
func (transientError) Timeout() bool   { return true }
func (transientError) Temporary() bool { return true }

type flakyListener struct {
	net.Listener
	remaining atomic.Int32
}

func (l *flakyListener) Accept() (net.Conn, error) {
	if l.remaining.Add(-1) >= 0 {
		return nil, transientError{}
	}
	return l.Listener.Accept()
}

func TestTCPListenerTransientErrorsDoNotInterruptSessions(t *testing.T) {
	pki := testPKI(t)
	base, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	flaky := &flakyListener{Listener: base}
	flaky.remaining.Store(3)

	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.MaxSessions = 4
	srv, err := NewTCP(cfg, flaky)
	if err != nil {
		_ = base.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	deviceRaw, serverApp := testkit.PacketPipe(16, transport.DefaultPacketSize)
	defer deviceRaw.Close()
	defer serverApp.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, deviceRaw) }()

	port := uint16(base.Addr().(*net.TCPAddr).Port)
	c1 := startRunningClient(t, testClientConfig(pki, "tcp", port))
	checkBidirectional(t, c1, serverApp, "after-initial-transient")

	// Inject more transient listener errors while c1 is active.
	flaky.remaining.Store(3)
	secondLeaf := pki.IssueClient(t, 20, nil)
	c2Cfg := testClientConfig(pki, "tcp", port)
	c2Cfg.TLS.Certificate, c2Cfg.TLS.PrivateKey = secondLeaf.Certificate, secondLeaf.PrivateKey
	c2 := startRunningClient(t, c2Cfg)
	checkBidirectional(t, c1, serverApp, "c1-uninterrupted")
	checkBidirectional(t, c2, serverApp, "c2-accepted")

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
	c1.stop()
	c2.stop()
}

func TestStaleSessionExpirationReleasesIdentityAndPool(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.Gateway = netip.MustParsePrefix("10.49.0.1/30") // single client slot
	cfg.PingInterval = 1 * time.Second
	cfg.PingTimeout = 1 * time.Second
	cfg.AuthMode = CertificateAndPassword
	cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
		return "stale-user", nil
	}
	srv, port, device, serverApp := startTestServer(t, "udp", cfg)
	identities := make(chan tlscontrol.ServerIdentity, 2)
	srv.identityDone = func(id tlscontrol.ServerIdentity) { identities <- id }
	exits := make(chan sessionExit, 2)
	srv.sessionDone = func(exit sessionExit) { exits <- exit }

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	// Connect a UDP client, wait until the server finishes handshake admission,
	// then abandon the client so no keepalives arrive.
	stale, err := client.New(passwordClientConfig(pki, "udp", port, "alice", "pw", true))
	if err != nil {
		t.Fatal(err)
	}
	if err := stale.Connect(t.Context()); err != nil {
		_ = stale.Close()
		t.Fatal(err)
	}
	select {
	case <-identities:
	case <-time.After(2 * time.Second):
		_ = stale.Close()
		t.Fatal("server did not complete admission for stale session")
	}
	_ = stale.Close()

	select {
	case exit := <-exits:
		if !errors.Is(exit.Err, ErrPeerTimeout) || exit.UserID != "stale-user" {
			t.Fatalf("stale exit = %+v, want ErrPeerTimeout", exit)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stale UDP session did not expire")
	}

	// Same user can now reconnect and claim the released single IP slot.
	fresh := startRunningClient(t, passwordClientConfig(pki, "udp", port, "alice", "pw", true))
	checkBidirectional(t, fresh, serverApp, "fresh-after-stale")

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
	fresh.stop()
}

func TestMultiClientGoroutineCleanup(t *testing.T) {
	pki := testPKI(t)
	runtime.GC()
	baseline := runtime.NumGoroutine()

	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.MaxSessions = 4
	cfg.DuplicatePolicy = DuplicateAllow
	srv, port, device, serverApp := startTestServer(t, "udp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	c1 := startRunningClient(t, testClientConfig(pki, "udp", port))
	c2 := startRunningClient(t, testClientConfig(pki, "udp", port))
	checkBidirectional(t, c1, serverApp, "g1")
	checkBidirectional(t, c2, serverApp, "g2")

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
	c1.stop()
	c2.stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseline+4 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("goroutines leaked: before=%d after=%d", baseline, runtime.NumGoroutine())
}

// gatedWriteTunnel blocks a matching WritePacket call until its context cancels
// AND an explicit release gate opens, proving that session leases/reservations
// are never released while old workers are still executing borrowed tunnel I/O.
type gatedWriteTunnel struct {
	device         tunnel.PacketConn
	matchPayload   []byte
	entered        chan struct{}
	cancelObserved chan struct{}
	releaseGate    chan struct{}
	enterOnce      sync.Once
	cancelOnce     sync.Once
	closes         atomic.Int32
}

func (g *gatedWriteTunnel) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	return g.device.ReadPacket(ctx, dst)
}

func (g *gatedWriteTunnel) WritePacket(ctx context.Context, packet []byte) error {
	if len(g.matchPayload) > 0 && len(packet) >= 20+len(g.matchPayload) &&
		string(packet[len(packet)-len(g.matchPayload):]) == string(g.matchPayload) {
		g.enterOnce.Do(func() { close(g.entered) })
		<-ctx.Done()
		g.cancelOnce.Do(func() { close(g.cancelObserved) })
		<-g.releaseGate
		return ctx.Err()
	}
	return g.device.WritePacket(ctx, packet)
}

func (g *gatedWriteTunnel) Close() error {
	g.closes.Add(1)
	return g.device.Close()
}

func TestSessionReservationHeldUntilWorkersExit(t *testing.T) {
	pki := testPKI(t)
	for _, tc := range []struct {
		name      string
		network   string
		dualStack bool
	}{
		{"tcp", "tcp", false},
		{"udp", "udp", false},
		{"tcp_dual_stack", "tcp", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.Gateway = netip.MustParsePrefix("10.49.0.1/30") // single IPv4 client slot
			cfg.ClientIP = netip.Addr{}
			if tc.dualStack {
				cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
				cfg.ClientIPv6 = netip.MustParseAddr("fd00:49::2")
			}
			cfg.MaxSessions = 1
			cfg.AuthMode = CertificateAndPassword
			cfg.DuplicatePolicy = DuplicateReject
			if tc.network == "udp" {
				cfg.PingInterval = time.Second
				cfg.PingTimeout = time.Second
			}
			cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
				return "user:" + req.Username, nil
			}
			srv, port := authTestServer(t, tc.network, cfg)
			deviceRaw, serverApp := testkit.PacketPipe(16, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = deviceRaw.Close()
				_ = serverApp.Close()
			})
			gated := &gatedWriteTunnel{
				device:         deviceRaw,
				matchPayload:   []byte("hold-worker"),
				entered:        make(chan struct{}),
				cancelObserved: make(chan struct{}),
				releaseGate:    make(chan struct{}),
			}
			exits := make(chan sessionExit, 2)
			srv.sessionDone = func(exit sessionExit) { exits <- exit }
			running := startAuthTestServer(t, srv, gated)
			var releaseOnce sync.Once
			releaseGate := func() { releaseOnce.Do(func() { close(gated.releaseGate) }) }
			// Registered after the server cleanup so LIFO cleanup releases the
			// blocked worker before server shutdown joins it.
			t.Cleanup(releaseGate)

			alice := startRunningClient(t, passwordClientConfig(pki, tc.network, port, "alice", "pw", true))
			aliceIP := alice.info.Tunnel.IPv4.Addr()
			alicePeerID := alice.info.PeerID
			if err := alice.app.WritePacket(t.Context(), ipv4Packet(aliceIP.String(), "10.49.0.1", []byte("hold-worker"))); err != nil {
				t.Fatal(err)
			}
			select {
			case <-gated.entered:
			case <-time.After(3 * time.Second):
				t.Fatal("old session worker did not enter gated WritePacket")
			}

			// Trigger disconnect: TCP closes immediately; UDP expires via 1s PingTimeout.
			alice.stop()
			select {
			case <-gated.cancelObserved:
			case <-time.After(3 * time.Second):
				t.Fatal("old session worker did not observe cancellation")
			}

			// While the old worker is still blocked before returning, wait for
			// routing unpublication, then verify capacity, activeUsers, peerID
			// and IP lease remain reserved until actual worker completion.
			waitForTestCondition(t, 3*time.Second, "old session routes unpublished while worker remains gated", func() bool {
				srv.sessionsMu.RLock()
				defer srv.sessionsMu.RUnlock()
				if len(srv.sessions) != 1 || len(srv.byIP) != 0 || len(srv.byPeerID) != 0 {
					return false
				}
				for _, session := range srv.sessions {
					return session.state == sessionClosing && !session.endedAt.IsZero()
				}
				return false
			})
			if srv.activeSessionCount() != 0 {
				t.Fatalf("activeSessionCount while draining = %d, want 0", srv.activeSessionCount())
			}
			srv.sessionsMu.RLock()
			reserved := srv.reservedCount
			aliceCount := srv.activeUsers["user:alice"]
			byIPLen := len(srv.byIP)
			byPeerLen := len(srv.byPeerID)
			srv.sessionsMu.RUnlock()
			if reserved != 1 || aliceCount != 1 || byIPLen != 0 || byPeerLen != 0 {
				t.Fatalf("mid-teardown state: reserved=%d alice=%d byIP=%d byPeer=%d",
					reserved, aliceCount, byIPLen, byPeerLen)
			}
			if srv.pool.InUse() != 1 || srv.peerIDs.InUse() != 1 {
				t.Fatalf("lease released before worker exited: pool=%d peerIDs=%d",
					srv.pool.InUse(), srv.peerIDs.InUse())
			}
			probeReserve := func(identity tlscontrol.ServerIdentity) error {
				candidate := &serverSession{identity: identity}
				if _, err := srv.reserveSession(identity, candidate); err != nil {
					return err
				}
				srv.releaseSession(candidate)
				return nil
			}
			if err := probeReserve(tlscontrol.ServerIdentity{UserID: "user:bob"}); !errors.Is(err, ErrPoolExhausted) {
				t.Fatalf("new identity admitted before old worker exited: err=%v", err)
			}
			if err := probeReserve(tlscontrol.ServerIdentity{UserID: "user:alice"}); err == nil {
				t.Fatal("duplicate identity admitted before old worker exited")
			}
			select {
			case exit := <-exits:
				t.Fatalf("sessionDone fired before worker exited: %+v", exit)
			default:
			}

			// Release the blocked worker; sessionDone fires ONLY after full release.
			releaseGate()
			select {
			case exit := <-exits:
				if exit.UserID != "user:alice" {
					t.Fatalf("unexpected session exit = %+v", exit)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("sessionDone did not fire after worker released")
			}

			srv.sessionsMu.RLock()
			reserved = srv.reservedCount
			usersLen := len(srv.activeUsers)
			byIPLen = len(srv.byIP)
			byPeerLen = len(srv.byPeerID)
			sessionRecords := len(srv.sessions)
			srv.sessionsMu.RUnlock()
			if reserved != 0 || usersLen != 0 || byIPLen != 0 || byPeerLen != 0 || sessionRecords != 0 ||
				srv.pool.InUse() != 0 || srv.peerIDs.InUse() != 0 {
				t.Fatalf("post-exit state not clean: reserved=%d users=%d byIP=%d byPeer=%d sessions=%d pool=%d peerIDs=%d",
					reserved, usersLen, byIPLen, byPeerLen, sessionRecords, srv.pool.InUse(), srv.peerIDs.InUse())
			}

			// A different account now safely reuses the same IP and peer ID.
			bob := startRunningClient(t, passwordClientConfig(pki, tc.network, port, "bob", "pw", true))
			if bob.info.Tunnel.IPv4.Addr() != aliceIP || bob.info.PeerID != alicePeerID {
				t.Fatalf("reused lease/peerID = (%v, %d), want (%v, %d)",
					bob.info.Tunnel.IPv4.Addr(), bob.info.PeerID, aliceIP, alicePeerID)
			}
			checkBidirectional(t, bob, serverApp, "bob-reused-safely")
			running.stop(t, context.Canceled)
			bob.stop()
			if gated.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})
	}
}

func TestSupervisorMaintenanceIndependentUnderBlockedTunnelWriter(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.MaxSessions = 4
	cfg.AuthMode = CertificateAndPassword
	cfg.PingInterval = time.Second
	cfg.PingTimeout = 2 * time.Second
	cfg.RekeyInterval = 200 * time.Millisecond
	cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
		return "user:" + req.Username, nil
	}
	srv, port := authTestServer(t, "udp", cfg)
	deviceRaw, serverApp := testkit.PacketPipe(16, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = serverApp.Close()
	})
	gated := &gatedWriteTunnel{
		device:         deviceRaw,
		matchPayload:   []byte("stall-s1"),
		entered:        make(chan struct{}),
		cancelObserved: make(chan struct{}),
		releaseGate:    make(chan struct{}),
	}
	// The gate is already open so session cancellation unblocks the worker
	// without requiring a second test-owned release.
	close(gated.releaseGate)
	exits := make(chan sessionExit, 4)
	srv.sessionDone = func(exit sessionExit) { exits <- exit }
	var s2SessionID atomic.Uint64
	var s2Rekeys atomic.Int32
	srv.rekeyDone = func(sessionID uint64, keyID uint8) {
		if id := s2SessionID.Load(); id != 0 && sessionID == id {
			s2Rekeys.Add(1)
		}
	}
	running := startAuthTestServer(t, srv, gated)

	raw := dialRawClient(t, "udp", port, pki)
	var rawCloseOnce sync.Once
	closeRaw := func() { rawCloseOnce.Do(raw.close) }
	t.Cleanup(closeRaw)
	raw.sendKeyMethodAndPushWithCredentials(t, "udp", "s1", "pw")
	if raw.clientIP == "" || raw.gatewayIP == "" {
		t.Fatalf("raw client did not parse PUSH_REPLY: ip=%q gateway=%q", raw.clientIP, raw.gatewayIP)
	}
	s2 := startRunningClient(t, passwordClientConfig(pki, "udp", port, "s2", "pw", true))
	checkBidirectional(t, s2, serverApp, "s2-before-s1-stall")

	srv.sessionsMu.RLock()
	s2Session := srv.byPeerID[s2.info.PeerID]
	var s2ID uint64
	if s2Session != nil {
		s2ID = s2Session.id
	}
	srv.sessionsMu.RUnlock()
	if s2ID == 0 {
		t.Fatalf("s2 session for peer %d is not registered", s2.info.PeerID)
	}
	s2SessionID.Store(s2ID)

	// Record the s2-only counter before the blocked-write phase.
	rekeysBeforeBlock := s2Rekeys.Load()

	// Start a client rekey, derive the next data generation, and buffer its
	// first frame before the server promotes the key. The old-generation
	// sentinel read below proves the next-generation frame was processed into
	// the server's early buffer while pending.
	rekeyStream, rekeyTLS, rekeyReader := raw.startRekey(t, "udp")
	t.Cleanup(rekeyStream.Close)
	nextKeys := raw.nextGenerationKeys(t, rekeyTLS)
	oldSentinelFrame, err := raw.channel.Seal(ipv4Packet(raw.clientIP, raw.gatewayIP, []byte("early-buffered-s1")))
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.channel.Promote(1, nextKeys, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	earlyFrame, err := raw.channel.Seal(ipv4Packet(raw.clientIP, raw.gatewayIP, []byte("stall-s1")))
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.raw.WritePacket(t.Context(), earlyFrame); err != nil {
		t.Fatal(err)
	}
	if err := raw.raw.WritePacket(t.Context(), oldSentinelFrame); err != nil {
		t.Fatal(err)
	}
	readCtx, cancelRead := context.WithTimeout(t.Context(), 3*time.Second)
	buf := make([]byte, 2048)
	n, err := serverApp.ReadPacket(readCtx, buf)
	cancelRead()
	if err != nil || n < 20 || string(buf[20:n]) != "early-buffered-s1" {
		t.Fatalf("old-generation sentinel after early frame = %d %v", n, err)
	}

	// Complete the rekey key-method exchange. Promotion then publishes and
	// opens the buffered "stall-s1" early frame, which blocks in WritePacket.
	writeRawKeyMethodRequest(t, rekeyTLS, "udp", "s1", "pw")
	readRawKeyMethodReply(t, rekeyReader)
	drainCtx, cancelDrain := context.WithTimeout(t.Context(), 3*time.Second)
	if err := rekeyStream.Drain(drainCtx); err != nil {
		cancelDrain()
		t.Fatalf("client rekey stream drain: %v", err)
	}
	cancelDrain()

	select {
	case <-gated.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("promoted early s1 frame did not enter gated WritePacket")
	}

	// Record the counter once the blocked phase has begun; only a promotion
	// strictly after this point proves s2 maintenance remained independent.
	rekeysAtBlockStart := s2Rekeys.Load()
	if rekeysAtBlockStart < rekeysBeforeBlock {
		t.Fatalf("s2 rekey counter regressed: before=%d at-block=%d", rekeysBeforeBlock, rekeysAtBlockStart)
	}
	waitForTestCondition(t, 3*time.Second, "s2 independent rekey during s1 blocked promoted-frame write", func() bool {
		return s2Rekeys.Load() > rekeysAtBlockStart
	})

	// Stop s1's transport so no further traffic arrives. Its supervisor must
	// still fire ErrPeerTimeout, cancel the blocked promoted-frame write, and
	// release the shared tunnel writer for s2.
	closeRaw()
	select {
	case exit := <-exits:
		if exit.UserID != "user:s1" || !errors.Is(exit.Err, ErrPeerTimeout) {
			t.Fatalf("s1 exit = %+v, want user:s1 ErrPeerTimeout", exit)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("s1 supervisor did not expire dead peer while promoted-frame WritePacket was blocked")
	}
	select {
	case <-gated.cancelObserved:
	default:
		t.Fatal("blocked promoted-frame write did not observe session cancellation")
	}

	// Control-channel maintenance completed while the shared tunnel write was
	// blocked; payload forwarding succeeds once that write is available again.
	checkBidirectional(t, s2, serverApp, "s2-after-s1-timeout")
	running.stop(t, context.Canceled)
	s2.stop()
	if gated.closes.Load() != 0 {
		t.Fatal("server closed borrowed tunnel")
	}
}
