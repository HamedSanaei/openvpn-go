//go:build linux

package interop_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	openserver "github.com/hamedsanaei/openvpn-go/server"
)

type floatRelayEndpoint struct {
	conn     *net.UDPConn
	addr     *net.UDPAddr
	received atomic.Uint64
}

type floatRelay struct {
	ctx        context.Context
	cancel     context.CancelFunc
	clientConn *net.UDPConn
	serverAddr *net.UDPAddr

	mu        sync.Mutex
	writeMu   sync.Mutex
	current   *floatRelayEndpoint
	endpoints []*floatRelayEndpoint

	clientMu   sync.RWMutex
	clientAddr *net.UDPAddr

	wg        sync.WaitGroup
	closeOnce sync.Once
}

func newFloatRelay(t *testing.T, serverAddr *net.UDPAddr) *floatRelay {
	t.Helper()
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	relay := &floatRelay{
		ctx: ctx, cancel: cancel, clientConn: clientConn, serverAddr: serverAddr,
	}
	initial, err := relay.bindEndpoint(net.IPv4(127, 0, 0, 1))
	if err != nil {
		cancel()
		_ = clientConn.Close()
		t.Fatal(err)
	}
	relay.current = initial
	relay.endpoints = append(relay.endpoints, initial)
	relay.wg.Add(1)
	go relay.forwardClientToServer()
	t.Cleanup(relay.close)
	return relay
}

func (r *floatRelay) bindEndpoint(ip net.IP) (*floatRelayEndpoint, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 0})
	if err != nil {
		return nil, err
	}
	ep := &floatRelayEndpoint{
		conn: conn,
		addr: &net.UDPAddr{IP: append(net.IP(nil), ip.To4()...), Port: conn.LocalAddr().(*net.UDPAddr).Port},
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		buffer := make([]byte, 65536)
		for {
			n, _, err := conn.ReadFromUDP(buffer)
			if err != nil {
				if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			if n <= 0 {
				continue
			}
			ep.received.Add(1)
			r.clientMu.RLock()
			client := r.clientAddr
			r.clientMu.RUnlock()
			if client != nil {
				_, _ = r.clientConn.WriteToUDP(buffer[:n], client)
			}
		}
	}()
	return ep, nil
}

func (r *floatRelay) forwardClientToServer() {
	defer r.wg.Done()
	buffer := make([]byte, 65536)
	for {
		n, client, err := r.clientConn.ReadFromUDP(buffer)
		if err != nil {
			if r.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n <= 0 {
			continue
		}
		cloned := &net.UDPAddr{IP: append(net.IP(nil), client.IP...), Port: client.Port, Zone: client.Zone}
		r.clientMu.Lock()
		r.clientAddr = cloned
		r.clientMu.Unlock()
		r.writeMu.Lock()
		r.mu.Lock()
		ep := r.current
		r.mu.Unlock()
		if ep != nil {
			_, _ = ep.conn.WriteToUDP(buffer[:n], r.serverAddr)
		}
		r.writeMu.Unlock()
	}
}

func (r *floatRelay) clientPort() uint16 {
	return uint16(r.clientConn.LocalAddr().(*net.UDPAddr).Port)
}

func (r *floatRelay) initialEndpoint() *floatRelayEndpoint {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.endpoints[0]
}

func (r *floatRelay) switchEndpoint(ip net.IP) (*floatRelayEndpoint, error) {
	ep, err := r.bindEndpoint(ip)
	if err != nil {
		return nil, err
	}
	r.writeMu.Lock()
	r.mu.Lock()
	r.current = ep
	r.endpoints = append(r.endpoints, ep)
	r.mu.Unlock()
	r.writeMu.Unlock()
	return ep, nil
}

func (r *floatRelay) close() {
	r.closeOnce.Do(func() {
		r.cancel()
		_ = r.clientConn.Close()
		r.mu.Lock()
		endpoints := append([]*floatRelayEndpoint(nil), r.endpoints...)
		r.mu.Unlock()
		for _, ep := range endpoints {
			_ = ep.conn.Close()
		}
		r.wg.Wait()
	})
}

func waitInteropFloatStats(t *testing.T, server *openserver.Server, description string, predicate func(openserver.ServerStats) bool) openserver.ServerStats {
	t.Helper()
	var stats openserver.ServerStats
	deadline := time.Now().Add(8 * time.Second)
	for {
		stats = server.Stats()
		if predicate(stats) {
			return stats
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s; stats=%+v sessions=%+v", description, stats, server.Sessions())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func assertInteropFloatLogOneConnection(t *testing.T, proc *nativeClientProcess, stage string) {
	t.Helper()
	raw, err := os.ReadFile(proc.logPath)
	if err != nil {
		t.Fatal(err)
	}
	if count := bytes.Count(raw, []byte("Initialization Sequence Completed")); count != 1 {
		t.Fatalf("%s: Initialization Sequence Completed count = %d, want 1:\n%s", stage, count, raw)
	}
	if bytes.Contains(raw, []byte("SIGUSR1")) || bytes.Contains(raw, []byte("Restart pause")) {
		t.Fatalf("%s: client reconnected/restarted instead of floating:\n%s", stage, raw)
	}
}

func TestNativeServerOpenVPNUDPFloat(t *testing.T) {
	peer := interopPeer(t)
	version := os.Getenv("OPENVPN_INTEROP_VERSION")
	if version == "" {
		version = "2.6.23"
	}
	t.Logf("reference client %s", version)
	pki := testkit.NewPKI(t)
	staticKey, serverV2, clientV2 := generateInteropControlKeys(t, peer)

	type controlCase struct {
		name       string
		mode       string
		serverCtrl openserver.ControlProtection
		clientCtrl []byte
	}
	cases := []controlCase{
		{name: "plain_forced_cookie", mode: "plain", serverCtrl: openserver.ControlProtection{}},
		{name: "tls_crypt_forced_cookie", mode: "tls-crypt", serverCtrl: openserver.ControlProtection{
			Mode: openserver.ControlTLSCrypt, Key: staticKey,
		}, clientCtrl: staticKey},
		{name: "tls_crypt_v2_forced_cookie", mode: "tls-crypt-v2", serverCtrl: openserver.ControlProtection{
			Mode: openserver.ControlTLSCryptV2, Key: serverV2,
		}, clientCtrl: clientV2},
	}

	for index, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			finalSnapshots := make(chan openserver.SessionSnapshot, 4)
			var authCalls atomic.Int32
			cfg := nativeServerConfig(t, pki)
			cfg.AllowUDPFloat = true
			cfg.AuthMode = openserver.CertificateAndPassword
			cfg.Authenticate = func(ctx context.Context, request openserver.AuthRequest) (string, error) {
				if err := ctx.Err(); err != nil {
					return "", err
				}
				if request.Username != "float-user" || string(request.Password) != "float-secret" {
					return "", errors.New("denied")
				}
				authCalls.Add(1)
				return "acct:float-user", nil
			}
			cfg.Control = tc.serverCtrl
			cfg.CookiePolicy = openserver.CookieForced
			cfg.PingInterval = 2 * time.Second
			cfg.PingTimeout = 10 * time.Second
			cfg.RekeyInterval = 5 * time.Second
			cfg.MaxSessions = 1
			cfg.OnSessionClosed = func(snapshot openserver.SessionSnapshot) {
				finalSnapshots <- snapshot
			}
			server, serverPort, serverApp := startNativeTestServerFull(t, "udp", cfg)
			relay := newFloatRelay(t, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)})
			initialEndpoint := relay.initialEndpoint()

			dir := t.TempDir()
			creds := filepath.Join(dir, "float-creds.txt")
			if err := os.WriteFile(creds, []byte("float-user\nfloat-secret\n"), 0600); err != nil {
				t.Fatal(err)
			}
			device := fmt.Sprintf("tunflt%02d", index)
			profile := nativeProtectedProfile(pki, pki.Client, "udp", relay.clientPort(), device,
				tc.mode, staticKey, tc.clientCtrl,
				"auth-user-pass "+creds+"\nauth-nocache\nreneg-sec 3600")
			proc := launchNativeClientProcess(t, peer, profile, device,
				"--connect-retry-max", "1", "--connect-retry", "1", "1")
			initialLog := waitNativeConnected(t, proc, 10*time.Second)
			push := parseNativePushReply(t, initialLog)
			if !push.hasPeer || !push.ip4.IsValid() || !push.gw4.IsValid() {
				t.Fatalf("incomplete PUSH_REPLY for float: %+v", push)
			}
			configureLinkFromPush(t, device, push)

			initial := waitNativeSessionSnapshot(t, server, "initial official float session", func(snapshot openserver.SessionSnapshot) bool {
				return snapshot.Online && snapshot.PeerID == push.peerID
			})
			if initial.ID == 0 || initial.UserID != "acct:float-user" ||
				initial.Network != "udp" || initial.IPv4 != push.ip4 ||
				initial.ConnectedAt.IsZero() {
				t.Fatalf("initial float session snapshot = %+v", initial)
			}
			if authCalls.Load() != 1 {
				t.Fatalf("initial authentication calls = %d, want 1", authCalls.Load())
			}

			const (
				tagBefore         = "float-before"
				tagAfterPayload   = "float-after-payload"
				tagAfterKeepalive = "float-after-keepalive"
				tagAfterRekey     = "float-after-rekey"
			)
			rxPackets := uint64(0)
			txPackets := uint64(0)
			rxBytes := uint64(0)
			txBytes := uint64(0)
			checkPayload := func(tag, description string) openserver.SessionSnapshot {
				t.Helper()
				checkBoundUDP4(t, device, push.ip4, push.gw4, serverApp, tag)
				rxPackets++
				txPackets++
				rxBytes += uint64(28 + len(tag))
				txBytes += uint64(28 + len("ok4:"+tag))
				return waitNativeSessionSnapshot(t, server, description, func(snapshot openserver.SessionSnapshot) bool {
					return snapshot.ID == initial.ID && snapshot.Online &&
						snapshot.RXPackets == rxPackets && snapshot.RXBytes == rxBytes &&
						snapshot.TXPackets == txPackets && snapshot.TXBytes == txBytes
				})
			}

			before := checkPayload(tagBefore, "before float payload accounting")
			if stats := server.Stats(); stats.UDPFloatMigrations != 0 {
				t.Fatalf("initial server stats = %+v", stats)
			}
			assertStable := func(stage string, live openserver.SessionSnapshot, wantAuth int32) {
				t.Helper()
				sessions := server.Sessions()
				if len(sessions) != 1 || sessions[0].ID != initial.ID ||
					!live.Online || !sameNativeFloatIdentity(initial, live) ||
					live.InvalidPayloadDrops != 0 || live.AuthenticationDrops != 0 ||
					live.ForwardingWriteDrops != 0 {
					t.Fatalf("%s: identity/accounting changed: initial=%+v live=%+v sessions=%+v",
						stage, initial, live, sessions)
				}
				// Migrations must not add auth callbacks; the later in-session
				// rekey legitimately revalidates credentials once by server design.
				if authCalls.Load() != wantAuth {
					t.Fatalf("%s: authentication calls = %d, want %d", stage, authCalls.Load(), wantAuth)
				}
				select {
				case extra := <-finalSnapshots:
					t.Fatalf("%s: unexpected final callback: %+v", stage, extra)
				default:
				}
				assertInteropFloatLogOneConnection(t, proc, stage)
				select {
				case <-proc.exited:
					raw, _ := os.ReadFile(proc.logPath)
					t.Fatalf("%s: official client exited during float:\n%s", stage, raw)
				default:
				}
			}
			assertStable("before migration", before, 1)

			// Fresh payload migration: switch only the relay's server-facing
			// source port, then drive one inner IP packet. It must authenticate,
			// migrate, forward once, and return its response through the new
			// server-facing endpoint.
			endpointB, err := relay.switchEndpoint(net.IPv4(127, 0, 0, 1))
			if err != nil {
				t.Fatalf("switch relay source port: %v", err)
			}
			afterPayload := checkPayload(tagAfterPayload, "fresh payload floater accounting")
			stats := waitInteropFloatStats(t, server, "fresh payload migration", func(stats openserver.ServerStats) bool {
				return stats.UDPFloatMigrations == 1
			})
			if stats.UDPFloatChecks < 1 {
				t.Fatalf("fresh payload float stats = %+v", stats)
			}
			if endpointB.received.Load() == 0 {
				t.Fatal("server never addressed the new relay source-port endpoint")
			}
			if endpointB.addr.String() == initialEndpoint.addr.String() {
				t.Fatalf("relay endpoint did not change: %v", endpointB.addr)
			}
			assertStable("fresh payload migration", afterPayload, 1)

			// Keepalive migration: switch to a different server-facing source
			// address and port, do not send tunnel payload, and wait for the
			// stock client's own DATA_V2 keepalive to authorize migration. RX/TX
			// payload accounting must remain unchanged.
			endpointC, err := relay.switchEndpoint(net.IPv4(127, 0, 0, 2))
			if err != nil {
				t.Fatalf("switch relay source address: %v", err)
			}
			keepaliveStats := waitInteropFloatStats(t, server, "client keepalive migration", func(stats openserver.ServerStats) bool {
				return stats.UDPFloatMigrations == 2
			})
			if keepaliveStats.UDPFloatChecks < 2 {
				t.Fatalf("keepalive float stats = %+v", keepaliveStats)
			}
			if endpointC.received.Load() == 0 {
				// Give the server's next ping/reply a moment to reach the new
				// source-address endpoint and prove it is owned by the session.
				deadline := time.Now().Add(5 * time.Second)
				for endpointC.received.Load() == 0 && time.Now().Before(deadline) {
					time.Sleep(20 * time.Millisecond)
				}
				if endpointC.received.Load() == 0 {
					t.Fatal("server never addressed the new relay source-address endpoint")
				}
			}
			keepaliveLive := waitNativeSessionSnapshot(t, server, "keepalive migration does not bill payload", func(snapshot openserver.SessionSnapshot) bool {
				return snapshot.ID == initial.ID && snapshot.RXPackets == rxPackets &&
					snapshot.RXBytes == rxBytes && snapshot.TXPackets == txPackets &&
					snapshot.TXBytes == txBytes
			})
			assertStable("keepalive migration", keepaliveLive, 1)
			afterKeepalive := checkPayload(tagAfterKeepalive, "after keepalive payload accounting")
			assertStable("after keepalive payload", afterKeepalive, 1)

			// Later server-initiated in-session rekey must complete on the floated
			// endpoint without reconnecting or resetting identity/accounting.
			rekeyDeadline := time.Now().Add(12 * time.Second)
			rekeyed := false
			for time.Now().Before(rekeyDeadline) {
				raw, err := os.ReadFile(proc.logPath)
				if err != nil {
					t.Fatal(err)
				}
				dataKeyPromotions := max(
					bytes.Count(raw, []byte("Data Channel: cipher")),
					min(bytes.Count(raw, []byte("Outgoing Data Channel:")), bytes.Count(raw, []byte("Incoming Data Channel:"))),
				)
				if dataKeyPromotions >= 2 {
					if count := bytes.Count(raw, []byte("Initialization Sequence Completed")); count != 1 {
						t.Fatalf("rekey reconnected instead of soft-resetting (Initialization Sequence Completed=%d):\n%s", count, raw)
					}
					if bytes.Contains(raw, []byte("SIGUSR1")) || bytes.Contains(raw, []byte("Restart pause")) {
						t.Fatalf("rekey restarted client instead of in-session promotion:\n%s", raw)
					}
					rekeyed = true
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !rekeyed {
				raw, _ := os.ReadFile(proc.logPath)
				t.Fatalf("official client did not complete in-session rekey after migration:\n%s", raw)
			}
			afterRekey := checkPayload(tagAfterRekey, "after rekey payload accounting")
			assertStable("later rekey on floated endpoint", afterRekey, 2)
			finalStats := server.Stats()
			if finalStats.UDPFloatMigrations != 2 {
				t.Fatalf("unexpected extra migration across rekey: %+v", finalStats)
			}
			if endpointC.received.Load() == 0 {
				t.Fatal("post-rekey traffic did not use floated source-address endpoint")
			}

			// Final cleanup: stop the stock peer, disconnect the single session,
			// and require exactly-once final accounting at cumulative counters.
			proc.stop(t)
			if !server.DisconnectSession(initial.ID) || server.DisconnectSession(initial.ID) {
				t.Fatal("final DisconnectSession acceptance was not exactly once")
			}
			final := waitNativeFinalSnapshot(t, finalSnapshots, initial.ID)
			if final.Online || final.EndedAt.IsZero() || final.TerminalReason == "" ||
				!sameNativeFloatIdentity(initial, final) ||
				final.RXPackets != afterRekey.RXPackets || final.RXBytes != afterRekey.RXBytes ||
				final.TXPackets != afterRekey.TXPackets || final.TXBytes != afterRekey.TXBytes ||
				final.ForwardingWriteDrops < afterRekey.ForwardingWriteDrops ||
				final.AuthenticationDrops < afterRekey.AuthenticationDrops ||
				final.InvalidPayloadDrops < afterRekey.InvalidPayloadDrops ||
				final.SourceOwnershipDrops < afterRekey.SourceOwnershipDrops {
				t.Fatalf("official float final snapshot = %+v (live=%+v)", final, afterRekey)
			}
			select {
			case extra := <-finalSnapshots:
				t.Fatalf("duplicate official float final snapshot: %+v", extra)
			default:
			}
			waitNativeSessions(t, server, "all official float sessions removed", func(sessions []openserver.SessionSnapshot) bool {
				return len(sessions) == 0
			})
			if authCalls.Load() != 2 {
				t.Fatalf("authentication calls across initial/rekey/cleanup = %d, want 2", authCalls.Load())
			}
		})
	}
}

func sameNativeFloatIdentity(a, b openserver.SessionSnapshot) bool {
	return a.ID == b.ID && a.UserID == b.UserID && a.PeerID == b.PeerID &&
		a.IPv4 == b.IPv4 && a.IPv6 == b.IPv6 && a.ConnectedAt.Equal(b.ConnectedAt)
}
