package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func generateStaticKeyV1(t *testing.T) []byte {
	t.Helper()
	raw := make([]byte, 256)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	encoded := hex.EncodeToString(raw)
	for i := 0; i < len(encoded); i += 32 {
		buf.WriteString(encoded[i : i+32])
		buf.WriteByte('\n')
	}
	buf.WriteString("-----END OpenVPN Static key V1-----\n")
	return buf.Bytes()
}

func TestControlProtectionModesAndForcedCookiesEndToEnd(t *testing.T) {
	pki := testPKI(t)
	staticKey := generateStaticKeyV1(t)
	serverV2, clientV2, err := control.GenerateTLSCryptV2Keys([]byte("a05-meta"))
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		serverCtrl ControlProtection
		clientCtrl client.ControlProtection
		cookie     CookiePolicy
	}{
		{
			name:   "plain_forced_cookie",
			cookie: CookieForced,
		},
		{
			name:       "tls_auth_sha256",
			serverCtrl: ControlProtection{Mode: ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: KeyDirection0},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: client.KeyDirection1},
			cookie:     CookieAuto,
		},
		{
			name:       "tls_auth_forced_cookie",
			serverCtrl: ControlProtection{Mode: ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: KeyDirection0},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: client.KeyDirection1},
			cookie:     CookieForced,
		},
		{
			name:       "tls_crypt",
			serverCtrl: ControlProtection{Mode: ControlTLSCrypt, Key: staticKey},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSCrypt, Key: staticKey},
			cookie:     CookieAuto,
		},
		{
			name:       "tls_crypt_forced_cookie",
			serverCtrl: ControlProtection{Mode: ControlTLSCrypt, Key: staticKey},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSCrypt, Key: staticKey},
			cookie:     CookieForced,
		},
		{
			name:       "tls_crypt_v2_noncookie",
			serverCtrl: ControlProtection{Mode: ControlTLSCryptV2, Key: serverV2},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSCryptV2, Key: clientV2},
			cookie:     CookieDisabled,
		},
		{
			name:       "tls_crypt_v2_forced_cookie",
			serverCtrl: ControlProtection{Mode: ControlTLSCryptV2, Key: serverV2},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSCryptV2, Key: clientV2},
			cookie:     CookieForced,
		},
	}

	for _, network := range []string{"tcp", "udp"} {
		for _, tc := range cases {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				cfg := testServerConfig(t, pki)
				cfg.Control = tc.serverCtrl
				cfg.CookiePolicy = tc.cookie
				srv, port, device, serverApp := startTestServer(t, network, cfg)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- srv.Start(ctx, device) }()

				clientCfg := testClientConfig(pki, network, port)
				clientCfg.Control = tc.clientCtrl
				stopClient := connectAndCheckPayload(t, clientCfg, serverApp)
				if network == "udp" && tc.cookie == CookieForced && srv.statelessCookiesSent.Load() == 0 {
					t.Fatal("CookieForced did not issue a stateless UDP cookie")
				}
				cancel()
				if err := <-done; !errors.Is(err, context.Canceled) {
					t.Fatalf("server shutdown = %v", err)
				}
				stopClient()
			})
		}
	}
}

func TestProtectedModesRejectWrongKeyBeforeTLSAndCallback(t *testing.T) {
	pki := testPKI(t)
	goodStatic := generateStaticKeyV1(t)
	badStatic := generateStaticKeyV1(t)
	goodServerV2, _, err := control.GenerateTLSCryptV2Keys(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, badClientV2, err := control.GenerateTLSCryptV2Keys(nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		serverCtrl ControlProtection
		clientCtrl client.ControlProtection
	}{
		{
			"tls_auth_wrong_key",
			ControlProtection{Mode: ControlTLSAuth, Key: goodStatic, Digest: "SHA256", Direction: KeyDirection0},
			client.ControlProtection{Mode: client.ControlTLSAuth, Key: badStatic, Digest: "SHA256", Direction: client.KeyDirection1},
		},
		{
			"tls_crypt_wrong_key",
			ControlProtection{Mode: ControlTLSCrypt, Key: goodStatic},
			client.ControlProtection{Mode: client.ControlTLSCrypt, Key: badStatic},
		},
		{
			"tls_crypt_v2_wrong_key",
			ControlProtection{Mode: ControlTLSCryptV2, Key: goodServerV2},
			client.ControlProtection{Mode: client.ControlTLSCryptV2, Key: badClientV2},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.Control = tc.serverCtrl
			cfg.CookiePolicy = CookieForced
			var authCalls atomic.Int32
			cfg.Authenticate = func(context.Context, AuthRequest) (string, error) {
				authCalls.Add(1)
				return "user", nil
			}
			srv, port, device, _ := startTestServer(t, "udp", cfg)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			badCfg := testClientConfig(pki, "udp", port)
			badCfg.Control = tc.clientCtrl
			badCfg.HandshakeTimeout = 250 * time.Millisecond
			bad, err := client.New(badCfg)
			if err != nil {
				t.Fatal(err)
			}
			err = bad.Connect(t.Context())
			_ = bad.Close()
			if err == nil {
				t.Fatal("client with wrong control key connected")
			}
			if authCalls.Load() != 0 {
				t.Fatalf("authenticator invoked %d times for wrong outer control key", authCalls.Load())
			}
			if srv.statelessCookiesSent.Load() != 0 {
				t.Fatalf("sent %d cookies for unauthenticated control packets", srv.statelessCookiesSent.Load())
			}
			pending, peakPending, _, _, _ := srv.admission.stats()
			if pending != 0 || peakPending != 0 {
				t.Fatalf("wrong control key allocated pending state: pending=%d peak=%d", pending, peakPending)
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
		})
	}
}

func TestUDPPreAuthFloodIsBoundedAndLegitimateClientRetainsService(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.CookiePolicy = CookieForced
	cfg.MaxPending = 4
	cfg.MaxSessions = 4
	cfg.MaxAdmissionsPerSec = 500
	cfg.AdmissionBurst = 100

	srv, port, device, serverApp := startTestServer(t, "udp", cfg)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- srv.Start(ctx, device) }()

	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
	attacker, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()

	// Flood 200 spoofed initial resets and 100 forged cookie ACK packets.
	for i := range 200 {
		sid := wire.SessionID{1, byte(i >> 8), byte(i), 0xaa, 0xbb, 0xcc, 0xdd, 0xee}
		_, _ = attacker.WriteTo(plainClientResetFrame(t, sid), serverAddr)
	}
	for i := range 100 {
		forged := wire.ControlPacket{
			Header:    wire.Header{Opcode: wire.ACK, KeyID: 0},
			Sender:    wire.SessionID{2, byte(i), 3, 4, 5, 6, 7, 8},
			ACKs:      [wire.MaxACKs]uint32{0},
			ACKCount:  1,
			ACKTarget: wire.SessionID{9, 9, 9, 9, 9, 9, 9, byte(i)},
		}
		prefix, _ := forged.AppendPrefix(nil)
		body, _ := forged.AppendBody(nil)
		_, _ = attacker.WriteTo(append(prefix, body...), serverAddr)
	}

	// No unauthenticated flood packet should create active or pending state.
	time.Sleep(50 * time.Millisecond)
	pending, peakPending, trackedIPs, _, _ := srv.admission.stats()
	if pending != 0 || peakPending != 0 || srv.activeSessionCount() != 0 {
		t.Fatalf("flood created state: pending=%d peak=%d active=%d", pending, peakPending, srv.activeSessionCount())
	}
	if trackedIPs > maxTrackedAdmissionIPs {
		t.Fatalf("tracked IPs exceeded bound: %d", trackedIPs)
	}

	// Legitimate client must still connect and forward traffic cleanly.
	clientCfg := testClientConfig(pki, "udp", port)
	c, err := client.New(clientCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(t.Context()); err != nil {
		_ = c.Close()
		t.Fatalf("legitimate client failed after flood: %v", err)
	}
	info, _ := c.ControlInfo()
	clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	runCtx, runCancel := context.WithCancel(t.Context())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = c.Run(runCtx, clientDevice)
	}()
	if err := clientApp.WritePacket(t.Context(), ipv4Packet(info.Tunnel.IPv4.Addr().String(), "10.49.0.1", []byte("legit-ok"))); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	rCtx, rCancel := context.WithTimeout(t.Context(), 2*time.Second)
	n, err := serverApp.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || string(buf[20:n]) != "legit-ok" {
		t.Fatalf("legitimate payload = %d %v", n, err)
	}

	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("server shutdown = %v", err)
	}
	runCancel()
	_ = c.Close()
	<-runDone
	_ = clientDevice.Close()
	_ = clientApp.Close()
}

type trackingListener struct {
	net.Listener
	accepted atomic.Int32
	notify   chan struct{}
}

func (l *trackingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
		select {
		case l.notify <- struct{}{}:
		default:
		}
	}
	return conn, err
}

func TestTCPPreAuthFloodBoundsPendingAndReleasesReservations(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.MaxPending = 3
	cfg.MaxSessions = 4
	cfg.HandshakeTimeout = 250 * time.Millisecond
	cfg.MaxAdmissionsPerSec = 500
	cfg.AdmissionBurst = 100

	base, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tracked := &trackingListener{Listener: base, notify: make(chan struct{}, 32)}
	srv, err := NewTCP(cfg, tracked)
	if err != nil {
		_ = base.Close()
		t.Fatal(err)
	}
	deviceRaw, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = serverApp.Close()
	})
	device := &countedTunnel{PacketConn: deviceRaw}
	candidateErrs := make(chan error, 16)
	srv.candidateDone = func(err error) { candidateErrs <- err }
	running := startAuthTestServer(t, srv, device)
	port := uint16(base.Addr().(*net.TCPAddr).Port)
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))

	dialStalled := func(count int) []net.Conn {
		t.Helper()
		var conns []net.Conn
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range count {
			wg.Go(func() {
				conn, dialErr := net.Dial("tcp4", addr)
				if dialErr != nil {
					return
				}
				// Partial TCP frame stalls handshake before reset.
				_, _ = conn.Write([]byte{0, 40, 1})
				mu.Lock()
				conns = append(conns, conn)
				mu.Unlock()
			})
		}
		wg.Wait()
		return conns
	}
	waitAccepted := func(target int32) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for tracked.accepted.Load() < target {
			select {
			case <-tracked.notify:
			case <-deadline:
				t.Fatalf("listener accepted %d/%d stalled connections", tracked.accepted.Load(), target)
			}
		}
	}

	// Phase 1: fill all MaxPending slots deterministically.
	initial := dialStalled(cfg.MaxPending)
	t.Cleanup(func() {
		for _, c := range initial {
			_ = c.Close()
		}
	})
	waitAccepted(int32(cfg.MaxPending))
	satDeadline := time.Now().Add(2 * time.Second)
	for {
		pending, _, _, _, _ := srv.admission.stats()
		if pending == cfg.MaxPending {
			break
		}
		if time.Now().After(satDeadline) {
			t.Fatalf("pending did not reach MaxPending=%d (got %d)", cfg.MaxPending, pending)
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Phase 2: send 9 additional stalled connections while all 3 pending slots
	// are held; wait until every connection has passed Accept() and been
	// accounted for (either rejected by pendingFull or accepted as candidate).
	const extraCount = 9
	extra := dialStalled(extraCount)
	t.Cleanup(func() {
		for _, c := range extra {
			_ = c.Close()
		}
	})
	waitAccepted(int32(cfg.MaxPending + extraCount))

	// Wait until all accepted candidates complete (every accepted connection
	// either incremented pendingFull on rejection or completed candidateDone).
	totalAccepted := cfg.MaxPending + extraCount
	completedCandidates := 0
	releaseDeadline := time.After(3 * time.Second)
	for {
		_, _, _, _, pendingFull := srv.admission.stats()
		if completedCandidates+int(pendingFull) >= totalAccepted {
			break
		}
		select {
		case <-candidateErrs:
			completedCandidates++
		case <-releaseDeadline:
			pending, peak, _, _, full := srv.admission.stats()
			t.Fatalf("unaccounted TCP candidates: completed=%d pendingFull=%d total=%d pending=%d peak=%d",
				completedCandidates, full, totalAccepted, pending, peak)
		}
	}
	for _, c := range initial {
		_ = c.Close()
	}
	for _, c := range extra {
		_ = c.Close()
	}

	pending, peakPending, _, _, pendingFull := srv.admission.stats()
	if peakPending != cfg.MaxPending {
		t.Fatalf("peakPending=%d, want %d", peakPending, cfg.MaxPending)
	}
	if pendingFull == 0 {
		t.Fatal("expected pendingFull saturation rejections > 0")
	}
	if pending != 0 {
		t.Fatalf("leaked pending reservations = %d", pending)
	}

	// Legitimate client connects and forwards cleanly after flood releases.
	c, err := client.New(testClientConfig(pki, "tcp", port))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(t.Context()); err != nil {
		_ = c.Close()
		t.Fatalf("legitimate client after TCP flood: %v", err)
	}
	info, _ := c.ControlInfo()
	clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	runCtx, runCancel := context.WithCancel(t.Context())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = c.Run(runCtx, clientDevice)
	}()
	if err := clientApp.WritePacket(t.Context(), ipv4Packet(info.Tunnel.IPv4.Addr().String(), "10.49.0.1", []byte("tcp-ok"))); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	rCtx, rCancel := context.WithTimeout(t.Context(), 2*time.Second)
	n, err := serverApp.ReadPacket(rCtx, buf)
	rCancel()
	if err != nil || n < 20 || string(buf[20:n]) != "tcp-ok" {
		t.Fatalf("legitimate TCP payload = %d %v", n, err)
	}
	running.stop(t, context.Canceled)
	runCancel()
	select {
	case <-runDone:
	case <-time.After(5 * time.Second):
		t.Fatal("client Run did not finish")
	}
	_ = c.Close()
	_ = clientDevice.Close()
	_ = clientApp.Close()
	pending, _, _, _, _ = srv.admission.stats()
	if pending != 0 || srv.activeSessionCount() != 0 || srv.pool.InUse() != 0 || srv.peerIDs.InUse() != 0 {
		t.Fatalf("post-shutdown leaks: pending=%d active=%d pool=%d peerIDs=%d",
			pending, srv.activeSessionCount(), srv.pool.InUse(), srv.peerIDs.InUse())
	}
	if device.closes.Load() != 0 {
		t.Fatal("server closed borrowed tunnel")
	}
}

func TestUDPPreAuthPendingCapAndRelease(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.CookiePolicy = CookieDisabled
	cfg.MaxPending = 3
	cfg.MaxSessions = 4
	cfg.HandshakeTimeout = 200 * time.Millisecond
	cfg.MaxAdmissionsPerSec = 500
	cfg.AdmissionBurst = 100

	srv, port := authTestServer(t, "udp", cfg)
	deviceRaw, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = serverApp.Close()
	})
	device := &countedTunnel{PacketConn: deviceRaw}
	candidateErrs := make(chan error, 16)
	srv.candidateDone = func(err error) { candidateErrs <- err }
	running := startAuthTestServer(t, srv, device)
	serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}

	sendStalledUDP := func(baseID byte, count int) {
		t.Helper()
		for i := range count {
			s, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			sid := wire.SessionID{baseID, byte(i + 1), 3, 4, 5, 6, 7, 8}
			if _, err := s.WriteTo(plainClientResetFrame(t, sid), serverAddr); err != nil {
				t.Fatal(err)
			}
		}
	}

	sendStalledUDP(1, cfg.MaxPending)
	satDeadline := time.Now().Add(2 * time.Second)
	for {
		pending, _, _, _, _ := srv.admission.stats()
		if pending == cfg.MaxPending {
			break
		}
		if time.Now().After(satDeadline) {
			t.Fatalf("UDP pending did not reach %d (got %d)", cfg.MaxPending, pending)
		}
		time.Sleep(5 * time.Millisecond)
	}
	sendStalledUDP(2, 6)
	fullDeadline := time.Now().Add(2 * time.Second)
	for {
		_, _, _, _, pendingFull := srv.admission.stats()
		if pendingFull > 0 {
			break
		}
		if time.Now().After(fullDeadline) {
			t.Fatal("UDP pendingFull did not increment under saturation")
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Wait for all acquired pending candidates to expire and release.
	for range cfg.MaxPending {
		select {
		case <-candidateErrs:
		case <-time.After(3 * time.Second):
			t.Fatal("stalled UDP candidate did not release")
		}
	}
	pending, peakPending, _, _, pendingFull := srv.admission.stats()
	if peakPending > cfg.MaxPending || pending != 0 || pendingFull == 0 {
		t.Fatalf("UDP pending stats: pending=%d peak=%d full=%d", pending, peakPending, pendingFull)
	}

	stopGood := connectAndCheckPayload(t, testClientConfig(pki, "udp", port), serverApp)
	running.stop(t, context.Canceled)
	stopGood()
	pending, _, _, _, _ = srv.admission.stats()
	if pending != 0 || srv.activeSessionCount() != 0 || device.closes.Load() != 0 {
		t.Fatalf("post-shutdown UDP state: pending=%d active=%d tunnelCloses=%d",
			pending, srv.activeSessionCount(), device.closes.Load())
	}
}

func TestProtectedUDPPreAuthCryptoBudgetAndActiveSessionIsolation(t *testing.T) {
	pki := testPKI(t)
	staticKey := generateStaticKeyV1(t)
	serverV2, clientV2, err := control.GenerateTLSCryptV2Keys([]byte("budget-test"))
	if err != nil {
		t.Fatal(err)
	}
	goodStaticProt, err := control.NewProtection(control.TLSCrypt, control.Bidirectional, "", staticKey)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		serverCtrl ControlProtection
		clientCtrl client.ControlProtection
		makeFlood  func(i int) []byte
	}{
		{
			name:       "tls_auth_tampered_flood",
			serverCtrl: ControlProtection{Mode: ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: KeyDirection0},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: client.KeyDirection1},
			makeFlood: func(i int) []byte {
				pkt := make([]byte, 80)
				pkt[0] = byte(wire.ClientReset) << 3
				pkt[1] = byte(i + 1)
				return pkt
			},
		},
		{
			name:       "tls_crypt_valid_and_tampered_flood",
			serverCtrl: ControlProtection{Mode: ControlTLSCrypt, Key: staticKey},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSCrypt, Key: staticKey},
			makeFlood: func(i int) []byte {
				if i%2 == 0 {
					// Valid outer key flood attempting forced-cookie work amplification.
					sid := wire.SessionID{7, byte(i >> 8), byte(i), 1, 2, 3, 4, 5}
					raw, _ := control.SealStatelessServerReset(goodStaticProt, sid, sid, uint32(i+1), false)
					if len(raw) > 0 {
						raw[0] = byte(wire.ClientReset) << 3
						return raw
					}
				}
				pkt := make([]byte, 80)
				pkt[0] = byte(wire.ClientReset) << 3
				pkt[1] = byte(i + 1)
				return pkt
			},
		},
		{
			name:       "tls_crypt_v2_wrong_wrapped_key_flood",
			serverCtrl: ControlProtection{Mode: ControlTLSCryptV2, Key: serverV2},
			clientCtrl: client.ControlProtection{Mode: client.ControlTLSCryptV2, Key: clientV2},
			makeFlood: func(i int) []byte {
				// Plausible ClientV3 header carrying an attacker-wrapped v2 key.
				pkt := make([]byte, 128)
				pkt[0] = byte(wire.ClientV3) << 3
				pkt[1] = byte(i + 1)
				pkt[2] = 0x55
				return pkt
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.ClientIP = netip.Addr{}
			cfg.MaxSessions = 4
			cfg.DuplicatePolicy = DuplicateAllow
			cfg.Control = tc.serverCtrl
			cfg.CookiePolicy = CookieForced
			cfg.MaxAdmissionsPerSec = 40
			cfg.AdmissionBurst = 10
			var authCalls atomic.Int32
			cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
				authCalls.Add(1)
				return "user-ok", nil
			}
			srv, port := authTestServer(t, "udp", cfg)
			deviceRaw, serverApp := testkit.PacketPipe(16, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = deviceRaw.Close()
				_ = serverApp.Close()
			})
			running := startAuthTestServer(t, srv, deviceRaw)

			// Establish one active session before launching the pre-auth flood.
			activeCfg := testClientConfig(pki, "udp", port)
			activeCfg.Control = tc.clientCtrl
			active := startRunningClient(t, activeCfg)
			checkBidirectional(t, active, serverApp, "before-protected-flood")
			opensBefore := srv.preAuthOpens.Load()
			authBefore := authCalls.Load()
			_, _, trackedBefore, _, _ := srv.admission.stats()

			attacker, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer attacker.Close()
			serverAddr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)}
			const floodPackets = 200
			for i := range floodPackets {
				_, _ = attacker.WriteTo(tc.makeFlood(i), serverAddr)
			}
			// Wait briefly for the dispatcher to process burst datagrams.
			time.Sleep(40 * time.Millisecond)

			opensDuring := srv.preAuthOpens.Load() - opensBefore
			// Pre-auth crypto verification must be bounded well below the 200-packet flood.
			if opensDuring > uint64(cfg.AdmissionBurst)+20 {
				t.Fatalf("unbounded protected OpenInitial calls during flood: %d (burst=%d)", opensDuring, cfg.AdmissionBurst)
			}
			if authCalls.Load() != authBefore {
				t.Fatalf("flood invoked Authenticate %d times", authCalls.Load()-authBefore)
			}
			pending, _, trackedAfter, rateLimited, _ := srv.admission.stats()
			if pending != 0 {
				t.Fatalf("protected flood created pending state: %d", pending)
			}
			if rateLimited == 0 {
				t.Fatal("protected flood did not trigger pre-auth rate limiter")
			}
			if trackedAfter > trackedBefore+1 {
				t.Fatalf("unverified flood polluted verified IP table: before=%d after=%d", trackedBefore, trackedAfter)
			}

			// Existing established session must continue forwarding uninterrupted.
			checkBidirectional(t, active, serverApp, "during-protected-flood")

			// After token refill, a second legitimate protected client connects
			// cleanly through forced-cookie continuation.
			time.Sleep(150 * time.Millisecond)
			secondCfg := testClientConfig(pki, "udp", port)
			secondCfg.Control = tc.clientCtrl
			second := startRunningClient(t, secondCfg)
			checkBidirectional(t, second, serverApp, "after-protected-flood-refill")

			running.stop(t, context.Canceled)
			active.stop()
			second.stop()
		})
	}
}

func TestAdmissionLimiterBoundedIPTableAndRateLimit(t *testing.T) {
	limiter, err := newAdmissionLimiter(Config{
		MaxAdmissionsPerSec: 10,
		AdmissionBurst:      4,
		MaxPending:          4,
	}, 4)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ipA := &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 5000}
	allowed := 0
	for range 20 {
		if limiter.allowRate(ipA, now) {
			allowed++
		}
	}
	if allowed != 4 {
		t.Fatalf("burst allowed = %d, want 4", allowed)
	}

	// Simulate 3,000 distinct spoofed source IPs -> table must remain capped.
	for i := range 3000 {
		ip := &net.UDPAddr{
			IP:   net.IPv4(192, 0, byte(i>>8), byte(i)),
			Port: 1234,
		}
		limiter.allowRate(ip, now.Add(time.Duration(i)*time.Second))
	}
	_, _, trackedIPs, _, _ := limiter.stats()
	if trackedIPs != maxTrackedAdmissionIPs {
		t.Fatalf("trackedIPs = %d, want %d", trackedIPs, maxTrackedAdmissionIPs)
	}
}

func TestCookieEngineVerificationAndExpiry(t *testing.T) {
	engine, err := newCookieEngine()
	if err != nil {
		t.Fatal(err)
	}
	defer engine.clear()
	addr1 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001}
	addr2 := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10002}
	sid := wire.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
	t0 := time.Unix(1700000010, 0)
	cookie, bucket := engine.generate(addr1, sid, t0)

	if gotBucket, ok := engine.verify(addr1, sid, cookie, t0); !ok || gotBucket != bucket {
		t.Fatalf("same bucket verify = %d %t", gotBucket, ok)
	}
	if gotBucket, ok := engine.verify(addr1, sid, cookie, t0.Add(cookieBucketSeconds*time.Second)); !ok || gotBucket != bucket {
		t.Fatalf("previous bucket verify = %d %t", gotBucket, ok)
	}
	// Expired (2 buckets later).
	if _, ok := engine.verify(addr1, sid, cookie, t0.Add(2*cookieBucketSeconds*time.Second)); ok {
		t.Fatal("expired cookie accepted")
	}
	// Wrong remote port or client SID must fail.
	if _, ok := engine.verify(addr2, sid, cookie, t0); ok {
		t.Fatal("cookie verified for different remote address")
	}
	if _, ok := engine.verify(addr1, wire.SessionID{8, 7, 6, 5, 4, 3, 2, 1}, cookie, t0); ok {
		t.Fatal("cookie verified for different client session ID")
	}
}

func TestUDPDispatcherSurvivesTransientReadErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := newScriptedPacketConn()
	dispatcher := newUDPDispatcher(ctx, socket, transport.DefaultPacketSize)
	dispatcher.start()

	// Emit transient errors followed by a real terminal error.
	socket.reads <- packetConnResult{err: transientError{}}
	socket.reads <- packetConnResult{err: transientError{}}
	terminal := errors.New("permanent udp failure")
	socket.reads <- packetConnResult{err: terminal}

	select {
	case err := <-dispatcher.errs:
		if !errors.Is(err, terminal) {
			t.Fatalf("dispatcher error = %v, want %v", err, terminal)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dispatcher did not report terminal error after transient errors")
	}
	socket.Close()
	cancel()
	<-dispatcher.done
}
