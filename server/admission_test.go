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
	"strings"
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

var errCapturedInitialReset = errors.New("captured initial client reset")

type captureResetPacketConn struct {
	writes chan []byte
	closed chan struct{}
	once   sync.Once
}

func (c *captureResetPacketConn) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *captureResetPacketConn) WritePacket(_ context.Context, packet []byte) error {
	select {
	case c.writes <- bytes.Clone(packet):
	default:
	}
	return errCapturedInitialReset
}

func (c *captureResetPacketConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func captureProtectedClientReset(t *testing.T, pki testkit.PKI, ctrl client.ControlProtection, want wire.Opcode) []byte {
	t.Helper()
	conn := &captureResetPacketConn{writes: make(chan []byte, 1), closed: make(chan struct{})}
	cfg := testClientConfig(pki, "udp", 1194)
	cfg.Control = ctrl
	cfg.HandshakeTimeout = 2 * time.Second
	cfg.Dialer = testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
		return conn, nil
	})
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(t.Context()); err == nil {
		_ = c.Close()
		t.Fatal("capturing client unexpectedly connected")
	}
	_ = c.Close()
	select {
	case packet := <-conn.writes:
		header, err := wire.ParseHeader(packet)
		if err != nil {
			t.Fatalf("captured initial reset header: %v", err)
		}
		if header.KeyID != 0 || header.Opcode != want {
			t.Fatalf("captured initial header = %+v, want key 0 opcode %v", header, want)
		}
		return packet
	default:
		t.Fatal("client did not emit an initial reset")
		return nil
	}
}

func tamperProtectedInitial(packet []byte) []byte {
	out := bytes.Clone(packet)
	out[len(out)-3] ^= 0xff
	return out
}

type protectedAdmissionFixtures struct {
	pki              testkit.PKI
	tlsAuthServer    ControlProtection
	tlsAuthClient    client.ControlProtection
	tlsAuthReset     []byte
	tlsAuthTampered  []byte
	tlsCryptServer   ControlProtection
	tlsCryptClient   client.ControlProtection
	tlsCryptReset    []byte
	tlsCryptTampered []byte
	tlsCryptV2Server ControlProtection
	tlsCryptV2Client client.ControlProtection
	tlsCryptV2Reset  []byte
	tlsCryptV2Tamper []byte
	wrongV2ServerKey []byte
	wrongV2Client    client.ControlProtection
	wrongV2Reset     []byte
	malformedV2      []byte
}

func newProtectedAdmissionFixtures(t *testing.T) *protectedAdmissionFixtures {
	t.Helper()
	pki := testPKI(t)
	staticKey := generateStaticKeyV1(t)
	serverV2, clientV2, err := control.GenerateTLSCryptV2Keys([]byte("admission-valid"))
	if err != nil {
		t.Fatal(err)
	}
	wrongServerV2, wrongClientV2, err := control.GenerateTLSCryptV2Keys([]byte("admission-wrong"))
	if err != nil {
		t.Fatal(err)
	}
	f := &protectedAdmissionFixtures{
		pki:              pki,
		tlsAuthServer:    ControlProtection{Mode: ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: KeyDirection0},
		tlsAuthClient:    client.ControlProtection{Mode: client.ControlTLSAuth, Key: staticKey, Digest: "SHA256", Direction: client.KeyDirection1},
		tlsCryptServer:   ControlProtection{Mode: ControlTLSCrypt, Key: staticKey},
		tlsCryptClient:   client.ControlProtection{Mode: client.ControlTLSCrypt, Key: staticKey},
		tlsCryptV2Server: ControlProtection{Mode: ControlTLSCryptV2, Key: serverV2},
		tlsCryptV2Client: client.ControlProtection{Mode: client.ControlTLSCryptV2, Key: clientV2},
		wrongV2ServerKey: wrongServerV2,
		wrongV2Client:    client.ControlProtection{Mode: client.ControlTLSCryptV2, Key: wrongClientV2},
	}
	f.tlsAuthReset = captureProtectedClientReset(t, pki, f.tlsAuthClient, wire.ClientReset)
	f.tlsAuthTampered = tamperProtectedInitial(f.tlsAuthReset)
	f.tlsCryptReset = captureProtectedClientReset(t, pki, f.tlsCryptClient, wire.ClientReset)
	f.tlsCryptTampered = tamperProtectedInitial(f.tlsCryptReset)
	f.tlsCryptV2Reset = captureProtectedClientReset(t, pki, f.tlsCryptV2Client, wire.ClientV3)
	f.tlsCryptV2Tamper = tamperProtectedInitial(f.tlsCryptV2Reset)
	f.wrongV2Reset = captureProtectedClientReset(t, pki, f.wrongV2Client, wire.ClientV3)
	f.malformedV2 = make([]byte, 128)
	f.malformedV2[0] = byte(wire.ClientV3) << 3
	f.malformedV2[1] = 1
	f.malformedV2[2] = 0x55
	return f
}

func newTestServerProtection(t *testing.T, ctrl ControlProtection) control.ServerProtection {
	t.Helper()
	sp, err := control.NewServerProtection(
		control.Mode(ctrl.Mode), control.Direction(ctrl.Direction),
		strings.ToUpper(ctrl.Digest), ctrl.Key,
	)
	if err != nil {
		t.Fatal(err)
	}
	return sp
}

func verifyProtectedAdmissionFixtures(t *testing.T, f *protectedAdmissionFixtures) {
	t.Helper()
	const minFullWrappedV2 = wire.PrefixSize + 8 + 32 + 1 + 32 + 256 + 2
	if len(f.wrongV2Reset) < minFullWrappedV2 {
		t.Fatalf("wrong wrapped-key fixture is too short for unwrap: %d", len(f.wrongV2Reset))
	}

	authSP := newTestServerProtection(t, f.tlsAuthServer)
	defer authSP.Clear()
	if _, _, _, _, err := authSP.OpenInitial(bytes.Clone(f.tlsAuthReset)); err != nil {
		t.Fatalf("genuine tls-auth client reset rejected by OpenInitial: %v", err)
	}
	if _, _, _, _, err := authSP.OpenInitial(bytes.Clone(f.tlsAuthTampered)); err == nil {
		t.Fatal("tampered tls-auth fixture accepted")
	}

	cryptSP := newTestServerProtection(t, f.tlsCryptServer)
	defer cryptSP.Clear()
	if _, _, _, _, err := cryptSP.OpenInitial(bytes.Clone(f.tlsCryptReset)); err != nil {
		t.Fatalf("genuine tls-crypt client reset rejected by OpenInitial: %v", err)
	}
	if _, _, _, _, err := cryptSP.OpenInitial(bytes.Clone(f.tlsCryptTampered)); err == nil {
		t.Fatal("tampered tls-crypt client reset accepted")
	}

	v2SP := newTestServerProtection(t, f.tlsCryptV2Server)
	defer v2SP.Clear()
	if _, _, _, _, err := v2SP.OpenInitial(bytes.Clone(f.tlsCryptV2Reset)); err != nil {
		t.Fatalf("genuine tls-crypt-v2 client wrapped key rejected by OpenInitial: %v", err)
	}
	if _, _, _, _, err := v2SP.OpenInitial(bytes.Clone(f.tlsCryptV2Tamper)); err == nil {
		t.Fatal("tampered tls-crypt-v2 client wrapped key accepted")
	}
	if _, _, _, _, err := v2SP.OpenInitial(bytes.Clone(f.malformedV2)); err == nil {
		t.Fatal("malformed short tls-crypt-v2 packet accepted")
	}
	wrongSP := newTestServerProtection(t, ControlProtection{Mode: ControlTLSCryptV2, Key: f.wrongV2ServerKey})
	defer wrongSP.Clear()
	if _, _, _, _, err := wrongSP.OpenInitial(bytes.Clone(f.wrongV2Reset)); err != nil {
		t.Fatalf("structurally valid wrapped-key fixture rejected by its matching key: %v", err)
	}
	if _, _, _, _, err := v2SP.OpenInitial(bytes.Clone(f.wrongV2Reset)); err == nil {
		t.Fatal("wrapped-key fixture for an unrelated server key accepted")
	}
}

func TestProtectedUDPAdmissionFixtures(t *testing.T) {
	f := newProtectedAdmissionFixtures(t)
	verifyProtectedAdmissionFixtures(t, f)
}

type injectedDatagram struct {
	data  []byte
	from  net.Addr
	calls chan int64
}

type multiplexPacketConn struct {
	real        net.PacketConn
	realPackets chan packetConnResult
	inject      chan injectedDatagram
	closed      chan struct{}
	closeOnce   sync.Once
	realDone    chan struct{}

	readCalls        atomic.Int64
	lastInjectedCall atomic.Int64
	syntheticReads   atomic.Int64
	syntheticWrites  atomic.Int64
	syntheticReset   atomic.Int64
}

func newMultiplexPacketConn(real net.PacketConn) *multiplexPacketConn {
	c := &multiplexPacketConn{
		real: real, realPackets: make(chan packetConnResult, 32),
		inject: make(chan injectedDatagram), closed: make(chan struct{}), realDone: make(chan struct{}),
	}
	go func() {
		defer close(c.realDone)
		buffer := make([]byte, transport.MaxPacketSize+1)
		for {
			n, from, err := c.real.ReadFrom(buffer)
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				select {
				case c.realPackets <- packetConnResult{err: err}:
				case <-c.closed:
				}
				return
			}
			data := bytes.Clone(buffer[:n])
			select {
			case c.realPackets <- packetConnResult{data: data, from: from}:
			case <-c.closed:
				return
			}
		}
	}()
	return c
}

func (c *multiplexPacketConn) ReadFrom(dst []byte) (int, net.Addr, error) {
	call := c.readCalls.Add(1)
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	default:
	}
	select {
	case <-c.closed:
		return 0, nil, net.ErrClosed
	case result := <-c.realPackets:
		if result.err != nil {
			return 0, nil, result.err
		}
		return copy(dst, result.data), result.from, nil
	case req := <-c.inject:
		c.lastInjectedCall.Store(call)
		c.syntheticReads.Add(1)
		req.calls <- call
		return copy(dst, req.data), req.from, nil
	}
}

func (c *multiplexPacketConn) WriteTo(packet []byte, remote net.Addr) (int, error) {
	ip, ok := remoteIP(remote)
	if !ok || ip.IsLoopback() {
		return c.real.WriteTo(packet, remote)
	}
	c.syntheticWrites.Add(1)
	if len(packet) != 0 {
		if header, err := wire.ParseHeader(packet); err == nil && header.Opcode == wire.ServerReset {
			c.syntheticReset.Add(1)
		}
	}
	return len(packet), nil
}

func (c *multiplexPacketConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		close(c.closed)
		err = c.real.Close()
	})
	<-c.realDone
	return err
}

func (c *multiplexPacketConn) LocalAddr() net.Addr               { return c.real.LocalAddr() }
func (c *multiplexPacketConn) SetDeadline(t time.Time) error     { return c.real.SetDeadline(t) }
func (c *multiplexPacketConn) SetReadDeadline(t time.Time) error { return c.real.SetReadDeadline(t) }
func (c *multiplexPacketConn) SetWriteDeadline(t time.Time) error {
	return c.real.SetWriteDeadline(t)
}

func (c *multiplexPacketConn) injectPacket(ctx context.Context, packet []byte, remote net.Addr) error {
	req := injectedDatagram{data: bytes.Clone(packet), from: remote, calls: make(chan int64, 1)}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closed:
		return net.ErrClosed
	case c.inject <- req:
	}
	// ReadFrom acknowledges receipt before returning the accepted datagram.
	<-req.calls
	return nil
}

func (c *multiplexPacketConn) waitInjectedHandled(ctx context.Context) error {
	target := c.lastInjectedCall.Load()
	if target == 0 {
		return nil
	}
	for c.readCalls.Load() <= target {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-c.closed:
			return net.ErrClosed
		case <-time.After(time.Millisecond):
		}
	}
	return nil
}

func syntheticAdmissionRemote(index int) *net.UDPAddr {
	return &net.UDPAddr{
		IP:   net.IPv4(198, 18, byte(1+index/250), byte(1+index%250)),
		Port: 1194,
	}
}

func previewPreAuthTokens(limiter *admissionLimiter, now time.Time) float64 {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	bucket := limiter.preAuth
	if bucket.last.IsZero() {
		return limiter.globalBurst
	}
	tokens := bucket.tokens
	if dt := now.Sub(bucket.last).Seconds(); dt > 0 {
		tokens = min(limiter.globalBurst, tokens+dt*limiter.globalRate)
	}
	return tokens
}

func TestAdmissionLimiterPreAuthTokenBucketDeterministic(t *testing.T) {
	limiter, err := newAdmissionLimiter(Config{
		MaxAdmissionsPerSec: 10,
		AdmissionBurst:      4,
		MaxPending:          4,
	}, 4)
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Unix(1700000000, 0)
	allowed := 0
	for range 10 {
		if limiter.allowPreAuth(t0) {
			allowed++
		}
	}
	if allowed != 4 {
		t.Fatalf("burst allowed %d pre-auth opens, want 4", allowed)
	}
	if limiter.allowPreAuth(t0.Add(100*time.Millisecond)) != true {
		t.Fatal("pre-auth bucket did not refill one token after 100ms at 10/s")
	}
	if limiter.allowPreAuth(t0.Add(100 * time.Millisecond)) {
		t.Fatal("pre-auth bucket allowed beyond refilled token")
	}
	if limiter.allowPreAuth(t0.Add(150 * time.Millisecond)) {
		t.Fatal("pre-auth bucket allowed a half-refilled token")
	}
	if !limiter.allowPreAuth(t0.Add(200 * time.Millisecond)) {
		t.Fatal("pre-auth bucket did not refill a second token")
	}
	pending, _, tracked, rateLimited, _ := limiter.stats()
	if pending != 0 || tracked != 0 || rateLimited == 0 {
		t.Fatalf("pre-auth bucket stats: pending=%d tracked=%d rateLimited=%d", pending, tracked, rateLimited)
	}
}

func TestProtectedUDPPreAuthCryptoBudgetAndActiveSessionIsolation(t *testing.T) {
	f := newProtectedAdmissionFixtures(t)
	verifyProtectedAdmissionFixtures(t, f)

	for _, tc := range []struct {
		name             string
		serverCtrl       ControlProtection
		clientCtrl       client.ControlProtection
		makeFlood        func(i int) []byte
		isInvalid        func(i int) bool
		expectChallenges bool
	}{
		{
			name:       "tls_auth_malformed_flood",
			serverCtrl: f.tlsAuthServer,
			clientCtrl: f.tlsAuthClient,
			makeFlood: func(i int) []byte {
				pkt := make([]byte, 80)
				pkt[0] = byte(wire.ClientReset) << 3
				pkt[1] = byte(i + 1)
				return pkt
			},
			isInvalid: func(int) bool { return true },
		},
		{
			name:       "tls_crypt_valid_and_tampered_flood",
			serverCtrl: f.tlsCryptServer,
			clientCtrl: f.tlsCryptClient,
			makeFlood: func(i int) []byte {
				if i%2 == 0 {
					return bytes.Clone(f.tlsCryptReset)
				}
				return bytes.Clone(f.tlsCryptTampered)
			},
			isInvalid:        func(i int) bool { return i%2 == 1 },
			expectChallenges: true,
		},
		{
			name:       "tls_crypt_v2_valid_and_tampered_flood",
			serverCtrl: f.tlsCryptV2Server,
			clientCtrl: f.tlsCryptV2Client,
			makeFlood: func(i int) []byte {
				if i%2 == 0 {
					return bytes.Clone(f.tlsCryptV2Reset)
				}
				return bytes.Clone(f.tlsCryptV2Tamper)
			},
			isInvalid:        func(i int) bool { return i%2 == 1 },
			expectChallenges: true,
		},
		{
			name:       "tls_crypt_v2_wrong_wrapped_key_flood",
			serverCtrl: f.tlsCryptV2Server,
			clientCtrl: f.tlsCryptV2Client,
			makeFlood: func(i int) []byte {
				if i%2 == 0 {
					return bytes.Clone(f.wrongV2Reset)
				}
				return bytes.Clone(tamperProtectedInitial(f.wrongV2Reset))
			},
			isInvalid: func(int) bool { return true },
		},
		{
			name:       "tls_crypt_v2_malformed_short_flood",
			serverCtrl: f.tlsCryptV2Server,
			clientCtrl: f.tlsCryptV2Client,
			makeFlood: func(i int) []byte {
				pkt := bytes.Clone(f.malformedV2)
				pkt[1] = byte(i + 1)
				return pkt
			},
			isInvalid: func(int) bool { return true },
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, f.pki)
			cfg.ClientIP = netip.Addr{}
			cfg.MaxSessions = 4
			cfg.AuthMode = CertificateAndPassword
			cfg.DuplicatePolicy = DuplicateAllow
			cfg.Control = tc.serverCtrl
			cfg.CookiePolicy = CookieForced
			cfg.MaxAdmissionsPerSec = 40
			cfg.AdmissionBurst = 10
			var authCalls atomic.Int32
			cfg.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
				authCalls.Add(1)
				return "user:" + req.Username, nil
			}

			realSocket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			socket := newMultiplexPacketConn(realSocket)
			srv, err := NewUDP(cfg, socket)
			if err != nil {
				_ = socket.Close()
				t.Fatal(err)
			}
			port := uint16(realSocket.LocalAddr().(*net.UDPAddr).Port)
			deviceRaw, serverApp := testkit.PacketPipe(16, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = deviceRaw.Close()
				_ = serverApp.Close()
			})
			running := startAuthTestServer(t, srv, deviceRaw)

			activeCfg := passwordClientConfig(f.pki, "udp", port, "active", "pw", true)
			activeCfg.Control = tc.clientCtrl
			active := startRunningClient(t, activeCfg)
			checkBidirectional(t, active, serverApp, "before-protected-load")
			authBefore := authCalls.Load()
			if authBefore == 0 {
				t.Fatal("active protected client did not invoke Authenticate")
			}
			opensBefore := srv.preAuthOpens.Load()
			cookiesBefore := srv.statelessCookiesSent.Load()
			resetRepliesBefore := socket.syntheticReset.Load()
			_, peakBefore, trackedBefore, rateBefore, _ := srv.admission.stats()

			const maxLoadPackets = 4096
			loadCtx, stopLoad := context.WithCancel(t.Context())
			loadDone := make(chan error, 1)
			loadFinished := atomic.Bool{}
			var loadSent atomic.Int64
			var invalidIPs []netip.Addr
			loadStartedAt := time.Now()
			go func() {
				defer loadFinished.Store(true)
				// Keep the producer active across both round trips even on a
				// fast in-memory socket. One burst per tick still exceeds the
				// configured refill rate without racing the fixed input cap.
				tick := time.NewTicker(5 * time.Millisecond)
				defer tick.Stop()
				for i := 0; i < maxLoadPackets; i++ {
					if i > 0 && i%cfg.AdmissionBurst == 0 {
						select {
						case <-loadCtx.Done():
							loadDone <- nil
							return
						case <-tick.C:
						}
					}
					if loadCtx.Err() != nil {
						loadDone <- nil
						return
					}
					remote := syntheticAdmissionRemote(i)
					if err := socket.injectPacket(loadCtx, tc.makeFlood(i), remote); err != nil {
						if loadCtx.Err() != nil {
							loadDone <- nil
						} else {
							loadDone <- err
						}
						return
					}
					loadSent.Add(1)
					if tc.isInvalid(i) {
						ip, _ := remoteIP(remote)
						invalidIPs = append(invalidIPs, ip)
					}
				}
				loadDone <- errors.New("admission load exceeded bounded packet cap")
			}()
			var loadJoinOnce sync.Once
			var loadJoinErr error
			stopAndJoinLoad := func() error {
				stopLoad()
				loadJoinOnce.Do(func() {
					select {
					case loadJoinErr = <-loadDone:
					case <-time.After(5 * time.Second):
						loadJoinErr = errors.New("admission load did not stop and join")
					}
				})
				return loadJoinErr
			}
			t.Cleanup(func() {
				if err := stopAndJoinLoad(); err != nil {
					t.Errorf("admission load cleanup: %v", err)
				}
			})

			waitForTestCondition(t, 3*time.Second, "bounded pre-auth load to consume tokens", func() bool {
				if loadFinished.Load() {
					t.Fatalf("admission load finished before limiter saturation (sent=%d)", loadSent.Load())
				}
				_, _, _, rateLimited, _ := srv.admission.stats()
				return rateLimited > rateBefore && loadSent.Load() >= int64(cfg.AdmissionBurst*2)
			})
			if loadFinished.Load() {
				t.Fatal("admission load was not active before established-session check")
			}

			// Established bidirectional traffic must work while the bounded
			// workload is active and the unbound pre-auth limiter is rejecting.
			checkBidirectional(t, active, serverApp, "during-protected-load-1")
			checkBidirectional(t, active, serverApp, "during-protected-load-2")
			if loadFinished.Load() {
				t.Fatal("admission load ended before established-session checks completed")
			}
			if err := stopAndJoinLoad(); err != nil {
				t.Fatalf("stop admission load: %v", err)
			}
			barrierCtx, cancelBarrier := context.WithTimeout(t.Context(), 3*time.Second)
			if err := socket.waitInjectedHandled(barrierCtx); err != nil {
				cancelBarrier()
				t.Fatalf("wait for injected workload processing barrier: %v", err)
			}
			cancelBarrier()
			elapsed := time.Since(loadStartedAt)

			opensDuring := srv.preAuthOpens.Load() - opensBefore
			sent := loadSent.Load()
			maxOpens := float64(cfg.AdmissionBurst) + elapsed.Seconds()*float64(cfg.MaxAdmissionsPerSec) + 2
			if opensDuring == 0 || opensDuring > uint64(sent) {
				t.Fatalf("unexpected pre-auth OpenInitial calls: opens=%d sent=%d max=%.1f", opensDuring, sent, maxOpens)
			}
			if float64(opensDuring) > maxOpens {
				t.Fatalf("pre-auth OpenInitial calls %d exceeded burst/rate bound %.1f over %v", opensDuring, maxOpens, elapsed)
			}
			if authCalls.Load() != authBefore {
				t.Fatalf("protected load invoked Authenticate %d times", authCalls.Load()-authBefore)
			}
			pending, peakAfter, trackedAfter, rateAfter, _ := srv.admission.stats()
			if pending != 0 {
				t.Fatalf("pre-auth load created pending state: %d", pending)
			}
			if peakAfter != peakBefore {
				t.Fatalf("pre-auth load allocated pending state: peak before=%d after=%d", peakBefore, peakAfter)
			}
			if srv.activeSessionCount() != 1 {
				t.Fatalf("pre-auth load created sessions: active=%d", srv.activeSessionCount())
			}
			if rateAfter <= rateBefore {
				t.Fatal("protected load did not trigger pre-auth rate limiter rejection")
			}
			if len(invalidIPs) == 0 {
				t.Fatal("protected load did not exercise invalid synthetic remotes")
			}
			srv.admission.mu.Lock()
			for _, ip := range invalidIPs {
				if _, tracked := srv.admission.ipIndex[ip]; tracked {
					srv.admission.mu.Unlock()
					t.Fatalf("unverified remote %v populated verified IP table", ip)
				}
			}
			srv.admission.mu.Unlock()
			trackedGrowth := trackedAfter - trackedBefore
			if trackedGrowth < 0 || trackedGrowth > int(opensDuring) {
				t.Fatalf("verified IP table growth %d inconsistent with %d authenticated opens", trackedGrowth, opensDuring)
			}
			if tc.expectChallenges {
				cookiesDuring := srv.statelessCookiesSent.Load() - cookiesBefore
				if cookiesDuring == 0 {
					t.Fatal("valid-key initial resets did not produce stateless cookie challenges")
				}
				if socket.syntheticReset.Load()-resetRepliesBefore == 0 {
					t.Fatal("stateless cookie challenges were not written to synthetic remotes")
				}
				if trackedGrowth == 0 {
					t.Fatal("outer-verified synthetic remote was not tracked after OpenInitial")
				}
			} else {
				if srv.statelessCookiesSent.Load() != cookiesBefore || socket.syntheticReset.Load() != resetRepliesBefore {
					t.Fatal("invalid protected packets produced stateless cookie challenges")
				}
				if trackedGrowth != 0 {
					t.Fatalf("invalid protected packets populated verified IP table: growth=%d", trackedGrowth)
				}
			}
			if !tc.expectChallenges && (tc.name == "tls_crypt_v2_wrong_wrapped_key_flood" ||
				tc.name == "tls_crypt_v2_malformed_short_flood") {
				if srv.activeSessionCount() != 1 || pending != 0 {
					t.Fatalf("invalid wrapped-key load created session/pending state: active=%d pending=%d",
						srv.activeSessionCount(), pending)
				}
			}

			waitForTestCondition(t, 3*time.Second, "pre-auth token budget refill", func() bool {
				return previewPreAuthTokens(srv.admission, time.Now()) >= 2
			})
			freshCfg := passwordClientConfig(f.pki, "udp", port, "fresh", "pw", true)
			freshCfg.Control = tc.clientCtrl
			fresh := startRunningClient(t, freshCfg)
			checkBidirectional(t, fresh, serverApp, "fresh-after-load-refill")
			if authCalls.Load() != authBefore+1 {
				t.Fatalf("fresh legitimate client Authenticate calls = %d, want %d",
					authCalls.Load()-authBefore, 1)
			}

			fresh.stop()
			active.stop()
			running.stop(t, context.Canceled)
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
