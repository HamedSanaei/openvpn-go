//go:build linux

package interop_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/integrations/tun"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/profile"
	openserver "github.com/hamedsanaei/openvpn-go/server"
)

func requireAdapterLabPrivileges(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("real adapter interoperability requires root/CAP_NET_ADMIN in an isolated Linux network namespace")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("real adapter interoperability requires /dev/net/tun: %v", err)
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skipf("real adapter interoperability requires iproute2: %v", err)
	}
}

type adapterService struct {
	udp4, udp6 net.PacketConn
	tcp4, tcp6 net.Listener
	wg         sync.WaitGroup
	once       sync.Once
	mu         sync.Mutex
	conns      map[net.Conn]struct{}
	closing    bool
}

func startAdapterService(t *testing.T) (*adapterService, string) {
	t.Helper()
	svc := adapterService{conns: make(map[net.Conn]struct{})}
	var err error
	svc.udp4, err = net.ListenPacket("udp4", "10.49.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svc.udp6, err = net.ListenPacket("udp6", "[fd49::1]:0")
	if err != nil {
		_ = svc.udp4.Close()
		t.Fatal(err)
	}
	svc.tcp4, err = net.Listen("tcp4", "10.49.0.1:0")
	if err != nil {
		_ = svc.udp4.Close()
		_ = svc.udp6.Close()
		t.Fatal(err)
	}
	svc.tcp6, err = net.Listen("tcp6", "[fd49::1]:0")
	if err != nil {
		_ = svc.udp4.Close()
		_ = svc.udp6.Close()
		_ = svc.tcp4.Close()
		t.Fatal(err)
	}
	t.Cleanup(svc.close)
	svc.serveUDP(svc.udp4)
	svc.serveUDP(svc.udp6)
	svc.serveTCP(svc.tcp4)
	svc.serveTCP(svc.tcp6)
	targets := strings.Join([]string{
		"udp4=" + svc.udp4.LocalAddr().String(),
		"udp6=" + svc.udp6.LocalAddr().String(),
		"tcp4=" + svc.tcp4.Addr().String(),
		"tcp6=" + svc.tcp6.Addr().String(),
	}, ",")
	return &svc, targets
}

func (s *adapterService) serveUDP(conn net.PacketConn) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, 2048)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if _, err := conn.WriteTo(buf[:n], addr); err != nil {
				return
			}
		}
	}()
}

func (s *adapterService) serveTCP(listener net.Listener) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			s.mu.Lock()
			if s.closing {
				s.mu.Unlock()
				_ = conn.Close()
				return
			}
			s.conns[conn] = struct{}{}
			s.wg.Add(1)
			s.mu.Unlock()
			go func() {
				defer s.wg.Done()
				defer func() {
					s.mu.Lock()
					delete(s.conns, conn)
					s.mu.Unlock()
					_ = conn.Close()
				}()
				buf := make([]byte, 2048)
				for {
					n, err := conn.Read(buf)
					if err != nil {
						return
					}
					if _, err := conn.Write(buf[:n]); err != nil {
						return
					}
				}
			}()
		}
	}()
}

func (s *adapterService) close() {
	s.once.Do(func() {
		s.mu.Lock()
		s.closing = true
		s.mu.Unlock()
		_ = s.udp4.Close()
		_ = s.udp6.Close()
		_ = s.tcp4.Close()
		_ = s.tcp6.Close()
		s.mu.Lock()
		for conn := range s.conns {
			_ = conn.Close()
		}
		s.mu.Unlock()
		s.wg.Wait()
	})
}

type adapterLab struct {
	ns        string
	clientTUN string
	port      uint16
	targets   string
	server    *openserver.Server
	finals    chan openserver.SessionSnapshot
}

func startAdapterLab(t *testing.T, pki testkit.PKI, suffix, network, proto, remote string) *adapterLab {
	t.Helper()
	if network != "udp" && network != "tcp" {
		t.Fatalf("unsupported adapter lab network %q", network)
	}
	remoteAddr := netip.MustParseAddr(remote)
	family := "4"
	if remoteAddr.Is6() {
		family = "6"
	}
	ns := fmt.Sprintf("a11%s%d", suffix, os.Getpid()%10000)
	serverVeth := "a11v" + suffix + "s"
	clientVeth := "a11v" + suffix + "c"
	serverTUN := "a11s" + suffix
	clientTUN := "tun" + suffix

	testIP(t, "netns", "add", ns)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	testIP(t, "link", "add", clientVeth, "type", "veth", "peer", "name", serverVeth)
	t.Cleanup(func() { _ = exec.Command("ip", "link", "del", serverVeth).Run() })
	testIP(t, "link", "set", clientVeth, "netns", ns)
	testIP(t, "addr", "add", "192.0.2.1/30", "dev", serverVeth)
	testIP(t, "link", "set", serverVeth, "up")
	testIP(t, "-6", "addr", "add", "2001:db8:49::1/64", "dev", serverVeth, "nodad")
	testIP(t, "-n", ns, "link", "set", "lo", "up")
	testIP(t, "-n", ns, "addr", "add", "192.0.2.2/30", "dev", clientVeth)
	testIP(t, "-n", ns, "link", "set", clientVeth, "up")
	testIP(t, "-n", ns, "-6", "addr", "add", "2001:db8:49::2/64", "dev", clientVeth, "nodad")

	cfg := nativeServerConfig(t, pki)
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd49::1/64")
	cfg.ClientIPv6 = netip.MustParseAddr("fd49::2")
	cfg.MaxSessions = 1
	finals := make(chan openserver.SessionSnapshot, 1)
	cfg.OnSessionClosed = func(snapshot openserver.SessionSnapshot) { finals <- snapshot }

	var server *openserver.Server
	var port uint16
	var err error
	if network == "tcp" {
		listener, listenErr := net.Listen("tcp"+family, net.JoinHostPort(remote, "0"))
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		port = uint16(listener.Addr().(*net.TCPAddr).Port)
		server, err = openserver.NewTCP(cfg, listener)
		if err != nil {
			_ = listener.Close()
			t.Fatal(err)
		}
	} else {
		socket, listenErr := net.ListenPacket("udp"+family, net.JoinHostPort(remote, "0"))
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		port = uint16(socket.LocalAddr().(*net.UDPAddr).Port)
		server, err = openserver.NewUDP(cfg, socket)
		if err != nil {
			_ = socket.Close()
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = server.Close() })

	device, err := tun.Open(tun.Config{Name: serverTUN, MTU: 1500})
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) ||
			errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.ENOENT) {
			t.Skipf("real adapter interoperability requires a usable TUN device: %v", err)
		}
		t.Fatalf("open server real TUN adapter: %v", err)
	}
	t.Cleanup(func() { _ = device.Close() })
	testIP(t, "link", "set", "dev", serverTUN, "mtu", "1500", "up")
	testIP(t, "addr", "add", "10.49.0.1/24", "dev", serverTUN)
	testIP(t, "-6", "addr", "add", "fd49::1/64", "dev", serverTUN, "nodad")

	ctx, cancel := context.WithCancel(t.Context())
	serverDone := make(chan error, 1)
	go func() { serverDone <- server.Start(ctx, device) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-serverDone:
			if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, openserver.ErrClosed) {
				t.Errorf("native adapter server shutdown: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("native adapter server did not stop during cleanup")
		}
		_ = server.Close()
	})

	_, targets := startAdapterService(t)
	return &adapterLab{
		ns: ns, clientTUN: clientTUN, port: port, targets: targets, server: server, finals: finals,
	}
}

func waitAdapterClientConnected(t *testing.T, logPath string, exited <-chan struct{}, timeout time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte("Initialization Sequence Completed")) {
			return raw
		}
		if bytes.Contains(raw, []byte("Exiting due to fatal error")) {
			t.Fatalf("reference client failed before forwarding:\n%s", raw)
		}
		select {
		case <-exited:
			t.Fatalf("reference client exited before connecting:\n%s", raw)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("reference client did not connect:\n%s", raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func waitAdapterSession(t *testing.T, server *openserver.Server, description string,
	predicate func([]openserver.SessionSnapshot) bool) openserver.SessionSnapshot {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for {
		sessions := server.Sessions()
		if predicate(sessions) {
			if len(sessions) == 1 {
				return sessions[0]
			}
			return openserver.SessionSnapshot{}
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s: sessions=%+v stats=%+v", description, sessions, server.Stats())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func checkAdapterLiveSession(t *testing.T, live openserver.SessionSnapshot) {
	t.Helper()
	if !live.Online || live.ID == 0 ||
		live.IPv4 != netip.MustParseAddr("10.49.0.2") ||
		live.IPv6 != netip.MustParseAddr("fd49::2") ||
		live.RXPackets == 0 || live.TXPackets == 0 ||
		live.RXBytes == 0 || live.TXBytes == 0 {
		t.Fatalf("unexpected live adapter session: %+v", live)
	}
}

func waitAdapterFinal(t *testing.T, finals <-chan openserver.SessionSnapshot, live openserver.SessionSnapshot) openserver.SessionSnapshot {
	t.Helper()
	select {
	case final := <-finals:
		if final.ID != live.ID || final.UserID != live.UserID || final.PeerID != live.PeerID ||
			final.Online || final.EndedAt.IsZero() || final.TerminalReason == "" ||
			final.IPv4 != live.IPv4 || final.IPv6 != live.IPv6 ||
			!final.ConnectedAt.Equal(live.ConnectedAt) ||
			final.RXPackets < live.RXPackets || final.RXBytes < live.RXBytes ||
			final.TXPackets < live.TXPackets || final.TXBytes < live.TXBytes ||
			final.InvalidPayloadDrops < live.InvalidPayloadDrops ||
			final.SourceOwnershipDrops < live.SourceOwnershipDrops ||
			final.AuthenticationDrops < live.AuthenticationDrops ||
			final.OutboundQueueDrops < live.OutboundQueueDrops ||
			final.EarlyRekeyDrops < live.EarlyRekeyDrops ||
			final.ForwardingWriteDrops < live.ForwardingWriteDrops ||
			final.ShutdownQueueDrops < live.ShutdownQueueDrops {
			t.Fatalf("unexpected final adapter session: %+v (live=%+v)", final, live)
		}
		return final
	case <-time.After(5 * time.Second):
		t.Fatal("adapter session final callback did not arrive")
		return openserver.SessionSnapshot{}
	}
}

func waitAdapterSessionsRemoved(t *testing.T, server *openserver.Server) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if len(server.Sessions()) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("adapter sessions remained after disconnect: %+v", server.Sessions())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestNativeServerOpenVPNAdapter(t *testing.T) {
	peer := interopPeer(t)
	requireAdapterLabPrivileges(t)
	pki := testkit.NewPKI(t)
	for _, tc := range []struct {
		name, suffix, network, proto, remote string
	}{
		{"udp4", "ou4", "udp", "udp4", "192.0.2.1"},
		{"tcp4", "ot4", "tcp", "tcp4-client", "192.0.2.1"},
		{"udp6", "ou6", "udp", "udp6", "2001:db8:49::1"},
		{"tcp6", "ot6", "tcp", "tcp6-client", "2001:db8:49::1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testNativeServerAdapterCase(t, peer, pki, tc.suffix, tc.network, tc.proto, tc.remote)
		})
	}
}

func testNativeServerAdapterCase(t *testing.T, peer string, pki testkit.PKI, suffix, network, proto, remote string) {
	t.Helper()
	lab := startAdapterLab(t, pki, suffix, network, proto, remote)

	dir := t.TempDir()
	profile := fmt.Sprintf("client\ndev %s\nproto %s\nremote %s %d\n", lab.clientTUN, proto, remote, lab.port) +
		"remote-cert-tls server\nverify-x509-name " + testkit.TestServerName + " name\n" +
		"tls-version-min 1.2\ntls-version-max 1.3\ndata-ciphers AES-256-GCM\nauth SHA1\nnobind\n" + profilePKI(pki)
	file := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(file, []byte(profile), 0600); err != nil {
		t.Fatal(err)
	}
	log, err := os.CreateTemp(dir, "adapter-client-log-")
	if err != nil {
		t.Fatal(err)
	}
	logPath := log.Name()
	clientCtx, stopClientContext := context.WithCancel(t.Context())
	cmd := exec.CommandContext(clientCtx, "ip", "netns", "exec", lab.ns, peer,
		"--config", file, "--disable-dco", "--ifconfig-noexec", "--route-noexec", "--verb", "4",
		"--connect-retry-max", "1", "--connect-retry", "1", "1")
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		stopClientContext()
		_ = log.Close()
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			stopClientContext()
			select {
			case <-exited:
			case <-time.After(5 * time.Second):
				t.Error("reference client did not stop")
			}
		})
	}
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			if raw, err := os.ReadFile(logPath); err == nil {
				t.Logf("adapter client diagnostics:\n%s", raw)
			}
		}
		_ = log.Close()
	})

	waitAdapterClientConnected(t, logPath, exited, 8*time.Second)
	testIP(t, "-n", lab.ns, "link", "set", "dev", lab.clientTUN, "mtu", "1500", "up")
	testIP(t, "-n", lab.ns, "addr", "add", "10.49.0.2/32", "dev", lab.clientTUN)
	testIP(t, "-n", lab.ns, "-6", "addr", "add", "fd49::2/64", "dev", lab.clientTUN, "nodad")
	testIP(t, "-n", lab.ns, "route", "add", "10.49.0.1/32", "dev", lab.clientTUN)
	testIP(t, "-n", lab.ns, "-6", "route", "add", "fd49::1/128", "dev", lab.clientTUN)

	probe := exec.CommandContext(t.Context(), "ip", "netns", "exec", lab.ns,
		mustExecutable(t), "-test.run", "^TestNativeServerAdapterClientProbe$", "-test.v")
	probe.Env = append(os.Environ(), "OPENVPN_ADAPTER_PROBE=1", "OPENVPN_ADAPTER_TARGETS="+lab.targets)
	out, err := probe.CombinedOutput()
	if err != nil || !bytes.Contains(out, []byte("adapter-probe-ok")) {
		t.Fatalf("namespace application probe failed: %v\n%s", err, out)
	}
	live := waitAdapterSession(t, lab.server, "official client adapter session with bidirectional payload", func(sessions []openserver.SessionSnapshot) bool {
		return len(sessions) == 1 && sessions[0].Online &&
			sessions[0].RXPackets > 0 && sessions[0].TXPackets > 0 &&
			sessions[0].RXBytes > 0 && sessions[0].TXBytes > 0
	})
	checkAdapterLiveSession(t, live)
	stats := lab.server.Stats()
	if stats.InvalidTunnelInputDrops != 0 || stats.SessionCallbackFailures != 0 {
		t.Fatalf("adapter server stats = %+v", stats)
	}
	select {
	case <-exited:
		raw, _ := os.ReadFile(logPath)
		t.Fatalf("reference client exited before controlled disconnect:\n%s", raw)
	default:
	}
	if !lab.server.DisconnectSession(live.ID) || lab.server.DisconnectSession(live.ID) {
		t.Fatal("adapter DisconnectSession acceptance was not exactly once")
	}
	waitAdapterFinal(t, lab.finals, live)
	waitAdapterSessionsRemoved(t, lab.server)
	select {
	case extra := <-lab.finals:
		t.Fatalf("duplicate adapter final callback: %+v", extra)
	default:
	}
	stop()
}

func probeAdapterTargets(spec string) error {
	if spec == "" {
		return errors.New("no adapter probe targets")
	}
	for _, target := range strings.Split(spec, ",") {
		parts := strings.SplitN(target, "=", 2)
		if len(parts) != 2 {
			return fmt.Errorf("invalid probe target %q", target)
		}
		network, address := parts[0], parts[1]
		conn, err := net.DialTimeout(network, address, 3*time.Second)
		if err != nil {
			return fmt.Errorf("dial %s: %w", network, err)
		}
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		payload := []byte("adapter-" + network)
		if _, err := conn.Write(payload); err != nil {
			_ = conn.Close()
			return fmt.Errorf("write %s: %w", network, err)
		}
		buf := make([]byte, 128)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if err != nil {
			return fmt.Errorf("read %s: %w", network, err)
		}
		if !bytes.Equal(buf[:n], payload) {
			return fmt.Errorf("echo %s = %q, want %q", network, buf[:n], payload)
		}
	}
	return nil
}

func mustExecutable(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func TestNativeServerAdapterClientProbe(t *testing.T) {
	if os.Getenv("OPENVPN_ADAPTER_PROBE") != "1" {
		t.Skip("run by TestNativeServerOpenVPNAdapter")
	}
	if err := probeAdapterTargets(os.Getenv("OPENVPN_ADAPTER_TARGETS")); err != nil {
		t.Fatal(err)
	}
	fmt.Println("adapter-probe-ok")
}

func TestNativeServerGoClientRealAdapter(t *testing.T) {
	requireAdapterLabPrivileges(t)
	pki := testkit.NewPKI(t)
	for _, tc := range []struct {
		name, id, network, proto, remote, tlsVersion string
	}{
		{"udp4/tls12", "u4", "udp", "udp4", "192.0.2.1", "1.2"},
		{"udp4/tls13", "u4", "udp", "udp4", "192.0.2.1", "1.3"},
		{"tcp4/tls12", "t4", "tcp", "tcp4-client", "192.0.2.1", "1.2"},
		{"tcp4/tls13", "t4", "tcp", "tcp4-client", "192.0.2.1", "1.3"},
		{"udp6/tls12", "u6", "udp", "udp6", "2001:db8:49::1", "1.2"},
		{"udp6/tls13", "u6", "udp", "udp6", "2001:db8:49::1", "1.3"},
		{"tcp6/tls12", "t6", "tcp", "tcp6-client", "2001:db8:49::1", "1.2"},
		{"tcp6/tls13", "t6", "tcp", "tcp6-client", "2001:db8:49::1", "1.3"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			suffix := "g" + tc.id + strings.ReplaceAll(tc.tlsVersion, ".", "")
			testNativeServerGoClientAdapterCase(t, pki, suffix, tc.network, tc.proto, tc.remote, tc.tlsVersion)
		})
	}
}

func testNativeServerGoClientAdapterCase(t *testing.T, pki testkit.PKI, suffix, network, proto, remote, tlsVersion string) {
	t.Helper()
	lab := startAdapterLab(t, pki, suffix, network, proto, remote)
	dir := t.TempDir()
	profileText := fmt.Sprintf("client\ndev tun\nproto %s\nremote %s %d\n", proto, remote, lab.port) +
		"remote-cert-tls server\nverify-x509-name " + testkit.TestServerName + " name\n" +
		"tls-version-min " + tlsVersion + "\ntls-version-max " + tlsVersion + "\n" +
		"data-ciphers AES-256-GCM\nauth SHA1\nnobind\n" + profilePKI(pki)
	profilePath := filepath.Join(dir, "go-client.ovpn")
	if err := os.WriteFile(profilePath, []byte(profileText), 0600); err != nil {
		t.Fatal(err)
	}
	worker := launchAdapterWorker(t, lab.ns, dir, profilePath, lab.clientTUN, lab.targets)
	waitAdapterWorkerProbe(t, worker, 15*time.Second)

	live := waitAdapterSession(t, lab.server, "Go client real adapter session with bidirectional payload", func(sessions []openserver.SessionSnapshot) bool {
		return len(sessions) == 1 && sessions[0].Online &&
			sessions[0].RXPackets > 0 && sessions[0].TXPackets > 0 &&
			sessions[0].RXBytes > 0 && sessions[0].TXBytes > 0
	})
	checkAdapterLiveSession(t, live)
	if stats := lab.server.Stats(); stats.InvalidTunnelInputDrops != 0 || stats.SessionCallbackFailures != 0 {
		t.Fatalf("Go adapter server stats = %+v", stats)
	}
	if !lab.server.DisconnectSession(live.ID) || lab.server.DisconnectSession(live.ID) {
		t.Fatal("Go adapter DisconnectSession acceptance was not exactly once")
	}
	waitAdapterFinal(t, lab.finals, live)
	waitAdapterSessionsRemoved(t, lab.server)
	select {
	case extra := <-lab.finals:
		t.Fatalf("duplicate Go adapter final callback: %+v", extra)
	default:
	}
	if err := worker.stop(t, 8*time.Second); err != nil {
		t.Fatalf("Go adapter worker shutdown: %v\n%s", err, worker.log())
	}
	raw := worker.log()
	if !strings.Contains(raw, "real-adapter-worker-done") {
		t.Fatalf("Go adapter worker did not finish cleanly:\n%s", raw)
	}
}

type adapterWorker struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	logPath string
	exited  chan struct{}
	exitErr error
	stopErr error
	once    sync.Once
}

func launchAdapterWorker(t *testing.T, ns, dir, profilePath, device, targets string) *adapterWorker {
	t.Helper()
	log, err := os.CreateTemp(dir, "go-client-log-")
	if err != nil {
		t.Fatal(err)
	}
	logPath := log.Name()
	cmd := exec.Command("ip", "netns", "exec", ns,
		mustExecutable(t), "-test.run", "^TestGoClientRealAdapterWorker$", "-test.v")
	cmd.Env = append(os.Environ(),
		"OPENVPN_GO_ADAPTER_WORKER=1",
		"OPENVPN_GO_ADAPTER_PROFILE="+profilePath,
		"OPENVPN_GO_ADAPTER_DEVICE="+device,
		"OPENVPN_GO_ADAPTER_TARGETS="+targets,
	)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		_ = log.Close()
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = log.Close()
		t.Fatal(err)
	}
	w := &adapterWorker{cmd: cmd, stdin: stdin, logPath: logPath, exited: make(chan struct{})}
	go func() {
		w.exitErr = cmd.Wait()
		_ = log.Close()
		close(w.exited)
	}()
	t.Cleanup(func() {
		_ = stdin.Close()
		select {
		case <-w.exited:
		case <-time.After(5 * time.Second):
			_ = cmd.Process.Kill()
			<-w.exited
		}
	})
	return w
}

func (w *adapterWorker) log() string {
	raw, _ := os.ReadFile(w.logPath)
	return string(raw)
}

func waitAdapterWorkerProbe(t *testing.T, w *adapterWorker, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		raw := w.log()
		if strings.Contains(raw, "real-adapter-probe-ok") {
			return
		}
		select {
		case <-w.exited:
			t.Fatalf("Go adapter client exited before probing (%v):\n%s", w.exitErr, raw)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("Go adapter client did not complete probe:\n%s", raw)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (w *adapterWorker) stop(t *testing.T, timeout time.Duration) error {
	t.Helper()
	w.once.Do(func() {
		_ = w.stdin.Close()
		select {
		case <-w.exited:
			w.stopErr = w.exitErr
		case <-time.After(timeout):
			_ = w.cmd.Process.Kill()
			<-w.exited
			w.stopErr = fmt.Errorf("worker did not stop within %s: %w", timeout, w.exitErr)
		}
	})
	return w.stopErr
}

func TestGoClientRealAdapterWorker(t *testing.T) {
	if os.Getenv("OPENVPN_GO_ADAPTER_WORKER") != "1" {
		t.Skip("run by TestNativeServerGoClientRealAdapter")
	}
	deviceName := os.Getenv("OPENVPN_GO_ADAPTER_DEVICE")
	profilePath := os.Getenv("OPENVPN_GO_ADAPTER_PROFILE")
	targets := os.Getenv("OPENVPN_GO_ADAPTER_TARGETS")
	adapter, err := tun.Open(tun.Config{Name: deviceName, MTU: 1500})
	if err != nil {
		t.Fatalf("open Go client real TUN adapter: %v", err)
	}
	defer func() { _ = adapter.Close() }()
	for _, command := range [][]string{
		{"link", "set", "dev", deviceName, "mtu", "1500", "up"},
		{"addr", "add", "10.49.0.2/32", "dev", deviceName},
		{"-6", "addr", "add", "fd49::2/64", "dev", deviceName, "nodad"},
		{"route", "add", "10.49.0.1/32", "dev", deviceName, "src", "10.49.0.2"},
		{"-6", "route", "add", "fd49::1/128", "dev", deviceName, "src", "fd49::2"},
	} {
		if output, err := exec.CommandContext(t.Context(), "ip", command...).CombinedOutput(); err != nil {
			t.Fatalf("configure Go client TUN: ip %v: %v: %s", command, err, output)
		}
	}

	file, err := os.Open(profilePath)
	if err != nil {
		t.Fatal(err)
	}
	cfg, warnings, err := profile.Parse(file, profile.Options{})
	_ = file.Close()
	if err != nil || len(warnings) != 0 {
		t.Fatalf("parse Go client profile: %v, warnings=%v", err, warnings)
	}
	cfg.ConnectTimeout = 5 * time.Second
	cfg.HandshakeTimeout = 8 * time.Second
	cfg.DisableTimedRekey = true
	cfg.ExplicitExitNotify = true
	cfg.Retry = client.RetryPolicy{DisableReconnect: true}
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	connectCtx, stopConnect := context.WithTimeout(ctx, 10*time.Second)
	err = c.Connect(connectCtx)
	stopConnect()
	if err != nil {
		t.Fatalf("Go client Connect through real adapter: %v", err)
	}
	info, ok := c.ControlInfo()
	if !ok || info.TunnelIP != netip.MustParseAddr("10.49.0.2") ||
		info.TunnelIPv6.Addr() != netip.MustParseAddr("fd49::2") {
		t.Fatalf("unexpected Go client negotiation: %+v (ok=%v)", info, ok)
	}
	runDone := make(chan error, 1)
	go func() { runDone <- c.Run(ctx, adapter) }()

	deadline := time.Now().Add(12 * time.Second)
	for {
		err := probeAdapterTargets(targets)
		if err == nil {
			break
		}
		select {
		case runErr := <-runDone:
			t.Fatalf("Go client Run exited before probe: %v", runErr)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("Go client real adapter probe failed: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	fmt.Println("real-adapter-probe-ok")

	_, _ = io.Copy(io.Discard, os.Stdin)
	cancel()
	select {
	case runErr := <-runDone:
		if runErr != nil && !errors.Is(runErr, context.Canceled) {
			t.Logf("Go client Run ended during controlled shutdown: %v", runErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Go client Run did not stop")
	}
	if err := c.Close(); err != nil {
		t.Fatalf("close Go client: %v", err)
	}
	if err := adapter.Close(); err != nil {
		t.Fatalf("close Go client real adapter: %v", err)
	}
	fmt.Println("real-adapter-worker-done")
}
