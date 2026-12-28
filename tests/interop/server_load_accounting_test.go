//go:build linux

package interop_test

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/profile"
	"github.com/hamedsanaei/openvpn-go/server"
)

func TestServerLoadUDPBuffer(t *testing.T) {
	// An unbound socket exercises Linux's actual limit and accounting rules
	// without listening for traffic or requiring any host configuration.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	effective := func() int {
		n, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	initial := effective()
	for _, invalid := range []string{"", "0", "-1", "+1", "1.5", " 1", "1K", "67108865", "4294967296"} {
		if _, err := loadUDPBuffer(fd, invalid, true); err == nil {
			t.Fatalf("accepted invalid receive buffer %q", invalid)
		}
	}
	b, err := loadUDPBuffer(fd, "", false)
	if err != nil || b.Requested != 0 || b.Effective != initial || effective() != initial {
		t.Fatalf("default buffer: %+v, %v", b, err)
	}
	b, err = loadUDPBuffer(fd, "4096", true)
	if err != nil || b.Requested != 4096 || b.Effective != effective() {
		t.Fatalf("configured buffer: %+v, %v", b, err)
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4096); err != nil || b.Effective != effective() {
		t.Fatalf("buffer request did not match kernel behavior: %+v, %v", b, err)
	}
	if _, err := loadUDPBuffer(-1, "", false); err == nil {
		t.Fatal("accepted unavailable SO_RCVBUF")
	}
}

func TestServerLoadKernelUDPDelta(t *testing.T) {
	before := loadSample{KernelUDPErrors: 11, KernelUDPReadDrops: 3, KernelUDPWriteDrops: 4}
	after := loadSample{KernelUDPErrors: 14, KernelUDPReadDrops: 5, KernelUDPWriteDrops: 4}
	row := make(map[string]any)
	if err := recordKernelUDPDelta(row, before, after); err != nil ||
		row["kernel_udp_input_errors"] != uint64(3) || row["kernel_udp_receive_buffer_errors"] != uint64(2) ||
		row["kernel_udp_send_buffer_errors"] != uint64(0) {
		t.Fatalf("kernel UDP deltas: %v, %v", row, err)
	}
	for _, field := range []*uint64{&after.KernelUDPErrors, &after.KernelUDPReadDrops, &after.KernelUDPWriteDrops} {
		keep := *field
		*field = 0
		if err := recordKernelUDPDelta(row, before, after); err == nil {
			t.Fatal("accepted a kernel UDP counter reset")
		}
		*field = keep
	}
}

func TestServerLoadDelta(t *testing.T) {
	start := serverLoadBaseline{sessions: []server.SessionSnapshot{
		{ID: 7, Online: true, RXPackets: 50, TXPackets: 40, Rekeys: 3, InboundQueueDrops: 4},
		{ID: 9, Online: true, RXPackets: 10, TXPackets: 20, Rekeys: 2},
	}, stats: server.ServerStats{RouteMissDrops: 4}}
	end := serverLoadBaseline{sessions: []server.SessionSnapshot{
		{ID: 7, Online: true, RXPackets: 55, TXPackets: 43, Rekeys: 4, InboundQueueDrops: 5},
		{ID: 9, Online: true, RXPackets: 12, TXPackets: 22, Rekeys: 4, AuthenticationDrops: 2},
	}, stats: server.ServerStats{RouteMissDrops: 7}}
	got, err := start.delta(end)
	if err != nil || got.Delivered != 7 || got.Written != 5 || got.MinDelivered != 2 || got.MaxDelivered != 5 ||
		got.MinWritten != 2 || got.MaxWritten != 3 || got.Rekeys != 3 || got.MinRekeys != 1 ||
		got.Drops["route_miss"] != 3 || got.Drops["inbound_queue"] != 1 || got.Drops["authentication"] != 2 {
		t.Fatalf("server delta = %+v, %v", got, err)
	}
	for _, edit := range []func(*server.SessionSnapshot){
		func(s *server.SessionSnapshot) { s.ID++ },
		func(s *server.SessionSnapshot) { s.Online = false },
		func(s *server.SessionSnapshot) { s.TXPackets = 0 },
		func(s *server.SessionSnapshot) { s.InboundQueueDrops = 0 },
		func(s *server.SessionSnapshot) { s.Rekeys = 0 },
	} {
		keep := end.sessions[0]
		edit(&end.sessions[0])
		if _, err := start.delta(end); err == nil {
			t.Error("accepted replacement, closed peer or counter reset")
		}
		end.sessions[0] = keep
	}
	end.final = true
	for i := range end.sessions {
		end.sessions[i].Online = false
		end.sessions[i].EndedAt = time.Now()
	}
	if _, err := start.delta(end); err != nil {
		t.Fatalf("final counters: %v", err)
	}
}

func TestServerLoadUDPQueueDrops(t *testing.T) {
	start := serverLoadBaseline{
		sessions: []server.SessionSnapshot{{ID: 3, Online: true}},
		stats:    server.ServerStats{UDPQueueFullDrops: 3, UDPQueueShutdownDrops: 4},
	}
	end := serverLoadBaseline{
		sessions: []server.SessionSnapshot{{ID: 3, Online: true, RXPackets: 1, TXPackets: 1, RXBytes: 64, TXBytes: 64}},
		stats:    start.stats,
	}
	for name, counter := range map[string]*uint64{
		"udp_queue_full":     &end.stats.UDPQueueFullDrops,
		"udp_queue_shutdown": &end.stats.UDPQueueShutdownDrops,
	} {
		*counter += 2
		delta, err := start.delta(end)
		if err != nil || delta.Drops[name] != 2 || delta.validate(loadSettings{}) == nil {
			t.Fatalf("unreported %s: delta=%+v err=%v", name, delta, err)
		}
		*counter = 0
		if _, err := start.delta(end); err == nil {
			t.Fatalf("accepted reset of %s", name)
		}
		end.stats = start.stats
	}
}

func TestServerLoadStageAccounting(t *testing.T) {
	s := loadSample{Sent: 2, WriteAccepted: 2, Received: 2, PayloadBytes: 72, P95: time.Millisecond, RSS: 4096,
		Sessions: 2, Connections: 2, SessionWriteSuccesses: 2, DeliveredToApplication: 2, StageSchema: 1, DropSchema: 1}
	counts := serverLoadCounters{Delivered: 2, Written: 2, RXBytes: 128, TXBytes: 128, MinDelivered: 1, MinWritten: 1}
	if err := validateServerLoad(s, counts, true); err != nil {
		t.Fatal(err)
	}
	for field, value := range map[string]*uint64{
		"read_canceled":          &s.ReadCanceled,
		"write_canceled":         &s.WriteCanceled,
		"read_errors":            &s.ReadErrors,
		"write_errors":           &s.WriteErrors,
		"pending_cap_rejections": &s.PendingCapRejections,
	} {
		*value = 1
		for _, goClient := range []bool{false, true} {
			if validateServerLoad(s, counts, goClient) == nil {
				t.Errorf("matched echoes concealed %s, goClient=%v", field, goClient)
			}
		}
		*value = 0
	}
	for _, field := range []*uint64{&s.EarlyRekeyDrops, &s.ControlLaneOverflow, &s.InvalidPayloadDrops, &s.TransportOversize, &s.FragmentExpiredDrops} {
		*field = 1
		if validateServerLoad(s, counts, true) == nil {
			t.Fatal("matched echoes concealed a client drop")
		}
		*field = 0
	}
	s.SessionWriteSuccesses--
	if validateServerLoad(s, counts, true) == nil {
		t.Fatal("accepted a client write gap")
	}
	if validateServerLoad(s, counts, false) != nil {
		t.Fatal("required unavailable counters for a Community client")
	}
	raw, err := serverLoadDriver(s, true)
	var m map[string]json.RawMessage
	if err != nil || json.Unmarshal(raw, &m) != nil || m["session_write_successes"] != nil || m["delivered_to_application"] != nil ||
		m["queue_drops"] != nil || m["authentication_drops"] != nil || m["early_rekey_drops"] != nil || m["recent_rekeys"] != nil ||
		string(m["write_accepted"]) != "2" || string(m["stage_schema"]) != "0" {
		t.Fatalf("Community stage availability: %s, %v", raw, err)
	}
	if counts.validate(loadSettings{duration: time.Minute, windows: 2, rekey: time.Minute}) == nil {
		t.Fatal("accepted missing server rekeys")
	}
	counts.Drops = map[string]uint64{"outbound_queue": 1}
	if validateServerLoad(s, counts, false) == nil {
		t.Fatal("accepted a server drop")
	}
	counts.Drops = nil
	counts.Written--
	if validateServerLoad(s, counts, false) == nil {
		t.Fatal("accepted a server transport gap")
	}
}

func TestServerLoadEarlyDriverExit(t *testing.T) {
	now := time.Unix(100, 0)
	peers := []server.SessionSnapshot{{IPv4: netip.MustParseAddr("10.49.0.2"), EndedAt: now.Add(time.Minute)}, {IPv4: netip.MustParseAddr("10.49.0.3"), EndedAt: now.Add(time.Minute)}}
	progress := finalWindowProgress{peers: make(map[netip.Addr][2]time.Time)}
	for _, peer := range peers {
		progress.observe(peer.IPv4, now)
	}
	progress.observe(peers[0].IPv4, now.Add(3*time.Second))
	if progress.complete(peers, minimumDriverSpan(loadSettings{duration: 3 * time.Second})) {
		t.Fatal("delayed session close hid an early exit")
	}
	progress.observe(peers[1].IPv4, now.Add(2900*time.Millisecond))
	if !progress.complete(peers, minimumDriverSpan(loadSettings{duration: 3 * time.Second})) {
		t.Fatal("full window rejected")
	}
}

func TestServerLoadPacedFinalWindow(t *testing.T) {
	peer := server.SessionSnapshot{IPv4: netip.MustParseAddr("10.49.0.2")}
	now := time.Unix(100, 0)
	for _, tc := range []struct {
		duration, pause, span time.Duration
		want                  bool
	}{
		{time.Second, 20 * time.Millisecond, 720 * time.Millisecond, true},
		{3 * time.Second, time.Second, 2 * time.Second, true},
		{3 * time.Second, time.Second, time.Second, false},
		{time.Second, time.Second, 0, false},
	} {
		progress := finalWindowProgress{peers: make(map[netip.Addr][2]time.Time)}
		progress.observe(peer.IPv4, now)
		progress.observe(peer.IPv4, now.Add(tc.span))
		minimum := minimumDriverSpan(loadSettings{duration: tc.duration, pause: tc.pause})
		if progress.complete([]server.SessionSnapshot{peer}, minimum) != tc.want {
			t.Errorf("span for %+v: minimum %v", tc, minimum)
		}
	}
}

func TestServerLoadProfile(t *testing.T) {
	pki := testkit.NewPKI(t)
	for _, network := range []string{"udp", "tcp"} {
		body := loadClientProfile(pki, netip.MustParseAddrPort("127.0.0.1:12345"), network)
		cfg, _, err := profile.Parse(strings.NewReader(body), profile.Options{})
		if err != nil {
			t.Fatalf("parse %s client profile: %v", network, err)
		}
		want := client.X509Name{Mode: client.X509CommonName, Value: testkit.TestServerName}
		if len(cfg.Endpoints) != 1 || cfg.Endpoints[0].Network != network+"4" ||
			cfg.Endpoints[0].VerifyX509Name != want || !cfg.DisableTimedRekey ||
			strings.Contains(body, strings.TrimSpace(string(pki.Server.PrivateKey))) {
			t.Fatalf("unexpected %s endpoint, identity or rekey policy", network)
		}
	}
}

type failingLoadSocket struct {
	net.PacketConn
	failure error
}

func (s failingLoadSocket) ReadFrom([]byte) (int, net.Addr, error) {
	return 0, nil, s.failure
}

func TestServerLoadRejectsListenerFailure(t *testing.T) {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	failure := errors.New("load socket read failed")
	srv, err := server.NewUDP(nativeServerConfig(t, testkit.NewPKI(t)), failingLoadSocket{socket, failure})
	if err != nil {
		t.Fatal(err)
	}
	device, app := testkit.PacketPipe(1, 1500)
	defer app.Close()
	defer device.Close()
	terminal := srv.Start(t.Context(), device)
	if !errors.Is(terminal, failure) {
		t.Fatalf("Start = %v, want listener error", terminal)
	}
	if err := stopLoadServer(srv, func() error { return terminal }); err == nil {
		t.Fatal("successful transport cleanup hid the listener failure")
	}
}

func TestServerLoadLoopback(t *testing.T) {
	out, err := os.CreateTemp(t.TempDir(), "load-")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	settings := loadSettings{sessions: 2, network: "udp", workload: "mixed", duration: time.Second, windows: 1, batch: 4, pause: 20 * time.Millisecond}
	runServerLoad(t, settings, "", out)
	if _, err := out.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	var row serverLoadRow
	if err := json.NewDecoder(out).Decode(&row); err != nil {
		t.Fatal(err)
	}
	if row.Server.MinDelivered == 0 || row.Server.MinWritten == 0 || row.Client != "go" || row.Schema != 1 {
		t.Fatalf("unexpected server report: %+v", row.Server)
	}
}
