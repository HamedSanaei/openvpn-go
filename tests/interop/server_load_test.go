//go:build linux

package interop_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/server"
	"github.com/hamedsanaei/openvpn-go/transport"
)

var serverLoadEcho = netip.MustParseAddrPort("10.49.0.1:26619")

// Server snapshots are cumulative. Keep the complete baseline by stable ID
// and publish only deltas, without user IDs, addresses or peer identifiers.
type serverLoadBaseline struct {
	sessions []server.SessionSnapshot
	stats    server.ServerStats
	final    bool
}

type serverLoadCounters struct {
	Delivered    uint64            `json:"authenticated_to_tunnel"`
	Written      uint64            `json:"transport_writes"`
	RXBytes      uint64            `json:"authenticated_bytes"`
	TXBytes      uint64            `json:"written_bytes"`
	Rekeys       uint64            `json:"rekeys"`
	MinRekeys    uint64            `json:"min_peer_rekeys"`
	MinDelivered uint64            `json:"min_peer_delivered"`
	MaxDelivered uint64            `json:"max_peer_delivered"`
	MinWritten   uint64            `json:"min_peer_writes"`
	MaxWritten   uint64            `json:"max_peer_writes"`
	Drops        map[string]uint64 `json:"drops"`
}

func (b serverLoadBaseline) delta(end serverLoadBaseline) (serverLoadCounters, error) {
	var out serverLoadCounters
	if len(b.sessions) == 0 || len(b.sessions) != len(end.sessions) {
		return out, errors.New("server peer count changed")
	}
	// Sessions() orders snapshots by ID. A replacement (even at the same
	// address) invalidates the window instead of resetting the baseline.
	out.Drops = make(map[string]uint64)
	var reset bool
	diff := func(a, z uint64) uint64 {
		if z < a {
			reset = true
			return 0
		}
		return z - a
	}
	out.Drops["invalid_tunnel_input"] = diff(b.stats.InvalidTunnelInputDrops, end.stats.InvalidTunnelInputDrops)
	out.Drops["route_miss"] = diff(b.stats.RouteMissDrops, end.stats.RouteMissDrops)
	out.Drops["udp_queue_full"] = diff(b.stats.UDPQueueFullDrops, end.stats.UDPQueueFullDrops)
	out.Drops["udp_queue_shutdown"] = diff(b.stats.UDPQueueShutdownDrops, end.stats.UDPQueueShutdownDrops)
	out.Drops["udp_float"] = diff(b.stats.UDPFloatDrops, end.stats.UDPFloatDrops)
	for i, a := range b.sessions {
		z := end.sessions[i]
		if !a.Online || a.ID != z.ID || z.Online == end.final || end.final && z.EndedAt.IsZero() {
			return out, errors.New("server session replaced or offline")
		}
		rx, tx, rk := diff(a.RXPackets, z.RXPackets), diff(a.TXPackets, z.TXPackets), diff(a.Rekeys, z.Rekeys)
		out.Delivered += rx
		out.Written += tx
		out.RXBytes += diff(a.RXBytes, z.RXBytes)
		out.TXBytes += diff(a.TXBytes, z.TXBytes)
		out.Rekeys += rk
		if i == 0 {
			out.MinDelivered, out.MinWritten, out.MinRekeys = rx, tx, rk
		}
		out.MinDelivered, out.MaxDelivered = min(out.MinDelivered, rx), max(out.MaxDelivered, rx)
		out.MinWritten, out.MaxWritten = min(out.MinWritten, tx), max(out.MaxWritten, tx)
		out.MinRekeys = min(out.MinRekeys, rk)
		out.Drops["invalid_payload"] += diff(a.InvalidPayloadDrops, z.InvalidPayloadDrops)
		out.Drops["source_ownership"] += diff(a.SourceOwnershipDrops, z.SourceOwnershipDrops)
		out.Drops["authentication"] += diff(a.AuthenticationDrops, z.AuthenticationDrops)
		out.Drops["inbound_queue"] += diff(a.InboundQueueDrops, z.InboundQueueDrops)
		out.Drops["outbound_queue"] += diff(a.OutboundQueueDrops, z.OutboundQueueDrops)
		out.Drops["early_rekey"] += diff(a.EarlyRekeyDrops, z.EarlyRekeyDrops)
		out.Drops["forwarding_write"] += diff(a.ForwardingWriteDrops, z.ForwardingWriteDrops)
		out.Drops["shutdown_queue"] += diff(a.ShutdownQueueDrops, z.ShutdownQueueDrops)
	}
	if reset {
		return out, errors.New("server counter reset")
	}
	return out, nil
}

// Only reflect the synthetic workload, through the borrowed packet pipe.
// Swapping both IP addresses and ports preserves IPv4 and UDP checksums.
func serveLoadEcho(ctx context.Context, app transport.PacketConn, progress *finalWindowProgress) error {
	var buf [transport.DefaultPacketSize]byte
	for {
		n, err := app.ReadPacket(ctx, buf[:])
		if err != nil {
			return err
		}
		if n < 40 || buf[0] != 0x45 || buf[9] != 17 ||
			int(binary.BigEndian.Uint16(buf[2:4])) != n || int(binary.BigEndian.Uint16(buf[24:26])) != n-20 ||
			[4]byte(buf[16:20]) != serverLoadEcho.Addr().As4() ||
			binary.BigEndian.Uint16(buf[20:22]) != 26618 || binary.BigEndian.Uint16(buf[22:24]) != serverLoadEcho.Port() {
			return errors.New("unexpected inner packet at load echo service")
		}
		if progress != nil && binary.BigEndian.Uint32(buf[28:32]) == progress.window {
			progress.observe(netip.AddrFrom4([4]byte(buf[12:16])), time.Now())
		}
		if err := app.WritePacket(ctx, loadReplyForRequest(buf[:n])); err != nil {
			return err
		}
	}
}

// Requested is zero when the lab keeps the kernel default. Linux can cap
// and double a request, so always read back the actual socket setting.
type ServerLoadUDPBuffer struct {
	Requested int `json:"udp_rcvbuf_requested_bytes"`
	Effective int `json:"udp_rcvbuf_effective_bytes"`
}

func loadUDPBuffer(fd int, value string, set bool) (*ServerLoadUDPBuffer, error) {
	var b ServerLoadUDPBuffer
	if set {
		n, err := strconv.ParseUint(value, 10, 32)
		if err != nil || n == 0 || n > 64<<20 {
			return nil, errors.New("OPENVPN_SERVER_LOAD_RCVBUF must be 1..67108864 bytes")
		}
		b.Requested = int(n)
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, b.Requested); err != nil {
			return nil, fmt.Errorf("set SO_RCVBUF: %w", err)
		}
	}
	n, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil || n <= 0 {
		return nil, fmt.Errorf("SO_RCVBUF unavailable (value=%d, error=%v)", n, err)
	}
	b.Effective = n
	return &b, nil
}

func startLoadServer(t *testing.T, settings loadSettings, pki testkit.PKI, address string, progress *finalWindowProgress, onClose func(server.SessionSnapshot)) (*server.Server, uint16, func() error, *ServerLoadUDPBuffer) {
	t.Helper()
	cfg := nativeServerConfig(t, pki)
	cfg.Gateway, cfg.ClientIP = netip.MustParsePrefix("10.49.0.1/22"), netip.Addr{}
	cfg.MaxSessions, cfg.DuplicatePolicy = settings.sessions, server.DuplicateAllow
	cfg.AdmissionBurst = max(64, settings.sessions)
	cfg.DataCiphers = []string{"AES-256-GCM"}
	cfg.SessionQueueSize = 32
	cfg.RekeyInterval = settings.rekey
	if settings.rekey == 0 {
		cfg.RekeyInterval = -1
	}
	cfg.OnSessionClosed = onClose
	var buffer *ServerLoadUDPBuffer
	srv, port, app, wait := startNativeTestServerAt(t, settings.network, address, cfg, func(conn *net.UDPConn) error {
		raw, err := conn.SyscallConn()
		if err != nil {
			return err
		}
		value, set := os.LookupEnv("OPENVPN_SERVER_LOAD_RCVBUF")
		var optionErr error
		if err := raw.Control(func(fd uintptr) {
			buffer, optionErr = loadUDPBuffer(int(fd), value, set)
		}); err != nil {
			return err
		}
		return optionErr
	})
	done := make(chan error, 1)
	go func() { done <- serveLoadEcho(t.Context(), app, progress) }()
	t.Cleanup(func() {
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("load echo stopped: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("load echo did not stop")
		}
	})
	return srv, port, wait, buffer
}

// Close reports transport cleanup only. Start carries a late listener error,
// even when all traffic was already echoed and every session has retired.
func stopLoadServer(srv *server.Server, wait func() error) error {
	if err := srv.Close(); err != nil {
		return err
	}
	if err := wait(); !errors.Is(err, server.ErrClosed) {
		return fmt.Errorf("unexpected load server termination: %v", err)
	}
	return nil
}

func connectLoadPeers(t *testing.T, settings loadSettings, pki testkit.PKI, port uint16, peer string) []loadTunnel {
	t.Helper()
	tunnels := make([]loadTunnel, settings.sessions)
	seen := make(map[netip.Addr]bool)
	for i := range tunnels {
		if peer == "" {
			cfg := (fixture{}).config(pki, settings.network, "tls", port, false)
			cfg.DisableTimedRekey = true
			cfg.TLS.MinVersion, cfg.TLS.MaxVersion = tls.VersionTLS13, tls.VersionTLS13
			tunnels[i].client, tunnels[i].app = connectData(t, cfg)
		} else {
			tunnels[i] = connectCommunityLoadPeer(t, peer, settings.network, pki, port, i)
		}
		ip := tunnels[i].address()
		if !ip.Is4() || seen[ip] {
			t.Fatal("missing or duplicate load peer address")
		}
		seen[ip] = true
	}
	return tunnels
}

type serverLoadRow struct {
	*ServerLoadUDPBuffer
	Schema int                `json:"server_load_schema"`
	Client string             `json:"client"`
	Go     string             `json:"go_version"`
	Arch   string             `json:"goarch"`
	Procs  int                `json:"gomaxprocs"`
	Driver json.RawMessage    `json:"driver"`
	Server serverLoadCounters `json:"server"`
}

// A Community process exposes no client.Stats. Never serialize zero-valued
// placeholders as observations of OpenVPN transport writes, queues or drops.
func serverLoadDriver(sample loadSample, community bool) (json.RawMessage, error) {
	if !community {
		return json.Marshal(sample)
	}
	sample.DropSchema, sample.StageSchema = 0, 0
	raw, err := json.Marshal(sample)
	if err != nil {
		return nil, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for _, k := range []string{"session_write_successes", "delivered_to_application", "queue_drops", "queue_high_water", "connections", "recent_rekeys", "stage_resets"} {
		delete(fields, k)
	}
	return json.Marshal(fields)
}

func runServerLoad(t *testing.T, settings loadSettings, peer string, output *os.File) {
	t.Helper()
	pki := nativeLoadPKI(t, settings)
	srv, port, _, buffer := startLoadServer(t, settings, pki, "127.0.0.1:0", nil, nil)
	tunnels := connectLoadPeers(t, settings, pki, port, peer)
	initial := waitNativeSessions(t, srv, "all server load peers", func(sessions []server.SessionSnapshot) bool {
		for _, s := range sessions {
			if !s.Online {
				return false
			}
		}
		return len(sessions) == settings.sessions
	})
	before := serverLoadBaseline{sessions: initial, stats: srv.Stats()}
	var measured serverLoadBaseline
	clientVersion := "go"
	if peer != "" {
		version := os.Getenv("OPENVPN_INTEROP_VERSION")
		if version == "" {
			version = "2.6.23"
		}
		clientVersion = "openvpn-" + version
	}
	enc := json.NewEncoder(output)
	for w := 0; w <= settings.windows; w++ {
		duration := settings.duration
		if w == 0 {
			if settings.warmup == 0 {
				continue
			}
			duration = settings.warmup
		}
		if w == 1 {
			measured = before
		}
		sample := runLoadWindow(t, settings, tunnels, serverLoadEcho, duration, w, time.Time{})
		after := serverLoadBaseline{sessions: srv.Sessions(), stats: srv.Stats()}
		counts, err := before.delta(after)
		if err != nil {
			t.Fatal(err)
		}
		before = after
		driver, err := serverLoadDriver(sample, peer != "")
		if err != nil {
			t.Fatal(err)
		}
		if err := enc.Encode(serverLoadRow{buffer, 1, clientVersion, runtime.Version(), runtime.GOARCH, runtime.GOMAXPROCS(0), driver, counts}); err != nil {
			t.Fatal(err)
		}
		if err := output.Sync(); err != nil {
			t.Fatal(err)
		}
		if err := validateServerLoad(sample, counts, peer == ""); err != nil {
			t.Fatalf("invalid server load window %d: %v", w, err)
		}
	}
	total, err := measured.delta(before)
	if err != nil {
		t.Fatal(err)
	}
	if err := total.validate(settings); err != nil {
		t.Fatal(err)
	}
}

func validateServerLoad(s loadSample, c serverLoadCounters, goClient bool) error {
	if s.CapHits != 0 || s.FailedTunnels != 0 || s.SilentTunnels != 0 || s.P95 == 0 || s.RSS == 0 ||
		s.ReadErrors != 0 || s.WriteErrors != 0 || s.ReadCanceled != 0 || s.WriteCanceled != 0 ||
		s.PendingCapRejections != 0 ||
		s.UnmatchedAfterDrain != 0 || s.UnmatchedResponses != 0 || s.Received != s.Sent ||
		s.WriteAccepted != s.Sent || c.Delivered != s.Sent || c.Written != s.Received ||
		c.TXBytes != s.PayloadBytes+28*s.Received {
		return errors.New("silent peer, unavailable resources, driver failure or packet accounting gap")
	}
	if goClient && (s.SessionWriteSuccesses != s.Sent || s.DeliveredToApplication != s.Received ||
		s.Connections != uint64(s.Sessions) || s.DropSchema != 1 || s.StageSchema != 1 ||
		s.QueueDrops != 0 || s.DropResets != 0 || s.StageResets != 0 ||
		s.EarlyRekeyDrops != 0 || s.PacketDrops != 0 || s.InvalidPayloadDrops != 0 || s.OversizedPayloadDrops != 0 ||
		s.IPv6PolicyDrops != 0 || s.FragmentRejectedDrops != 0 || s.FragmentExpiredDrops != 0 || s.FragmentOverflowDrops != 0 ||
		s.ControlLaneOverflow != 0 || s.TransportShortBuffer != 0 || s.TransportOversize != 0 || s.TransportEmpty != 0 ||
		s.MalformedHeader != 0 || s.UnexpectedDataFormat != 0) {
		return errors.New("Go client stage mismatch, reconnect or drop")
	}
	return c.validate(loadSettings{})
}

func (c serverLoadCounters) validate(settings loadSettings) error {
	if c.MinDelivered == 0 || c.MinWritten == 0 || c.Delivered != c.Written || c.RXBytes != c.TXBytes {
		return errors.New("silent server peer or forwarding gap")
	}
	if settings.rekey > 0 && settings.duration*time.Duration(settings.windows) >= 2*settings.rekey && c.MinRekeys == 0 {
		return errors.New("no completed rekey on at least one peer")
	}
	for reason, count := range c.Drops {
		if count != 0 {
			return fmt.Errorf("server drop %s=%d", reason, count)
		}
	}
	return nil
}

func TestServerLoad(t *testing.T) {
	mode := os.Getenv("OPENVPN_SERVER_LOAD")
	if mode == "" {
		t.Skip("set OPENVPN_SERVER_LOAD=go, community or serve in an isolated Linux lab")
	}
	settings := loadConfig(t)
	if settings.managed || settings.restartEvery != 0 || settings.sessions < 2 {
		t.Fatal("server load requires at least two unmanaged peers and no restarts")
	}
	if settings.duration*time.Duration(settings.windows) > time.Hour && os.Getenv("OPENVPN_LOAD_ALLOW_LONG") != "1" {
		t.Fatal("set OPENVPN_LOAD_ALLOW_LONG=1 for an authorized long run")
	}
	var peer string
	switch mode {
	case "go", "serve":
	case "community":
		if ifaces, err := net.Interfaces(); err != nil || len(ifaces) != 1 || ifaces[0].Name != "lo" {
			t.Fatal("Community load requires a fresh loopback-only network namespace")
		}
		if os.Getenv("OPENVPN_INTEROP_BIN") == "" {
			t.Fatal("missing pinned Community client")
		}
		peer = interopPeer(t)
	default:
		t.Fatal("unsupported server load mode")
	}
	settings.runID = time.Now().UTC().Format("20060102T150405.000000000Z")
	out, err := os.OpenFile(os.Getenv("OPENVPN_LOAD_JSON"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("set OPENVPN_LOAD_JSON to a new private report path")
	}
	defer out.Close()
	if mode == "serve" {
		serveExternalLoad(t, settings, out)
		return
	}
	runServerLoad(t, settings, peer, out)
}
