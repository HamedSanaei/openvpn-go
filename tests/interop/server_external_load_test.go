//go:build linux

package interop_test

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/server"
)

// The separate server exports only a synthetic client profile. Its digest
// joins these independently timed samples to external-load.sh's metadata.
func loadClientProfile(pki testkit.PKI, endpoint netip.AddrPort, network string) string {
	return fmt.Sprintf("client\ndev tun\nremote %s %d %s4\nremote-cert-tls server\nverify-x509-name %s name\n"+
		"tls-version-min 1.3\ntls-version-max 1.3\ndata-ciphers AES-256-GCM\nreneg-sec 0\n",
		endpoint.Addr(), endpoint.Port(), network, testkit.TestServerName) + profilePKI(pki)
}

// A UDP session can outlive its driver by a full idle timeout. Require
// traffic from each authenticated lease throughout the last driver window.
// Only the separate server role tracks timestamps, bounded by the lease pool.
type finalWindowProgress struct {
	window uint32
	mu     sync.Mutex
	peers  map[netip.Addr][2]time.Time
}

func (p *finalWindowProgress) observe(peer netip.Addr, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	span := p.peers[peer]
	if span[0].IsZero() {
		span[0] = now
	}
	span[1] = now
	p.peers[peer] = span
}

// The driver reserves one timeout before the end of a window, and
// a preceding batch may take one timeout plus its pacing delay.
func minimumDriverSpan(s loadSettings) time.Duration {
	return s.duration - 2*loadBatchTimeout - s.pause
}

func (p *finalWindowProgress) complete(peers []server.SessionSnapshot, required time.Duration) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if required <= 0 {
		return false
	}
	for _, peer := range peers {
		span := p.peers[peer.IPv4]
		if span[1].Sub(span[0]) < required {
			return false
		}
	}
	return len(peers) > 0 && len(p.peers) == len(peers)
}

// These counters cover the whole network namespace, not just the lab socket.
func recordKernelUDPDelta(row map[string]any, before, after loadSample) error {
	for key, pair := range map[string][2]uint64{
		"kernel_udp_input_errors":          {before.KernelUDPErrors, after.KernelUDPErrors},
		"kernel_udp_receive_buffer_errors": {before.KernelUDPReadDrops, after.KernelUDPReadDrops},
		"kernel_udp_send_buffer_errors":    {before.KernelUDPWriteDrops, after.KernelUDPWriteDrops},
	} {
		if pair[1] < pair[0] {
			return fmt.Errorf("%s reset", key)
		}
		row[key] = pair[1] - pair[0]
	}
	return nil
}

func serveExternalLoad(t *testing.T, settings loadSettings, out *os.File) {
	t.Helper()
	endpoint, err := netip.ParseAddrPort(os.Getenv("OPENVPN_SERVER_LOAD_LISTEN"))
	if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 || !(endpoint.Addr().IsPrivate() || endpoint.Addr().IsLoopback()) {
		t.Fatal("set OPENVPN_SERVER_LOAD_LISTEN to an isolated lab IPv4 address and port")
	}
	required := minimumDriverSpan(settings)
	if required <= 0 {
		t.Fatal("server window must exceed two batch timeouts plus OPENVPN_LOAD_PAUSE_US")
	}
	planned := settings.warmup + settings.duration*time.Duration(settings.windows)
	pki := testkit.NewPKIForDuration(t, planned+2*time.Hour)
	finals := make(chan server.SessionSnapshot, settings.sessions)
	progress := &finalWindowProgress{window: uint32(settings.windows), peers: make(map[netip.Addr][2]time.Time)}
	var previous loadSample
	if settings.network == "udp" && !readLoadResources(t, &previous) {
		t.Fatal("server kernel UDP counter baseline unavailable")
	}
	srv, _, wait, buffer := startLoadServer(t, settings, pki, endpoint.String(), progress, func(s server.SessionSnapshot) {
		select {
		case finals <- s:
		default: // A replacement is already fatal. Never block server shutdown.
		}
	})
	body := loadClientProfile(pki, endpoint, settings.network)
	file, err := os.OpenFile(out.Name()+".client.ovpn", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("use a fresh private output directory")
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(body)
	if closeErr := file.Close(); err != nil || closeErr != nil {
		t.Fatal("cannot save disposable profile")
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	t.Logf("client profile ready, sha256=%s", digest)

	deadline := time.Now().Add(5 * time.Minute)
	var initial []server.SessionSnapshot
	for {
		initial = srv.Sessions()
		if len(initial) == settings.sessions && !slices.ContainsFunc(initial, func(s server.SessionSnapshot) bool { return !s.Online }) {
			break
		}
		if len(finals) > 0 || time.Now().After(deadline) {
			t.Fatal("external peers failed to become ready together")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Capture all packets since admission, including those that arrived
	// while polling for readiness. Take a final delta through peer shutdown.
	for i, s := range initial {
		initial[i] = server.SessionSnapshot{ID: s.ID, Online: true}
	}
	baseline := serverLoadBaseline{sessions: initial}
	first := baseline
	start := time.Now()
	last := start
	cpu := processLoadCPU(t)
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	enc := json.NewEncoder(out)
	sequence := 0
	emit := func(sessions []server.SessionSnapshot, final bool) {
		now := time.Now()
		after := serverLoadBaseline{sessions: sessions, stats: srv.Stats(), final: final}
		counts, err := baseline.delta(after)
		if err != nil {
			t.Fatal(err)
		}
		var resources loadSample
		if !readLoadResources(t, &resources) && buffer != nil {
			t.Fatal("server kernel UDP counters unavailable")
		}
		cpuNow := processLoadCPU(t)
		var current runtime.MemStats
		runtime.ReadMemStats(&current)
		sequence++
		row := map[string]any{
			"server_telemetry_schema": 2, "sequence": sequence,
			"windows": settings.windows, "window_seconds": int(settings.duration / time.Second),
			"warmup_seconds": int(settings.warmup / time.Second), "pause_us": int(settings.pause / time.Microsecond),
			"profile_sha256": digest, "network": settings.network, "echo_addr": serverLoadEcho.String(),
			"go_version": runtime.Version(), "goarch": runtime.GOARCH, "gomaxprocs": runtime.GOMAXPROCS(0),
			"sessions": settings.sessions, "rekey_seconds": int(settings.rekey / time.Second),
			"started_at": last.UTC(), "finished_at": now.UTC(), "final": final, "server": counts,
			"cpu_seconds": cpuNow - cpu, "allocations": current.Mallocs - mem.Mallocs,
			"allocated_bytes": current.TotalAlloc - mem.TotalAlloc, "rss_bytes": resources.RSS,
			"heap_bytes": resources.Heap, "goroutines": resources.Goroutines, "fds": resources.FDs,
		}
		if resources.RSS == 0 {
			t.Fatal("server RSS unavailable")
		}
		if buffer != nil {
			row["udp_rcvbuf_requested_bytes"] = buffer.Requested
			row["udp_rcvbuf_effective_bytes"] = buffer.Effective
			if err := recordKernelUDPDelta(row, previous, resources); err != nil {
				t.Fatal(err)
			}
			previous = resources
		}
		if final {
			// Never persist a completion marker before validating the run.
			total, err := first.delta(after)
			if err != nil {
				t.Fatal(err)
			}
			if err := total.validate(settings); err != nil {
				t.Fatal(err)
			}
			row["total"] = total
		}
		if enc.Encode(row) != nil || out.Sync() != nil {
			t.Fatal("failed to write server telemetry")
		}
		baseline, last, cpu, mem = after, now, cpuNow, current
	}

	ticks := time.NewTicker(settings.duration)
	defer ticks.Stop()
	// Allow the driver's bounded drains and the server's dead-peer timeout.
	timeout := time.NewTimer(planned + time.Duration(settings.windows+1)*loadLateResponseGrace + 2*time.Minute)
	defer timeout.Stop()
	var closed []server.SessionSnapshot
	for len(closed) < settings.sessions {
		select {
		case <-ticks.C:
			current := srv.Sessions()
			if len(current) == settings.sessions && !slices.ContainsFunc(current, func(s server.SessionSnapshot) bool { return !s.Online }) {
				emit(current, false)
			}
		case s := <-finals:
			ticks.Stop()
			if time.Since(start)+time.Second < planned {
				t.Fatal("external session closed before the workload completed")
			}
			closed = append(closed, s)
		case <-timeout.C:
			t.Fatal("missing external peer termination")
		}
	}
	slices.SortFunc(closed, func(a, b server.SessionSnapshot) int {
		return cmp.Compare(a.ID, b.ID)
	})
	if !progress.complete(closed, required) {
		t.Fatal("insufficient per-peer traffic in final driver window")
	}
	if err := stopLoadServer(srv, wait); err != nil {
		t.Fatal(err)
	}
	emit(closed, true)
}
