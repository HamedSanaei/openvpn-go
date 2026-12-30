//go:build linux

package interop_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
	"golang.org/x/sys/unix"
)

type loadSettings struct {
	network, workload                      string
	runID                                  string
	sessions, windows, batch, restartEvery int
	duration, warmup, rekey, pause         time.Duration
	managed                                bool
}

type loadSample struct {
	Window                 int           `json:"window"`
	Network                string        `json:"network"`
	Workload               string        `json:"workload"`
	Sessions               int           `json:"sessions"`
	Batch                  int           `json:"window_packets"`
	ConfiguredSeconds      int           `json:"configured_seconds"`
	WarmupSeconds          int           `json:"warmup_seconds"`
	ExpectedWindows        int           `json:"expected_windows"`
	PauseUS                int           `json:"pause_us"`
	RestartEvery           int           `json:"restart_every"`
	RekeySeconds           int           `json:"rekey_seconds"`
	LateResponseGraceMS    int           `json:"late_response_grace_ms"`
	RunID                  string        `json:"run_id,omitempty"`
	StartedAt              string        `json:"started_at,omitempty"`
	FinishedAt             string        `json:"finished_at,omitempty"`
	Managed                bool          `json:"managed,omitempty"`
	Seconds                float64       `json:"seconds"`
	Sent                   uint64        `json:"sent"`
	Received               uint64        `json:"received"`
	LateResponses          uint64        `json:"late_responses"`
	UnmatchedAfterDrain    uint64        `json:"unmatched_after_drain"`
	CapHits                int           `json:"cap_hits,omitempty"`
	PayloadBytes           uint64        `json:"payload_bytes"`
	ReceivedBySize         [3]uint64     `json:"received_by_size"`
	P50                    time.Duration `json:"p50_ns"`
	P95                    time.Duration `json:"p95_ns"`
	P99                    time.Duration `json:"p99_ns"`
	CPUSeconds             float64       `json:"driver_cpu_seconds"`
	Allocations            uint64        `json:"driver_allocations"`
	AllocatedBytes         uint64        `json:"driver_allocated_bytes"`
	Heap                   uint64        `json:"heap_bytes"`
	Stack                  uint64        `json:"stack_bytes"`
	RSS                    uint64        `json:"rss_bytes"`
	GC                     uint32        `json:"gc_cycles"`
	GCPause                uint64        `json:"gc_pause_ns"`
	Goroutines             int           `json:"goroutines"`
	FDs                    int           `json:"fds"`
	QueueDrops             uint64        `json:"queue_drops"`
	QueueHighWater         uint64        `json:"queue_high_water"`
	StageSchema            int           `json:"stage_schema"`
	StageResets            int           `json:"stage_resets"`
	WriteAccepted          uint64        `json:"write_accepted"`
	WriteDeadlineExits     uint64        `json:"write_deadline_exits"`
	WriteCanceled          uint64        `json:"write_canceled"`
	WriteErrors            uint64        `json:"write_errors"`
	ReadDeadlineExits      uint64        `json:"read_deadline_exits"`
	DrainDeadlineExits     uint64        `json:"drain_deadline_exits"`
	ReadCanceled           uint64        `json:"read_canceled"`
	ReadErrors             uint64        `json:"read_errors"`
	UnmatchedResponses     uint64        `json:"unmatched_responses"`
	PendingCapRejections   uint64        `json:"pending_cap_rejections"`
	SessionWriteSuccesses  uint64        `json:"session_write_successes"`
	DeliveredToApplication uint64        `json:"delivered_to_application"`
	DropSchema             int           `json:"drop_schema"`
	EarlyRekeyDrops        uint64        `json:"early_rekey_drops"`
	PacketDrops            uint64        `json:"packet_drops"`
	InvalidPayloadDrops    uint64        `json:"invalid_payload_drops"`
	OversizedPayloadDrops  uint64        `json:"oversized_payload_drops"`
	IPv6PolicyDrops        uint64        `json:"ipv6_policy_drops"`
	FragmentRejectedDrops  uint64        `json:"fragment_rejected_drops"`
	FragmentExpiredDrops   uint64        `json:"fragment_expired_drops"`
	FragmentOverflowDrops  uint64        `json:"fragment_overflow_drops"`
	ControlLaneOverflow    uint64        `json:"control_lane_overflow"`
	TransportShortBuffer   uint64        `json:"transport_short_buffer"`
	TransportOversize      uint64        `json:"transport_oversize"`
	TransportEmpty         uint64        `json:"transport_empty"`
	MalformedHeader        uint64        `json:"malformed_header"`
	UnexpectedDataFormat   uint64        `json:"unexpected_data_format"`
	DropResets             int           `json:"drop_resets"`
	Connections            uint64        `json:"connections"`
	Rekeys                 uint64        `json:"recent_rekeys"`
	SilentTunnels          int           `json:"silent_tunnels"`
	FailedTunnels          int           `json:"failed_tunnels"`
	MinTunnelEchoes        uint64        `json:"min_tunnel_echoes"`
	MaxTunnelEchoes        uint64        `json:"max_tunnel_echoes"`
	RecoveryP50            time.Duration `json:"recovery_p50_ns,omitempty"`
	RecoveryP95            time.Duration `json:"recovery_p95_ns,omitempty"`
	RecoveryP99            time.Duration `json:"recovery_p99_ns,omitempty"`
	KernelUDPErrors        uint64        `json:"kernel_udp_input_errors"`
	KernelUDPReadDrops     uint64        `json:"kernel_udp_receive_buffer_errors"`
	KernelUDPWriteDrops    uint64        `json:"kernel_udp_send_buffer_errors"`
}

var loadDropJSONFields = []string{
	"early_rekey_drops", "packet_drops", "invalid_payload_drops", "oversized_payload_drops",
	"ipv6_policy_drops", "fragment_rejected_drops", "fragment_expired_drops",
	"fragment_overflow_drops", "control_lane_overflow", "transport_short_buffer",
	"transport_oversize", "transport_empty", "malformed_header", "unexpected_data_format",
}

// Legacy baseline checkouts do not have the new client.Stats fields. Keep
// legacy rows free of new drop fields so the evidence validator can distinguish
// unavailable counters from observed zeroes.
func (s loadSample) MarshalJSON() ([]byte, error) {
	type plain loadSample
	raw, err := json.Marshal(plain(s))
	if err != nil || s.DropSchema != 0 {
		return raw, err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return nil, err
	}
	for _, key := range loadDropJSONFields {
		delete(fields, key)
	}
	delete(fields, "drop_resets")
	return json.Marshal(fields)
}

const loadLatencyBuckets = 384

type loadHistogram [loadLatencyBuckets]uint64

var loadLatencyBounds = func() [loadLatencyBuckets]time.Duration {
	var bounds [loadLatencyBuckets]time.Duration
	bound := time.Microsecond
	for i := range bounds {
		bounds[i] = bound
		bound += bound / 16
	}
	return bounds
}()

func (h *loadHistogram) observe(d time.Duration) {
	i := sort.Search(len(h), func(i int) bool { return d <= loadLatencyBounds[i] })
	h[min(i, len(h)-1)]++
}

func (h *loadHistogram) percentile(total, percent uint64) time.Duration {
	target := (total*percent + 99) / 100
	var count uint64
	for i, n := range h {
		count += n
		if count >= target {
			return loadLatencyBounds[i]
		}
	}
	return 0
}

type loadTunnel struct {
	client           *client.Client
	app              transport.PacketConn
	managedAddress   func() netip.Addr
	managedStatus    func() (client.Stats, bool)
	lastRekeyStarted time.Time
}

func (t loadTunnel) address() netip.Addr {
	if t.managedAddress != nil {
		return t.managedAddress()
	}
	info, _ := t.client.ControlInfo()
	return info.TunnelIP
}

type loadDropCounters struct {
	earlyRekey, packet, invalidPayload, oversizedPayload, ipv6Policy uint64
	fragmentRejected, fragmentExpired, fragmentOverflow              uint64
	controlOverflow, transportShort, transportOversize               uint64
	transportEmpty, malformedHeader, unexpectedDataFormat            uint64
}

var loadDropStatsFields = []string{
	"InvalidPayloadDrops", "OversizedPayloadDrops", "IPv6PolicyDrops", "FragmentRejectedDrops",
	"FragmentExpiredDrops", "FragmentOverflowDrops", "ControlLaneOverflow", "TransportShortBuffer",
	"TransportOversize", "TransportEmpty", "MalformedHeader", "UnexpectedDataFormat",
}

func loadDropSnapshot(stats client.Stats) (loadDropCounters, int, error) {
	counters := loadDropCounters{earlyRekey: stats.EarlyRekeyDrops, packet: stats.PacketDrops}
	targets := []*uint64{
		&counters.invalidPayload, &counters.oversizedPayload, &counters.ipv6Policy,
		&counters.fragmentRejected, &counters.fragmentExpired, &counters.fragmentOverflow,
		&counters.controlOverflow, &counters.transportShort, &counters.transportOversize,
		&counters.transportEmpty, &counters.malformedHeader, &counters.unexpectedDataFormat,
	}
	value := reflect.ValueOf(stats)
	found := 0
	for i, name := range loadDropStatsFields {
		field := value.FieldByName(name)
		if !field.IsValid() {
			continue
		}
		found++
		if field.Kind() != reflect.Uint64 {
			return loadDropCounters{}, 0, fmt.Errorf("client.Stats.%s is not uint64", name)
		}
		*targets[i] = field.Uint()
	}
	switch found {
	case 0:
		return counters, 0, nil
	case len(loadDropStatsFields):
		return counters, 1, nil
	default:
		return loadDropCounters{}, 0, fmt.Errorf("client.Stats has partial drop fields (%d/%d)", found, len(loadDropStatsFields))
	}
}

func loadDropCapability() (int, error) {
	_, schema, err := loadDropSnapshot(client.Stats{})
	return schema, err
}

func (d loadDropCounters) delta(before loadDropCounters) (loadDropCounters, bool) {
	after := []uint64{d.earlyRekey, d.packet, d.invalidPayload, d.oversizedPayload, d.ipv6Policy,
		d.fragmentRejected, d.fragmentExpired, d.fragmentOverflow, d.controlOverflow,
		d.transportShort, d.transportOversize, d.transportEmpty, d.malformedHeader, d.unexpectedDataFormat}
	prior := []uint64{before.earlyRekey, before.packet, before.invalidPayload, before.oversizedPayload,
		before.ipv6Policy, before.fragmentRejected, before.fragmentExpired, before.fragmentOverflow,
		before.controlOverflow, before.transportShort, before.transportOversize, before.transportEmpty,
		before.malformedHeader, before.unexpectedDataFormat}
	for i := range after {
		if after[i] < prior[i] {
			return loadDropCounters{}, false
		}
		after[i] -= prior[i]
	}
	return loadDropCounters{
		earlyRekey: after[0], packet: after[1], invalidPayload: after[2], oversizedPayload: after[3],
		ipv6Policy: after[4], fragmentRejected: after[5], fragmentExpired: after[6], fragmentOverflow: after[7],
		controlOverflow: after[8], transportShort: after[9], transportOversize: after[10],
		transportEmpty: after[11], malformedHeader: after[12], unexpectedDataFormat: after[13],
	}, true
}

func (sample *loadSample) addDrops(drops loadDropCounters) {
	sample.EarlyRekeyDrops += drops.earlyRekey
	sample.PacketDrops += drops.packet
	sample.InvalidPayloadDrops += drops.invalidPayload
	sample.OversizedPayloadDrops += drops.oversizedPayload
	sample.IPv6PolicyDrops += drops.ipv6Policy
	sample.FragmentRejectedDrops += drops.fragmentRejected
	sample.FragmentExpiredDrops += drops.fragmentExpired
	sample.FragmentOverflowDrops += drops.fragmentOverflow
	sample.ControlLaneOverflow += drops.controlOverflow
	sample.TransportShortBuffer += drops.transportShort
	sample.TransportOversize += drops.transportOversize
	sample.TransportEmpty += drops.transportEmpty
	sample.MalformedHeader += drops.malformedHeader
	sample.UnexpectedDataFormat += drops.unexpectedDataFormat
}

func TestLoadSampleDropSchemaSerialization(t *testing.T) {
	keys := func(sample loadSample) map[string]json.RawMessage {
		t.Helper()
		raw, err := json.Marshal(sample)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatal(err)
		}
		return fields
	}
	legacy := keys(loadSample{Window: 1, DropSchema: 0})
	if string(legacy["drop_schema"]) != "0" {
		t.Fatalf("schema-0 row = %s", legacy["drop_schema"])
	}
	for _, key := range append(append([]string(nil), loadDropJSONFields...), "drop_resets") {
		if _, exists := legacy[key]; exists {
			t.Fatalf("schema-0 row fabricated %s", key)
		}
	}
	full := keys(loadSample{Window: 1, DropSchema: 1})
	if string(full["drop_schema"]) != "1" || string(full["drop_resets"]) != "0" {
		t.Fatalf("schema-1 row schema/reset = %s/%s", full["drop_schema"], full["drop_resets"])
	}
	for _, key := range loadDropJSONFields {
		if string(full[key]) != "0" {
			t.Fatalf("schema-1 row %s = %s", key, full[key])
		}
	}
}

func TestLoadTunnelStatsManagedDoneSemantics(t *testing.T) {
	stats := client.Stats{Connections: 1}
	if got, ok := loadTunnelStats(loadTunnel{managedStatus: func() (client.Stats, bool) {
		return stats, false
	}}); !ok || got.Connections != 1 {
		t.Fatalf("active managed tunnel = (%+v, %t)", got, ok)
	}
	if _, ok := loadTunnelStats(loadTunnel{managedStatus: func() (client.Stats, bool) {
		return stats, true
	}}); ok {
		t.Fatal("finished managed tunnel passed the active snapshot check")
	}
	if _, ok := loadTunnelStats(loadTunnel{}); ok {
		t.Fatal("nil direct client passed the snapshot check")
	}
	if _, ok := loadTunnelStats(loadTunnel{client: new(client.Client)}); !ok {
		t.Fatal("direct client did not provide a snapshot")
	}
}

func TestLoadDropCounterDeltasAndReset(t *testing.T) {
	before := loadDropCounters{earlyRekey: 1, packet: 2, invalidPayload: 3, oversizedPayload: 4,
		ipv6Policy: 5, fragmentRejected: 6, fragmentExpired: 7, fragmentOverflow: 8,
		controlOverflow: 9, transportShort: 10, transportOversize: 11, transportEmpty: 12,
		malformedHeader: 13, unexpectedDataFormat: 14}
	after := loadDropCounters{earlyRekey: 2, packet: 4, invalidPayload: 6, oversizedPayload: 8,
		ipv6Policy: 10, fragmentRejected: 12, fragmentExpired: 14, fragmentOverflow: 16,
		controlOverflow: 18, transportShort: 20, transportOversize: 22, transportEmpty: 24,
		malformedHeader: 26, unexpectedDataFormat: 28}
	delta, ok := after.delta(before)
	if !ok || delta.earlyRekey != 1 || delta.packet != 2 || delta.controlOverflow != 9 ||
		delta.unexpectedDataFormat != 14 {
		t.Fatalf("drop delta = (%+v, %t)", delta, ok)
	}
	after.fragmentExpired = before.fragmentExpired - 1
	if _, ok := after.delta(before); ok {
		t.Fatal("counter reset was accepted as a delta")
	}
}

func loadTunnelStats(tunnel loadTunnel) (client.Stats, bool) {
	if tunnel.managedStatus != nil {
		stats, done := tunnel.managedStatus()
		return stats, !done
	}
	if tunnel.client == nil {
		return client.Stats{}, false
	}
	return tunnel.client.Stats(), true
}

func newRekeysSince(reports []client.RekeyReport, after time.Time) (int, time.Time) {
	count, latest := 0, after
	for _, report := range reports {
		if !report.Started.After(after) {
			continue
		}
		if report.Code == "" {
			count++
		}
		if report.Started.After(latest) {
			latest = report.Started
		}
	}
	return count, latest
}

func TestNewRekeysSinceCountsOnlyNewReports(t *testing.T) {
	base := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	reports := []client.RekeyReport{
		{Started: base.Add(time.Second)},
		{Started: base.Add(2 * time.Second), Code: "rejected"},
		{Started: base.Add(3 * time.Second)},
	}
	count, cursor := newRekeysSince(reports, time.Time{})
	if count != 2 || !cursor.Equal(base.Add(3*time.Second)) {
		t.Fatalf("first window = (%d, %s), want (2, %s)", count, cursor, base.Add(3*time.Second))
	}
	count, next := newRekeysSince(reports, cursor)
	if count != 0 || !next.Equal(cursor) {
		t.Fatalf("second window repeated historical rekeys: (%d, %s)", count, next)
	}
	reports = append(reports, client.RekeyReport{Started: base.Add(4 * time.Second)})
	count, next = newRekeysSince(reports, cursor)
	if count != 1 || !next.Equal(base.Add(4*time.Second)) {
		t.Fatalf("new window rekey = (%d, %s), want (1, %s)", count, next, base.Add(4*time.Second))
	}
}

// Older baselines can run the overlaid direct-client harness without importing
// manager APIs added after those revisions.
var startManagedLoad func(*testing.T, []loadTunnel) func(int, client.Config)

var waitManagedLoad func(*testing.T, []loadTunnel)

type loadTunnelCounters struct {
	sent, received uint64
}

type loadTraffic struct {
	sent, received, payload uint64
	receivedBySize          [3]uint64
	latency                 loadHistogram
	failed                  bool
	capHit                  bool
	firstResponse           time.Time
	lateResponses           uint64
	pendingAfterDrain       uint64
	writeAccepted           uint64
	writeDeadlineExits      uint64
	writeCanceled           uint64
	writeErrors             uint64
	readDeadlineExits       uint64
	drainDeadlineExits      uint64
	readCanceled            uint64
	readErrors              uint64
	unmatchedResponses      uint64
	pendingCapRejections    uint64
}

// conserved checks structural packet accounting after drain. Harness I/O
// errors make a window unqualified, but must not hide a valid diagnostic row.
func (t *loadTraffic) conserved() error {
	if t.writeAccepted != t.sent {
		return fmt.Errorf("accepted writes = (stage=%d sent=%d)", t.writeAccepted, t.sent)
	}
	if t.sent != t.received+t.pendingAfterDrain {
		return fmt.Errorf("pending conservation failed: sent=%d received=%d pending=%d",
			t.sent, t.received, t.pendingAfterDrain)
	}
	if t.lateResponses > t.received {
		return fmt.Errorf("late responses %d exceed received replies %d", t.lateResponses, t.received)
	}
	return nil
}

func (t *loadTraffic) invariant() error {
	if err := t.conserved(); err != nil {
		return err
	}
	if t.writeErrors != 0 || t.readErrors != 0 {
		return fmt.Errorf("unexpected harness I/O errors: write=%d read=%d", t.writeErrors, t.readErrors)
	}
	return nil
}

// TestNativeLoad uses only loopback and an isolated peer. It writes one
// measurement per window so long runs leave usable samples on interruption.
func TestNativeLoad(t *testing.T) {
	if os.Getenv("OPENVPN_NATIVE_LOAD") != "1" {
		t.Skip("explicit opt-in for isolated native load testing")
	}
	interfaces, err := net.Interfaces()
	if err != nil || len(interfaces) != 1 || interfaces[0].Flags&net.FlagLoopback == 0 {
		t.Fatal("load test requires a dedicated network namespace with only loopback")
	}
	settings := loadConfig(t)
	if err := validateLoadWindows(settings, false); err != nil {
		t.Fatal(err)
	}
	var initial loadSample
	readLoadResources(t, &initial)
	outputPath := os.Getenv("OPENVPN_LOAD_JSON")
	output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("could not create private load report")
	}
	defer output.Close()
	encoder := json.NewEncoder(output)
	dropSchema, err := loadDropCapability()
	if err != nil {
		t.Fatal(err)
	}
	schemaRecord, err := json.Marshal(map[string]int{"schema": dropSchema, "stage_schema": 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(outputPath+".drop-schema.json", schemaRecord, 0600); err != nil {
		t.Fatal("could not record native-load drop capability")
	}
	t.Cleanup(func() {
		runtime.GC()
		var final loadSample
		readLoadResources(t, &final)
		raw, err := json.Marshal(map[string]map[string]uint64{
			"initial": {"heap_bytes": initial.Heap, "stack_bytes": initial.Stack, "rss_bytes": initial.RSS,
				"fds": uint64(initial.FDs), "goroutines": uint64(initial.Goroutines)},
			"after_cleanup": {"heap_bytes": final.Heap, "stack_bytes": final.Stack, "rss_bytes": final.RSS,
				"fds": uint64(final.FDs), "goroutines": uint64(final.Goroutines)},
		})
		if err != nil || os.WriteFile(outputPath+".cleanup.json", raw, 0600) != nil {
			t.Error("could not write cleanup measurements")
		}
	})
	binaryPath := interopPeer(t)
	pki := nativeLoadPKI(t, settings)
	f := makePKIFixture(t, binaryPath, pki)
	probe := os.Getenv("OPENVPN_LOAD_CONSTRAINTS")
	if probe != "" {
		f.binary = os.Getenv("OPENVPN_LOAD_PEER_WRAPPER")
	}
	var constraints []byte
	checkConstraints := func() {
		if probe == "" {
			return
		}
		peerPID, err := os.ReadFile(outputPath + ".peer-pid")
		if err != nil {
			t.Fatal("cannot identify native-load peer")
		}
		report, err := exec.CommandContext(t.Context(), "python3", probe,
			strconv.Itoa(os.Getpid()), strings.TrimSpace(string(peerPID))).Output()
		if err != nil || !json.Valid(report) {
			t.Fatal("cannot verify native-load participant scheduling constraints")
		}
		if constraints != nil && !bytes.Equal(report, constraints) {
			t.Fatal("native-load participant scheduling changed within the run")
		}
		constraints = report
	}
	port := localPort(t, settings.network)
	startPeer := func() func() {
		args := serverArgs(port, settings.network, "tls", false, "--dev", "tun-load", "--duplicate-cn",
			"--max-clients", strconv.Itoa(settings.sessions), "--keepalive", "1", "4", "--verb", "1")
		if settings.network == "tcp" {
			args = append(args, "--tcp-nodelay")
		}
		for i, value := range args {
			if value == "--server" {
				args[i+2] = "255.255.252.0"
				break
			}
		}
		stop, _ := f.launchArgs(t, args)
		configureLink(t, "tun-load", "10.49.0.1/22")
		return stop
	}
	stop := startPeer()
	checkConstraints()
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(10, 49, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	echoDone := make(chan error, 1)
	go func() {
		var b [1400]byte
		for {
			n, from, err := echo.ReadFromUDPAddrPort(b[:])
			if err == nil {
				_, err = echo.WriteToUDPAddrPort(b[:n], from)
			}
			if err != nil {
				echoDone <- err
				return
			}
		}
	}()
	defer func() { echo.Close(); <-echoDone }()

	tunnels := make([]loadTunnel, settings.sessions)
	start := func(index int, cfg client.Config) {
		tunnels[index].client, tunnels[index].app = connectData(t, cfg)
	}
	if settings.managed {
		if startManagedLoad == nil {
			t.Fatal("this revision does not support the managed load workload")
		}
		start = startManagedLoad(t, tunnels)
	}
	for i := range tunnels {
		cfg := f.config(pki, settings.network, "tls", port, false)
		cfg.RekeyInterval = settings.rekey
		cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, InitialBackoff: 100 * time.Millisecond, MaxBackoff: time.Second}
		start(i, cfg)
	}
	if settings.managed {
		waitManagedLoad(t, tunnels)
	}
	t.Logf("workload ready: network=%s tunnels=%d windows=%d", settings.network, settings.sessions, settings.windows)
	if settings.warmup != 0 {
		warmup := runLoadWindow(t, settings, tunnels, echo.LocalAddr().(*net.UDPAddr).AddrPort(), settings.warmup, 0, time.Time{})
		if err := validateLoadWarmup(warmup); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= settings.windows; i++ {
		var restarting time.Time
		if settings.restartEvery != 0 && i > 1 && (i-1)%settings.restartEvery == 0 {
			stop()
			time.Sleep(5 * time.Second)
			restarting = time.Now()
			stop = startPeer()
		}
		sample := runLoadWindow(t, settings, tunnels, echo.LocalAddr().(*net.UDPAddr).AddrPort(), settings.duration, i, restarting)
		checkConstraints()
		if err := encoder.Encode(sample); err != nil {
			t.Fatal(err)
		}
		if sample.Received == 0 || sample.Received > sample.Sent || sample.P99 == 0 ||
			sample.FailedTunnels != 0 || sample.CapHits != 0 {
			t.Fatal("invalid, resource-limited or empty load sample")
		}
	}
	if constraints != nil && os.WriteFile(outputPath+".constraints.json", constraints, 0600) != nil {
		t.Fatal("could not save native-load scheduling constraints")
	}
}

// Kept optional when this harness is overlaid on an older comparison revision.
var longLoadPKI func(*testing.T, time.Duration) testkit.PKI

func nativeLoadPKI(t *testing.T, settings loadSettings) testkit.PKI {
	t.Helper()
	planned := time.Duration(settings.windows)*settings.duration + settings.warmup
	if settings.restartEvery != 0 {
		planned += time.Duration((settings.windows-1)/settings.restartEvery) * 10 * time.Second
	}
	if planned <= 30*time.Minute {
		return testkit.NewPKI(t)
	}
	if longLoadPKI == nil {
		t.Fatal("this revision does not support the synthetic certificate lifetime required for a long run")
	}
	return longLoadPKI(t, planned+2*time.Hour)
}

func loadConfig(t *testing.T) loadSettings {
	t.Helper()
	integer := func(name string, fallback, minValue, maxValue int) int {
		if value := os.Getenv("OPENVPN_LOAD_" + name); value != "" {
			n, err := strconv.Atoi(value)
			if err != nil || n < minValue || n > maxValue {
				t.Fatalf("invalid OPENVPN_LOAD_%s", name)
			}
			return n
		}
		return fallback
	}
	settings := loadSettings{
		sessions: integer("SESSIONS", 1, 1, 1000), windows: integer("WINDOWS", 3, 1, 2000),
		batch: integer("BATCH", 4, 1, 8), restartEvery: integer("RESTART_EVERY", 0, 0, 720),
		duration: time.Duration(integer("SECONDS", 3, 1, 3600)) * time.Second,
		warmup:   time.Duration(integer("WARMUP", 1, 0, 600)) * time.Second,
		rekey:    time.Duration(integer("REKEY", 0, 0, 3600)) * time.Second,
		pause:    time.Duration(integer("PAUSE_US", 0, 0, 1000000)) * time.Microsecond,
		network:  os.Getenv("OPENVPN_LOAD_NETWORK"), workload: os.Getenv("OPENVPN_LOAD_PACKETS"),
		managed: integer("MANAGED", 0, 0, 1) == 1,
	}
	if settings.network == "" {
		settings.network = "udp"
	}
	if settings.workload == "" {
		settings.workload = "mixed"
	}
	if (settings.network != "tcp" && settings.network != "udp") ||
		(settings.workload != "mixed" && settings.workload != "64" && settings.workload != "256" && settings.workload != "1400") ||
		time.Duration(settings.windows)*settings.duration > 72*time.Hour {
		t.Fatal("unsupported native load settings")
	}
	return settings
}

// validateLoadWindows keeps native comparison input within the native gate's
// 720-window schema while allowing the external soak up to 2,000 windows.
func validateLoadWindows(settings loadSettings, external bool) error {
	if settings.windows < 1 || settings.windows > 2000 {
		return fmt.Errorf("load windows must be between 1 and 2000")
	}
	if !external && settings.windows > 720 {
		return fmt.Errorf("native load comparison supports at most 720 windows")
	}
	if time.Duration(settings.windows)*settings.duration > 72*time.Hour {
		return fmt.Errorf("load measurement must not exceed 72 hours")
	}
	return nil
}

// validateLoadWarmup enforces the shared warmup validity policy for both
// native and external load callers without imposing measured throughput or
// latency thresholds.
func validateLoadWarmup(sample loadSample) error {
	if sample.CapHits == 0 && sample.FailedTunnels == 0 {
		return nil
	}
	return fmt.Errorf("load warmup failed: cap_hits=%d failed_tunnels=%d stage_resets=%d drop_resets=%d write_errors=%d read_errors=%d",
		sample.CapHits, sample.FailedTunnels, sample.StageResets, sample.DropResets, sample.WriteErrors, sample.ReadErrors)
}

func runLoadWindow(t *testing.T, settings loadSettings, tunnels []loadTunnel, echo netip.AddrPort, duration time.Duration, window int, restarting time.Time) loadSample {
	t.Helper()
	traffic := make([]loadTraffic, len(tunnels))
	var workers sync.WaitGroup
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	dropBaselines := make([]loadDropCounters, len(tunnels))
	counterBaselines := make([]loadTunnelCounters, len(tunnels))
	dropSchema := -1
	for i, tunnel := range tunnels {
		stats, ok := loadTunnelStats(tunnel)
		if !ok {
			t.Fatalf("load tunnel %d has no statistics before the window", i)
		}
		counters, schema, err := loadDropSnapshot(stats)
		if err != nil {
			t.Fatal(err)
		}
		if dropSchema == -1 {
			dropSchema = schema
		} else if dropSchema != schema {
			t.Fatal("load tunnels expose inconsistent drop counter schemas")
		}
		dropBaselines[i] = counters
		counterBaselines[i] = loadTunnelCounters{sent: stats.PacketsSent, received: stats.PacketsReceived}
	}
	ctx, cancel := context.WithTimeout(t.Context(), duration)
	defer cancel()
	cpu := processLoadCPU(t)
	start := time.Now()
	for i, tunnel := range tunnels {
		workers.Go(func() { loadLoop(ctx, settings, tunnel, echo, window, &traffic[i]) })
	}
	workers.Wait()
	<-ctx.Done()
	finished := time.Now()
	sample := loadSample{Window: window, Network: settings.network, Workload: settings.workload, Sessions: len(tunnels),
		Managed: settings.managed, MinTunnelEchoes: ^uint64(0),
		Batch: settings.batch, ConfiguredSeconds: int(duration / time.Second), RestartEvery: settings.restartEvery,
		WarmupSeconds: int(settings.warmup / time.Second), ExpectedWindows: settings.windows,
		PauseUS:      int(settings.pause / time.Microsecond),
		RekeySeconds: int(settings.rekey / time.Second), LateResponseGraceMS: int(loadLateResponseGrace / time.Millisecond),
		DropSchema: dropSchema, StageSchema: 1, RunID: settings.runID, StartedAt: start.UTC().Format(time.RFC3339Nano),
		FinishedAt: finished.UTC().Format(time.RFC3339Nano), Seconds: finished.Sub(start).Seconds(),
		CPUSeconds: processLoadCPU(t) - cpu}
	runtime.ReadMemStats(&after)
	sample.Allocations, sample.AllocatedBytes = after.Mallocs-before.Mallocs, after.TotalAlloc-before.TotalAlloc
	var histogram, recovery loadHistogram
	var recovered uint64
	for i, result := range traffic {
		sample.Sent += result.sent
		sample.Received += result.received
		sample.LateResponses += result.lateResponses
		sample.UnmatchedAfterDrain += result.pendingAfterDrain
		if result.capHit {
			sample.CapHits++
		}
		sample.WriteDeadlineExits += result.writeDeadlineExits
		sample.WriteCanceled += result.writeCanceled
		sample.WriteErrors += result.writeErrors
		sample.ReadDeadlineExits += result.readDeadlineExits
		sample.DrainDeadlineExits += result.drainDeadlineExits
		sample.ReadCanceled += result.readCanceled
		sample.ReadErrors += result.readErrors
		sample.UnmatchedResponses += result.unmatchedResponses
		sample.PendingCapRejections += result.pendingCapRejections
		sample.PayloadBytes += result.payload
		for j, count := range result.receivedBySize {
			sample.ReceivedBySize[j] += count
		}
		sample.MinTunnelEchoes = min(sample.MinTunnelEchoes, result.received)
		sample.MaxTunnelEchoes = max(sample.MaxTunnelEchoes, result.received)
		for j, count := range result.latency {
			histogram[j] += count
		}
		connection := tunnels[i]
		var stats client.Stats
		if connection.managedStatus != nil {
			var done bool
			stats, done = connection.managedStatus()
			result.failed = result.failed || done
		} else {
			stats = connection.client.Stats()
			count, cursor := newRekeysSince(connection.client.RekeyReports(), connection.lastRekeyStarted)
			sample.Rekeys += uint64(count)
			tunnels[i].lastRekeyStarted = cursor
		}
		if stats.PacketsSent < counterBaselines[i].sent || stats.PacketsReceived < counterBaselines[i].received {
			sample.StageResets++
			result.failed = true
		} else {
			sample.SessionWriteSuccesses += stats.PacketsSent - counterBaselines[i].sent
			sample.DeliveredToApplication += stats.PacketsReceived - counterBaselines[i].received
		}
		afterDrops, afterSchema, err := loadDropSnapshot(stats)
		if err != nil {
			t.Fatal(err)
		}
		if afterSchema != dropSchema {
			sample.DropResets++
			result.failed = true
		} else if dropSchema == 1 {
			if delta, ok := afterDrops.delta(dropBaselines[i]); ok {
				sample.addDrops(delta)
			} else {
				sample.DropResets++
				result.failed = true
			}
		}
		sample.QueueDrops += stats.CiphertextQueue.Dropped + stats.InboundQueue.Dropped
		sample.QueueHighWater = max(sample.QueueHighWater, stats.CiphertextQueue.HighWater, stats.InboundQueue.HighWater)
		sample.Connections += stats.Connections
		if result.failed {
			sample.FailedTunnels++
		}
		if result.received == 0 {
			sample.SilentTunnels++
		} else if !restarting.IsZero() {
			recovery.observe(result.firstResponse.Sub(restarting))
			recovered++
		}
	}
	if sample.Received != 0 {
		sample.P50, sample.P95, sample.P99 = histogram.percentile(sample.Received, 50), histogram.percentile(sample.Received, 95), histogram.percentile(sample.Received, 99)
	}
	if recovered != 0 {
		sample.RecoveryP50, sample.RecoveryP95, sample.RecoveryP99 = recovery.percentile(recovered, 50), recovery.percentile(recovered, 95), recovery.percentile(recovered, 99)
	}
	if sample.CapHits != 0 {
		t.Logf("load harness safety ceiling reached for %d of %d tunnels in window %d", sample.CapHits, len(tunnels), window)
	}
	sample.WriteAccepted = sample.Sent
	if sample.Sent != sample.Received+sample.UnmatchedAfterDrain {
		t.Fatalf("window %d pending conservation failed: sent=%d received=%d pending=%d",
			window, sample.Sent, sample.Received, sample.UnmatchedAfterDrain)
	}
	if sample.LateResponses > sample.Received {
		t.Fatalf("window %d late responses %d exceed received replies %d",
			window, sample.LateResponses, sample.Received)
	}
	readLoadResources(t, &sample)
	return sample
}

// The return value reports whether all three kernel UDP counters were read.
func readLoadResources(t *testing.T, sample *loadSample) bool {
	t.Helper()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	sample.Heap, sample.Stack, sample.GC, sample.GCPause = mem.HeapAlloc, mem.StackInuse, mem.NumGC, mem.PauseTotalNs
	sample.Goroutines = runtime.NumGoroutine()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	sample.FDs = len(fds) - 1 // Exclude the descriptor used by ReadDir.
	if pages, err := os.ReadFile("/proc/self/statm"); err == nil {
		var resident uint64
		if fields := bytes.Fields(pages); len(fields) >= 2 {
			resident, _ = strconv.ParseUint(string(fields[1]), 10, 64)
		}
		sample.RSS = resident * uint64(os.Getpagesize())
	}
	if raw, err := os.ReadFile("/proc/net/snmp"); err == nil {
		var names []string
		for line := range strings.SplitSeq(string(raw), "\n") {
			if !strings.HasPrefix(line, "Udp:") {
				continue
			}
			if names == nil {
				names = strings.Fields(line)
				continue
			}
			var inputOK, receiveOK, sendOK bool
			for i, value := range strings.Fields(line) {
				if i >= len(names) {
					break
				}
				count, parseErr := strconv.ParseUint(value, 10, 64)
				switch names[i] {
				case "InErrors":
					inputOK = parseErr == nil
					sample.KernelUDPErrors = count
				case "RcvbufErrors":
					receiveOK = parseErr == nil
					sample.KernelUDPReadDrops = count
				case "SndbufErrors":
					sendOK = parseErr == nil
					sample.KernelUDPWriteDrops = count
				}
			}
			return inputOK && receiveOK && sendOK
		}
	}
	return false
}

func processLoadCPU(t *testing.T) float64 {
	t.Helper()
	var usage unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &usage); err != nil {
		t.Fatal(err)
	}
	return float64(usage.Utime.Nano()+usage.Stime.Nano()) / float64(time.Second)
}

const (
	loadBatchTimeout      = 250 * time.Millisecond
	loadLateResponseGrace = time.Second
	loadPendingLimit      = 1024
)

// Tests may lower this to exercise saturation without consuming the full lab
// safety ceiling. Production/native qualification always uses the constant.
var loadPendingCap = loadPendingLimit

type pendingLoadPacket struct {
	sentAt   time.Time
	size     int
	deadline time.Time
	source   [4]byte
}

func recordLoadReply(reply []byte, n, window int, peer [4]byte, echo netip.AddrPort,
	pending map[uint64]pendingLoadPacket, traffic *loadTraffic, arrived time.Time) (uint64, bool) {
	if n < 40 || reply[0] != 0x45 || reply[9] != 17 ||
		string(reply[12:16]) != string(peer[:]) ||
		binary.BigEndian.Uint16(reply[20:22]) != echo.Port() || binary.BigEndian.Uint16(reply[22:24]) != 26618 ||
		binary.BigEndian.Uint32(reply[28:32]) != uint32(window) {
		traffic.unmatchedResponses++
		return 0, false
	}
	id := binary.BigEndian.Uint64(reply[32:40])
	packet, ok := pending[id]
	if !ok || n != packet.size || string(reply[16:20]) != string(packet.source[:]) {
		traffic.unmatchedResponses++
		return 0, false
	}
	delete(pending, id)
	if arrived.After(packet.deadline) {
		traffic.lateResponses++
	}
	if traffic.firstResponse.IsZero() {
		traffic.firstResponse = arrived
	}
	traffic.received++
	traffic.payload += uint64(n - 28)
	switch n {
	case 64:
		traffic.receivedBySize[0]++
	case 256:
		traffic.receivedBySize[1]++
	case 1400:
		traffic.receivedBySize[2]++
	}
	traffic.latency.observe(arrived.Sub(packet.sentAt))
	return id, true
}

func TestLoadReplyAccountingTracksLateResponsesOnce(t *testing.T) {
	echo := netip.MustParseAddrPort("10.77.0.1:26619")
	peer := echo.Addr().As4()
	source := [4]byte{10, 77, 0, 2}
	sentAt := time.Unix(1, 0)
	deadline := sentAt.Add(loadBatchTimeout)
	pending := map[uint64]pendingLoadPacket{
		7: {sentAt: sentAt, size: 64, deadline: deadline, source: source},
	}
	var traffic loadTraffic
	reply := make([]byte, 64)
	reply[0], reply[9] = 0x45, 17
	copy(reply[12:16], peer[:])
	copy(reply[16:20], source[:])
	binary.BigEndian.PutUint16(reply[20:22], echo.Port())
	binary.BigEndian.PutUint16(reply[22:24], 26618)
	binary.BigEndian.PutUint32(reply[28:32], 3)
	binary.BigEndian.PutUint64(reply[32:40], 7)

	id, ok := recordLoadReply(reply, len(reply), 3, peer, echo, pending, &traffic, deadline.Add(time.Millisecond))
	if !ok || id != 7 || traffic.received != 1 || traffic.lateResponses != 1 || len(pending) != 0 {
		t.Fatalf("late response accounting = (id=%d, ok=%t, received=%d, late=%d, pending=%d)",
			id, ok, traffic.received, traffic.lateResponses, len(pending))
	}
	if _, ok := recordLoadReply(reply, len(reply), 3, peer, echo, pending, &traffic, deadline.Add(2*time.Millisecond)); ok ||
		traffic.received != 1 || traffic.lateResponses != 1 || traffic.unmatchedResponses != 1 {
		t.Fatal("duplicate response was counted more than once")
	}
}

func TestLoadReplyAccountingKeepsPendingOnWrongSize(t *testing.T) {
	echo := netip.MustParseAddrPort("10.77.0.1:26619")
	peer := echo.Addr().As4()
	source := [4]byte{10, 77, 0, 2}
	pending := map[uint64]pendingLoadPacket{
		9: {sentAt: time.Unix(1, 0), size: 64, deadline: time.Unix(2, 0), source: source},
	}
	var traffic loadTraffic
	reply := make([]byte, 65)
	reply[0], reply[9] = 0x45, 17
	copy(reply[12:16], peer[:])
	copy(reply[16:20], source[:])
	binary.BigEndian.PutUint16(reply[20:22], echo.Port())
	binary.BigEndian.PutUint16(reply[22:24], 26618)
	binary.BigEndian.PutUint32(reply[28:32], 4)
	binary.BigEndian.PutUint64(reply[32:40], 9)

	if _, ok := recordLoadReply(reply, len(reply), 4, peer, echo, pending, &traffic, time.Unix(3, 0)); ok ||
		traffic.received != 0 || len(pending) != 1 {
		t.Fatal("wrong-sized response consumed a pending request")
	}
}

type loadCapTransport struct {
	writes int
}

func (f *loadCapTransport) WritePacket(ctx context.Context, _ []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.writes++
	return nil
}

func (f *loadCapTransport) ReadPacket(context.Context, []byte) (int, error) {
	return 0, context.DeadlineExceeded
}

func (f *loadCapTransport) Close() error { return nil }

func TestLoadPendingSafetyCapStopsAdmissionAndPreservesAccounting(t *testing.T) {
	previous := loadPendingCap
	loadPendingCap = 4
	t.Cleanup(func() { loadPendingCap = previous })

	app := &loadCapTransport{}
	tunnel := loadTunnel{
		app:            app,
		managedAddress: func() netip.Addr { return netip.MustParseAddr("10.77.0.2") },
	}
	settings := loadSettings{batch: 8, workload: "mixed", network: "udp"}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var traffic loadTraffic
	loadLoop(ctx, settings, tunnel, netip.MustParseAddrPort("10.77.0.1:26619"), 1, &traffic)

	if !traffic.capHit || !traffic.failed {
		t.Fatalf("cap status = (capHit=%t failed=%t), want both true", traffic.capHit, traffic.failed)
	}
	if app.writes != loadPendingCap || traffic.sent != uint64(loadPendingCap) ||
		traffic.writeAccepted != traffic.sent {
		t.Fatalf("accepted writes = (transport=%d sent=%d stage=%d), want %d",
			app.writes, traffic.sent, traffic.writeAccepted, loadPendingCap)
	}
	if traffic.pendingCapRejections != 1 {
		t.Fatalf("pending cap rejections = %d, want 1", traffic.pendingCapRejections)
	}
	if traffic.pendingAfterDrain != uint64(loadPendingCap) || traffic.received != 0 {
		t.Fatalf("pending/received = (%d, %d), want (%d, 0)",
			traffic.pendingAfterDrain, traffic.received, loadPendingCap)
	}
	if err := traffic.invariant(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadReplyRejectsWrongWindowSourceAndSize(t *testing.T) {
	echo := netip.MustParseAddrPort("10.77.0.1:26619")
	peer := echo.Addr().As4()
	source := [4]byte{10, 77, 0, 2}
	pending := map[uint64]pendingLoadPacket{
		11: {sentAt: time.Unix(1, 0), size: 64, deadline: time.Unix(2, 0), source: source},
	}
	base := make([]byte, 64)
	base[0], base[9] = 0x45, 17
	copy(base[12:16], peer[:])
	copy(base[16:20], source[:])
	binary.BigEndian.PutUint16(base[20:22], echo.Port())
	binary.BigEndian.PutUint16(base[22:24], 26618)
	binary.BigEndian.PutUint32(base[28:32], 2)
	binary.BigEndian.PutUint64(base[32:40], 11)
	var traffic loadTraffic

	for _, test := range []struct {
		name   string
		length int
		mutate func([]byte)
	}{
		{"window", 64, func(reply []byte) { binary.BigEndian.PutUint32(reply[28:32], 1) }},
		{"source", 64, func(reply []byte) { copy(reply[16:20], []byte{10, 77, 0, 3}) }},
		{"size", 65, func([]byte) {}},
	} {
		t.Run(test.name, func(t *testing.T) {
			reply := append([]byte(nil), base...)
			if test.length > len(reply) {
				reply = append(reply, make([]byte, test.length-len(reply))...)
			}
			test.mutate(reply)
			if _, ok := recordLoadReply(reply, test.length, 2, peer, echo, pending, &traffic, time.Unix(3, 0)); ok {
				t.Fatalf("wrong %s reply matched", test.name)
			}
			if traffic.received != 0 || len(pending) != 1 {
				t.Fatalf("wrong %s reply changed accounting: received=%d pending=%d", test.name, traffic.received, len(pending))
			}
		})
	}
	if traffic.unmatchedResponses != 3 {
		t.Fatalf("unmatched responses = %d, want 3", traffic.unmatchedResponses)
	}
}

func loadTestReply(peer, source [4]byte, echo netip.AddrPort, window int, id uint64, size int) []byte {
	reply := make([]byte, size)
	reply[0], reply[9] = 0x45, 17
	copy(reply[12:16], peer[:])
	copy(reply[16:20], source[:])
	binary.BigEndian.PutUint16(reply[20:22], echo.Port())
	binary.BigEndian.PutUint16(reply[22:24], 26618)
	binary.BigEndian.PutUint32(reply[28:32], uint32(window))
	binary.BigEndian.PutUint64(reply[32:40], id)
	return reply
}

func TestLoadReplyAccountingAcceptsReorderedReplies(t *testing.T) {
	echo := netip.MustParseAddrPort("10.77.0.1:26619")
	peer := echo.Addr().As4()
	source := [4]byte{10, 77, 0, 2}
	deadline := time.Unix(2, 0)
	pending := map[uint64]pendingLoadPacket{
		1: {sentAt: time.Unix(1, 0), size: 64, deadline: deadline, source: source},
		2: {sentAt: time.Unix(1, 0), size: 64, deadline: deadline, source: source},
	}
	traffic := loadTraffic{sent: 2, writeAccepted: 2}
	for _, id := range []uint64{2, 1} {
		reply := loadTestReply(peer, source, echo, 3, id, 64)
		if got, ok := recordLoadReply(reply, len(reply), 3, peer, echo, pending, &traffic, time.Unix(1, 1)); !ok || got != id {
			t.Fatalf("reordered reply %d = (%d, %t)", id, got, ok)
		}
	}
	if traffic.received != 2 || traffic.lateResponses != 0 || traffic.unmatchedResponses != 0 ||
		len(pending) != 0 {
		t.Fatalf("reordered accounting = received %d, late %d, unmatched %d, pending %d",
			traffic.received, traffic.lateResponses, traffic.unmatchedResponses, len(pending))
	}
	if err := traffic.invariant(); err != nil {
		t.Fatal(err)
	}
}

type loadDeadlineTransport struct{}

func (f *loadDeadlineTransport) WritePacket(ctx context.Context, _ []byte) error { return ctx.Err() }

func (f *loadDeadlineTransport) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func (f *loadDeadlineTransport) Close() error { return nil }

func TestLoadExpiredPendingIsConservedWithoutCap(t *testing.T) {
	tunnel := loadTunnel{
		app:            &loadDeadlineTransport{},
		managedAddress: func() netip.Addr { return netip.MustParseAddr("10.77.0.2") },
	}
	settings := loadSettings{batch: 4, workload: "64", network: "udp"}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	var traffic loadTraffic
	loadLoop(ctx, settings, tunnel, netip.MustParseAddrPort("10.77.0.1:26619"), 1, &traffic)
	if traffic.capHit || traffic.failed {
		t.Fatalf("unexpected cap or harness failure: cap=%t failed=%t", traffic.capHit, traffic.failed)
	}
	if traffic.sent == 0 || traffic.pendingAfterDrain != traffic.sent || traffic.received != 0 {
		t.Fatalf("expired pending accounting: sent=%d pending=%d received=%d",
			traffic.sent, traffic.pendingAfterDrain, traffic.received)
	}
	if traffic.readDeadlineExits == 0 || traffic.drainDeadlineExits != 1 {
		t.Fatalf("deadline exits = read %d, drain %d", traffic.readDeadlineExits, traffic.drainDeadlineExits)
	}
	if err := traffic.invariant(); err != nil {
		t.Fatal(err)
	}
}

type loadReadCancelTransport struct {
	entered chan struct{}
	once    sync.Once
}

func (f *loadReadCancelTransport) WritePacket(ctx context.Context, _ []byte) error { return ctx.Err() }

func (f *loadReadCancelTransport) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	f.once.Do(func() { close(f.entered) })
	<-ctx.Done()
	return 0, ctx.Err()
}

func (f *loadReadCancelTransport) Close() error { return nil }

func TestLoadCancellationIsCountedAndConserved(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	app := &loadReadCancelTransport{entered: make(chan struct{})}
	tunnel := loadTunnel{
		app:            app,
		managedAddress: func() netip.Addr { return netip.MustParseAddr("10.77.0.2") },
	}
	settings := loadSettings{batch: 4, workload: "64", network: "udp"}
	var traffic loadTraffic
	done := make(chan struct{})
	go func() {
		defer close(done)
		loadLoop(ctx, settings, tunnel, netip.MustParseAddrPort("10.77.0.1:26619"), 1, &traffic)
	}()
	select {
	case <-app.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("load loop did not enter a read")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("load loop did not stop after cancellation")
	}
	if traffic.readCanceled == 0 {
		t.Fatal("cancellation was not counted")
	}
	if traffic.pendingAfterDrain != traffic.sent || traffic.received != 0 {
		t.Fatalf("cancellation accounting: sent=%d pending=%d received=%d",
			traffic.sent, traffic.pendingAfterDrain, traffic.received)
	}
	if err := traffic.invariant(); err != nil {
		t.Fatal(err)
	}
}

type loadWriteCancelTransport struct {
	cancel context.CancelFunc
}

func (f *loadWriteCancelTransport) WritePacket(context.Context, []byte) error {
	f.cancel()
	return context.Canceled
}

func (f *loadWriteCancelTransport) ReadPacket(context.Context, []byte) (int, error) {
	return 0, context.DeadlineExceeded
}

func (f *loadWriteCancelTransport) Close() error { return nil }

func TestLoadWriteCancellationIsCounted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	app := &loadWriteCancelTransport{cancel: cancel}
	tunnel := loadTunnel{
		app:            app,
		managedAddress: func() netip.Addr { return netip.MustParseAddr("10.77.0.2") },
	}
	settings := loadSettings{batch: 4, workload: "64", network: "udp"}
	var traffic loadTraffic
	loadLoop(ctx, settings, tunnel, netip.MustParseAddrPort("10.77.0.1:26619"), 1, &traffic)
	if traffic.writeCanceled != 1 || traffic.failed || traffic.sent != 0 {
		t.Fatalf("write cancellation = counted %d, failed %t, sent %d",
			traffic.writeCanceled, traffic.failed, traffic.sent)
	}
	if err := traffic.invariant(); err != nil {
		t.Fatal(err)
	}
}

func TestLoadWindowLimitsKeepNativeAndExternalSchemasAligned(t *testing.T) {
	for _, test := range []struct {
		windows  int
		external bool
		seconds  time.Duration
		ok       bool
	}{
		{720, false, time.Second, true},
		{721, false, time.Second, false},
		{1440, true, 60 * time.Second, true},
		{2000, true, 60 * time.Second, true},
		{2000, true, 130 * time.Second, false},
	} {
		settings := loadSettings{windows: test.windows, duration: test.seconds}
		err := validateLoadWindows(settings, test.external)
		if (err == nil) != test.ok {
			t.Fatalf("windows=%d external=%t seconds=%s error=%v, want ok=%t",
				test.windows, test.external, test.seconds, err, test.ok)
		}
	}
}

func loadLoop(ctx context.Context, settings loadSettings, tunnel loadTunnel, echo netip.AddrPort, window int, traffic *loadTraffic) {
	var request, reply [1400]byte
	var sequence uint64
	var source [4]byte
	pending := make(map[uint64]pendingLoadPacket, settings.batch*2)
	peer := echo.Addr().As4()
	payloads := [...]int{64, 256, 1400, 1400}
	fixed, _ := strconv.Atoi(settings.workload)
	request[0], request[8], request[9] = 0x45, 64, 17
	copy(request[16:20], peer[:])
	binary.BigEndian.PutUint16(request[20:22], 26618)
	binary.BigEndian.PutUint16(request[22:24], echo.Port())
	binary.BigEndian.PutUint32(request[28:32], uint32(window))
	var pacer *time.Timer
	if settings.pause != 0 {
		pacer = time.NewTimer(time.Hour)
		pacer.Stop()
		defer pacer.Stop()
	}

load:
	for ctx.Err() == nil {
		// Leave a full batch timeout for the last outstanding replies.
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= loadBatchTimeout {
			break load
		}
		address := tunnel.address()
		if !address.Is4() {
			select {
			case <-ctx.Done():
				break load
			case <-time.After(10 * time.Millisecond):
			}
			continue
		}
		source = address.As4()
		copy(request[12:16], source[:])
		batchStart := sequence
		batchCtx, cancel := context.WithTimeout(ctx, loadBatchTimeout)
		deadline, _ := batchCtx.Deadline()
		var queued int
		var capHit bool
		for i := range settings.batch {
			if len(pending) >= loadPendingCap {
				traffic.failed = true
				traffic.capHit = true
				traffic.pendingCapRejections++
				capHit = true
				break
			}
			length := fixed
			if length == 0 {
				length = payloads[(sequence+uint64(i))%uint64(len(payloads))]
			}
			binary.BigEndian.PutUint16(request[2:4], uint16(length))
			binary.BigEndian.PutUint16(request[10:12], 0)
			binary.BigEndian.PutUint16(request[10:12], checksum(request[:20], 0))
			binary.BigEndian.PutUint16(request[24:26], uint16(length-20))
			id := sequence + uint64(i)
			binary.BigEndian.PutUint64(request[32:40], id)
			sentAt := time.Now()
			if err := tunnel.app.WritePacket(batchCtx, request[:length]); err != nil {
				switch {
				case errors.Is(err, context.DeadlineExceeded):
					traffic.writeDeadlineExits++
				case errors.Is(err, context.Canceled):
					traffic.writeCanceled++
				default:
					traffic.writeErrors++
					traffic.failed = true
					cancel()
					break load
				}
				break
			}
			pending[id] = pendingLoadPacket{sentAt: sentAt, size: length, deadline: deadline, source: source}
			traffic.sent++
			traffic.writeAccepted++
			queued++
		}
		if capHit {
			cancel()
			break load
		}
		batchEnd := batchStart + uint64(queued)
		for matchedCurrent := 0; matchedCurrent < queued; {
			n, err := tunnel.app.ReadPacket(batchCtx, reply[:])
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				if errors.Is(err, context.DeadlineExceeded) {
					traffic.readDeadlineExits++
				} else {
					traffic.readCanceled++
				}
				break
			}
			if err != nil {
				traffic.readErrors++
				traffic.failed = true
				cancel()
				break load
			}
			id, matched := recordLoadReply(reply[:], n, window, peer, echo, pending, traffic, time.Now())
			if matched && id >= batchStart && id < batchEnd {
				matchedCurrent++
			}
		}
		sequence += uint64(settings.batch)
		cancel()
		if pacer != nil {
			pacer.Reset(settings.pause)
			select {
			case <-ctx.Done():
				break load
			case <-pacer.C:
			}
		}
	}

	if len(pending) != 0 {
		drainCtx, cancel := context.WithTimeout(context.Background(), loadLateResponseGrace)
		for len(pending) != 0 {
			n, err := tunnel.app.ReadPacket(drainCtx, reply[:])
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
				if errors.Is(err, context.DeadlineExceeded) {
					traffic.drainDeadlineExits++
				} else {
					traffic.readCanceled++
				}
				break
			}
			if err != nil {
				traffic.readErrors++
				traffic.failed = true
				break
			}
			recordLoadReply(reply[:], n, window, peer, echo, pending, traffic, time.Now())
		}
		cancel()
	}
	traffic.pendingAfterDrain = uint64(len(pending))
}

type loadPartialWriteTransport struct {
	writes  int
	match   bool
	request []byte
	replied bool
}

func (f *loadPartialWriteTransport) WritePacket(ctx context.Context, packet []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.writes++
	if f.writes == 2 {
		return errors.New("synthetic write failure")
	}
	f.request = append([]byte(nil), packet...)
	return nil
}

func (f *loadPartialWriteTransport) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if f.match && !f.replied && f.request != nil {
		f.replied = true
		reply := loadReplyForRequest(f.request)
		copy(dst, reply)
		return len(reply), nil
	}
	return 0, context.DeadlineExceeded
}

func (f *loadPartialWriteTransport) Close() error { return nil }

func TestLoadPartialWriteFailurePreservesAcceptedAccounting(t *testing.T) {
	for _, match := range []bool{false, true} {
		t.Run(map[bool]string{false: "unmatched", true: "drained-match"}[match], func(t *testing.T) {
			app := &loadPartialWriteTransport{match: match}
			tunnel := loadTunnel{app: app, managedAddress: func() netip.Addr { return netip.MustParseAddr("10.77.0.2") }}
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			var traffic loadTraffic
			loadLoop(ctx, loadSettings{batch: 4, workload: "64", network: "udp"}, tunnel,
				netip.MustParseAddrPort("10.77.0.1:26619"), 1, &traffic)

			if app.writes != 2 || traffic.sent != 1 || traffic.writeAccepted != 1 ||
				traffic.writeErrors != 1 || !traffic.failed {
				t.Fatalf("partial write accounting = writes=%d sent=%d accepted=%d errors=%d failed=%t",
					app.writes, traffic.sent, traffic.writeAccepted, traffic.writeErrors, traffic.failed)
			}
			if match {
				if traffic.received != 1 || traffic.pendingAfterDrain != 0 {
					t.Fatalf("drained match = received %d pending %d", traffic.received, traffic.pendingAfterDrain)
				}
			} else if traffic.received != 0 || traffic.pendingAfterDrain != 1 {
				t.Fatalf("unmatched notification = received %d pending %d", traffic.received, traffic.pendingAfterDrain)
			}
			if err := traffic.conserved(); err != nil {
				t.Fatal(err)
			}
			if err := traffic.invariant(); err == nil {
				t.Fatal("failed window passed the strict invariant")
			}
		})
	}
}

type loadPartialReadTransport struct {
	requests [][]byte
	read     int
}

func (f *loadPartialReadTransport) WritePacket(ctx context.Context, packet []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.requests = append(f.requests, append([]byte(nil), packet...))
	return nil
}

func (f *loadPartialReadTransport) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	f.read++
	if f.read == 1 && len(f.requests) != 0 {
		reply := loadReplyForRequest(f.requests[0])
		copy(dst, reply)
		return len(reply), nil
	}
	if f.read == 2 {
		return 0, errors.New("synthetic read failure")
	}
	return 0, context.DeadlineExceeded
}

func (f *loadPartialReadTransport) Close() error { return nil }

func TestLoadReadFailureAfterPartialMatchPreservesConservation(t *testing.T) {
	app := &loadPartialReadTransport{}
	tunnel := loadTunnel{app: app, managedAddress: func() netip.Addr { return netip.MustParseAddr("10.77.0.2") }}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	var traffic loadTraffic
	loadLoop(ctx, loadSettings{batch: 4, workload: "64", network: "udp"}, tunnel,
		netip.MustParseAddrPort("10.77.0.1:26619"), 1, &traffic)

	if len(app.requests) != 4 || traffic.sent != 4 || traffic.writeAccepted != 4 ||
		traffic.readErrors != 1 || traffic.drainDeadlineExits == 0 || !traffic.failed {
		t.Fatalf("partial read accounting = writes=%d sent=%d accepted=%d read_errors=%d drain_deadlines=%d failed=%t",
			len(app.requests), traffic.sent, traffic.writeAccepted, traffic.readErrors,
			traffic.drainDeadlineExits, traffic.failed)
	}
	if traffic.received != 1 || traffic.pendingAfterDrain != 3 {
		t.Fatalf("partial read match = received %d pending %d", traffic.received, traffic.pendingAfterDrain)
	}
	if err := traffic.conserved(); err != nil {
		t.Fatal(err)
	}
	if err := traffic.invariant(); err == nil {
		t.Fatal("read-failed window passed the strict invariant")
	}
}

func loadReplyForRequest(request []byte) []byte {
	reply := append([]byte(nil), request...)
	copy(reply[12:16], request[16:20])
	copy(reply[16:20], request[12:16])
	copy(reply[20:22], request[22:24])
	copy(reply[22:24], request[20:22])
	return reply
}

func TestNativeLoadGoRowContractWithPythonGate(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is unavailable for the producer/validator contract test")
	}
	root := t.TempDir()
	base, candidate := filepath.Join(root, "base"), filepath.Join(root, "candidate")
	for _, directory := range []string{base, candidate} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
		sample := loadSample{
			Network: "udp", Workload: "64", Sessions: 1, Batch: 4,
			ConfiguredSeconds: 3, ExpectedWindows: 3,
			Seconds: 3, Sent: 1000, Received: 999, UnmatchedAfterDrain: 1,
			PayloadBytes: 999 * 36, ReceivedBySize: [3]uint64{999, 0, 0},
			P99: time.Millisecond, CPUSeconds: 1,
			RSS: 16 << 20, FDs: 16, QueueDrops: 0,
			StageSchema: 1, StageResets: 0, WriteAccepted: 1000,
			WriteDeadlineExits: 0, WriteCanceled: 0, WriteErrors: 0,
			ReadDeadlineExits: 0, DrainDeadlineExits: 0, ReadCanceled: 0, ReadErrors: 0,
			UnmatchedResponses: 0, PendingCapRejections: 0,
			SessionWriteSuccesses: 1000, DeliveredToApplication: 999,
			DropSchema: 1, DropResets: 0,
		}
		rows := make([]loadSample, 3)
		for index := range rows {
			rows[index] = sample
			rows[index].Window = index + 1
		}
		var encoded bytes.Buffer
		encoder := json.NewEncoder(&encoded)
		for _, row := range rows {
			if err := encoder.Encode(row); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(directory, "metrics.jsonl"), encoded.Bytes(), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(directory, "metrics.jsonl.drop-schema.json"),
			[]byte(`{"schema":1,"stage_schema":1}`), 0o600); err != nil {
			t.Fatal(err)
		}
		environment := []byte(`{"schema":2,"dirty":false,"system":{"profiled":false}}`)
		if err := os.WriteFile(filepath.Join(directory, "environment.json"), environment, 0o600); err != nil {
			t.Fatal(err)
		}
		participant := `{"nice":0,"scheduler":0,"affinity":[0,1],"quota_period_us":[[200000,100000]],"cpuset_effective":"0-1"}`
		constraints := []byte(`{"driver":` + participant + `,"peer":` + participant + `}`)
		if err := os.WriteFile(filepath.Join(directory, "metrics.jsonl.constraints.json"), constraints, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	validator := filepath.Join("..", "..", "tools", "check_native_load.py")
	command := exec.CommandContext(t.Context(), python, validator, base, candidate, "--max-loss-ppm", "2000")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("Go-produced stage fixture rejected by Python gate: %v\n%s", err, output)
	}
}

func TestValidateLoadWarmup(t *testing.T) {
	for _, tc := range []struct {
		name         string
		sample       loadSample
		wantOK       bool
		wantContains []string
	}{
		{
			name: "healthy",
			sample: loadSample{
				Window: 0, Sent: 16, Received: 16, P99: time.Millisecond,
			},
			wantOK: true,
		},
		{
			name: "ordinary_deadlines_and_late_responses",
			sample: loadSample{
				Window: 0, Sent: 12, Received: 8, LateResponses: 3, UnmatchedAfterDrain: 4,
				WriteDeadlineExits: 1, ReadDeadlineExits: 2, DrainDeadlineExits: 1,
				UnmatchedResponses: 1, SilentTunnels: 0, P99: 0,
			},
			wantOK: true,
		},
		{
			name: "zero_received_without_failure",
			sample: loadSample{
				Window: 0, Sent: 4, Received: 0, UnmatchedAfterDrain: 4,
				ReadDeadlineExits: 1, DrainDeadlineExits: 1, SilentTunnels: 1,
			},
			wantOK: true,
		},
		{
			name:         "pending_cap_hit_only",
			sample:       loadSample{Window: 0, CapHits: 1, PendingCapRejections: 1},
			wantOK:       false,
			wantContains: []string{"cap_hits=1", "failed_tunnels=0"},
		},
		{
			name:         "failed_tunnel_without_cap_hit",
			sample:       loadSample{Window: 0, FailedTunnels: 1},
			wantOK:       false,
			wantContains: []string{"cap_hits=0", "failed_tunnels=1"},
		},
		{
			name:         "traffic_counter_reset",
			sample:       loadSample{Window: 0, FailedTunnels: 1, StageResets: 1},
			wantOK:       false,
			wantContains: []string{"failed_tunnels=1", "stage_resets=1"},
		},
		{
			name:         "drop_counter_reset",
			sample:       loadSample{Window: 0, FailedTunnels: 1, DropResets: 1},
			wantOK:       false,
			wantContains: []string{"failed_tunnels=1", "drop_resets=1"},
		},
		{
			name:         "fatal_write_io_error",
			sample:       loadSample{Window: 0, FailedTunnels: 1, WriteErrors: 1},
			wantOK:       false,
			wantContains: []string{"failed_tunnels=1", "write_errors=1"},
		},
		{
			name:         "fatal_read_io_error",
			sample:       loadSample{Window: 0, FailedTunnels: 1, ReadErrors: 1},
			wantOK:       false,
			wantContains: []string{"failed_tunnels=1", "read_errors=1"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := validateLoadWarmup(tc.sample)
			if (err == nil) != tc.wantOK {
				t.Fatalf("validateLoadWarmup(%+v) = %v, want ok=%t", tc.sample, err, tc.wantOK)
			}
			for _, sub := range tc.wantContains {
				if err == nil || !strings.Contains(err.Error(), sub) {
					t.Fatalf("validateLoadWarmup error %v missing %q", err, sub)
				}
			}
		})
	}
}

type loadWarmupLateTransport struct {
	mu       sync.Mutex
	requests [][]byte
	reads    int
}

func (f *loadWarmupLateTransport) WritePacket(ctx context.Context, packet []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	f.mu.Lock()
	f.requests = append(f.requests, append([]byte(nil), packet...))
	f.mu.Unlock()
	return nil
}

func (f *loadWarmupLateTransport) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	f.mu.Lock()
	f.reads++
	readNum := f.reads
	var req []byte
	if readNum == 2 && len(f.requests) != 0 {
		req = f.requests[0]
	}
	f.mu.Unlock()
	if readNum == 1 {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	if req != nil {
		reply := loadReplyForRequest(req)
		copy(dst, reply)
		return len(reply), nil
	}
	return 0, context.DeadlineExceeded
}

func (f *loadWarmupLateTransport) Close() error { return nil }

func TestRunLoadWindowWarmupAndMeasuredFailureHandling(t *testing.T) {
	echo := netip.MustParseAddrPort("10.77.0.1:26619")
	sourceAddr := func() netip.Addr { return netip.MustParseAddr("10.77.0.2") }
	settings := loadSettings{
		network: "udp", workload: "64", sessions: 1, windows: 1, batch: 2,
		duration: time.Second, warmup: time.Second,
	}

	t.Run("warmup_ordinary_deadline_and_late_response", func(t *testing.T) {
		tunnel := loadTunnel{
			app:            &loadWarmupLateTransport{},
			managedAddress: sourceAddr,
			managedStatus:  func() (client.Stats, bool) { return client.Stats{PacketsSent: 2, PacketsReceived: 1}, false },
		}
		sample := runLoadWindow(t, settings, []loadTunnel{tunnel}, echo, 320*time.Millisecond, 0, time.Time{})
		if sample.ReadDeadlineExits == 0 || sample.LateResponses != 1 || sample.Received != 1 ||
			sample.CapHits != 0 || sample.FailedTunnels != 0 {
			t.Fatalf("unexpected warmup deadline/late sample: read_deadlines=%d late=%d received=%d cap=%d failed=%d",
				sample.ReadDeadlineExits, sample.LateResponses, sample.Received, sample.CapHits, sample.FailedTunnels)
		}
		if err := validateLoadWarmup(sample); err != nil {
			t.Fatalf("ordinary warmup deadline/late diagnostics rejected: %v", err)
		}
	})

	t.Run("warmup_pending_cap_hit", func(t *testing.T) {
		previous := loadPendingCap
		loadPendingCap = 2
		t.Cleanup(func() { loadPendingCap = previous })

		tunnel := loadTunnel{
			app:            &loadCapTransport{},
			managedAddress: sourceAddr,
			managedStatus:  func() (client.Stats, bool) { return client.Stats{}, false },
		}
		sample := runLoadWindow(t, loadSettings{network: "udp", workload: "64", sessions: 1, windows: 1, batch: 4},
			[]loadTunnel{tunnel}, echo, 320*time.Millisecond, 0, time.Time{})
		if sample.CapHits != 1 || sample.FailedTunnels != 1 {
			t.Fatalf("cap hit warmup sample = cap=%d failed=%d", sample.CapHits, sample.FailedTunnels)
		}
		if err := validateLoadWarmup(sample); err == nil || !strings.Contains(err.Error(), "cap_hits=1") {
			t.Fatalf("cap hit warmup error = %v", err)
		}
	})

	t.Run("warmup_failed_tunnel", func(t *testing.T) {
		var calls int
		tunnel := loadTunnel{
			app:            &loadDeadlineTransport{},
			managedAddress: sourceAddr,
			managedStatus: func() (client.Stats, bool) {
				calls++
				return client.Stats{}, calls > 1
			},
		}
		sample := runLoadWindow(t, settings, []loadTunnel{tunnel}, echo, 20*time.Millisecond, 0, time.Time{})
		if sample.CapHits != 0 || sample.FailedTunnels != 1 {
			t.Fatalf("failed tunnel warmup = cap=%d failed=%d", sample.CapHits, sample.FailedTunnels)
		}
		if err := validateLoadWarmup(sample); err == nil || !strings.Contains(err.Error(), "failed_tunnels=1") {
			t.Fatalf("failed tunnel warmup error = %v", err)
		}
	})

	t.Run("warmup_traffic_counter_reset", func(t *testing.T) {
		var calls int
		tunnel := loadTunnel{
			app:            &loadDeadlineTransport{},
			managedAddress: sourceAddr,
			managedStatus: func() (client.Stats, bool) {
				calls++
				if calls == 1 {
					return client.Stats{PacketsSent: 10, PacketsReceived: 10}, false
				}
				return client.Stats{PacketsSent: 4, PacketsReceived: 10}, false
			},
		}
		sample := runLoadWindow(t, settings, []loadTunnel{tunnel}, echo, 20*time.Millisecond, 0, time.Time{})
		if sample.CapHits != 0 || sample.StageResets != 1 || sample.FailedTunnels != 1 {
			t.Fatalf("counter reset warmup = cap=%d resets=%d failed=%d",
				sample.CapHits, sample.StageResets, sample.FailedTunnels)
		}
		if err := validateLoadWarmup(sample); err == nil ||
			!strings.Contains(err.Error(), "failed_tunnels=1") ||
			!strings.Contains(err.Error(), "stage_resets=1") {
			t.Fatalf("counter reset warmup error = %v", err)
		}
	})

	t.Run("warmup_fatal_io_failure", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			app     transport.PacketConn
			wantErr string
		}{
			{"write", &loadPartialWriteTransport{}, "write_errors=1"},
			{"read", &loadPartialReadTransport{}, "read_errors=1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tunnel := loadTunnel{
					app:            tc.app,
					managedAddress: sourceAddr,
					managedStatus:  func() (client.Stats, bool) { return client.Stats{}, false },
				}
				sample := runLoadWindow(t, settings, []loadTunnel{tunnel}, echo, 320*time.Millisecond, 0, time.Time{})
				if sample.CapHits != 0 || sample.FailedTunnels != 1 {
					t.Fatalf("fatal %s I/O warmup = cap=%d write_errors=%d read_errors=%d failed=%d",
						tc.name, sample.CapHits, sample.WriteErrors, sample.ReadErrors, sample.FailedTunnels)
				}
				if err := validateLoadWarmup(sample); err == nil ||
					!strings.Contains(err.Error(), "failed_tunnels=1") ||
					!strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("fatal %s I/O warmup error = %v", tc.name, err)
				}
			})
		}
	})

	t.Run("measured_failure_retains_diagnostic_row", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			app        transport.PacketConn
			duration   time.Duration
			statsCalls func() func() (client.Stats, bool)
			wantKey    string
			wantValue  float64
		}{
			{
				name:     "counter_reset",
				app:      &loadDeadlineTransport{},
				duration: 20 * time.Millisecond,
				statsCalls: func() func() (client.Stats, bool) {
					var calls int
					return func() (client.Stats, bool) {
						calls++
						if calls == 1 {
							return client.Stats{PacketsSent: 20, PacketsReceived: 20}, false
						}
						return client.Stats{PacketsSent: 20, PacketsReceived: 5}, false
					}
				},
				wantKey:   "stage_resets",
				wantValue: 1,
			},
			{
				name:     "fatal_write_io",
				app:      &loadPartialWriteTransport{},
				duration: 320 * time.Millisecond,
				statsCalls: func() func() (client.Stats, bool) {
					return func() (client.Stats, bool) { return client.Stats{}, false }
				},
				wantKey:   "write_errors",
				wantValue: 1,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tunnel := loadTunnel{
					app:            tc.app,
					managedAddress: sourceAddr,
					managedStatus:  tc.statsCalls(),
				}
				sample := runLoadWindow(t, settings, []loadTunnel{tunnel}, echo, tc.duration, 1, time.Time{})
				var encoded bytes.Buffer
				if err := json.NewEncoder(&encoded).Encode(sample); err != nil {
					t.Fatalf("encoding failed measured row: %v", err)
				}
				var decoded map[string]any
				if err := json.Unmarshal(encoded.Bytes(), &decoded); err != nil {
					t.Fatalf("decoding failed measured row: %v", err)
				}
				if decoded["window"] != float64(1) || decoded["failed_tunnels"] != float64(1) ||
					decoded["stage_schema"] != float64(1) || decoded[tc.wantKey] != tc.wantValue {
					t.Fatalf("serialized failed measured row = %v", decoded)
				}
				if sample.FailedTunnels == 0 {
					t.Fatal("failed measured row was not marked failed for post-encode rejection")
				}
			})
		}
	})
}

type loadLossyTransport struct {
	mu       sync.Mutex
	dropIDs  map[uint64]bool
	replies  chan []byte
	requests [][]byte
}

func (f *loadLossyTransport) WritePacket(ctx context.Context, packet []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(packet) >= 40 {
		id := binary.BigEndian.Uint64(packet[32:40])
		f.mu.Lock()
		drop := f.dropIDs[id]
		f.requests = append(f.requests, append([]byte(nil), packet...))
		f.mu.Unlock()
		if !drop {
			f.replies <- loadReplyForRequest(packet)
		}
	}
	return nil
}

func (f *loadLossyTransport) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	select {
	case reply := <-f.replies:
		return copy(dst, reply), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (f *loadLossyTransport) Close() error { return nil }

func TestLoadReplyCrossWindowMalformedAndInjectedLoss(t *testing.T) {
	echo := netip.MustParseAddrPort("10.77.0.1:26619")
	peer := echo.Addr().As4()
	source := [4]byte{10, 77, 0, 2}

	t.Run("malformed_and_cross_window_stale_replies", func(t *testing.T) {
		pending := map[uint64]pendingLoadPacket{
			0: {sentAt: time.Unix(10, 0), size: 64, deadline: time.Unix(11, 0), source: source},
		}
		traffic := loadTraffic{sent: 1, writeAccepted: 1}
		staleWindow1 := loadTestReply(peer, source, echo, 1, 0, 64)
		wrongProto := loadTestReply(peer, source, echo, 2, 0, 64)
		wrongProto[9] = 6
		wrongPort := loadTestReply(peer, source, echo, 2, 0, 64)
		binary.BigEndian.PutUint16(wrongPort[22:24], 9999)
		truncated := make([]byte, 20)
		truncated[0] = 0x45
		for _, bad := range [][]byte{staleWindow1, wrongProto, wrongPort, truncated} {
			if _, ok := recordLoadReply(bad, len(bad), 2, peer, echo, pending, &traffic, time.Unix(10, 1)); ok {
				t.Fatalf("unexpectedly matched invalid/stale reply len=%d", len(bad))
			}
		}
		if traffic.received != 0 || traffic.unmatchedResponses != 4 || len(pending) != 1 {
			t.Fatalf("invalid/stale reply accounting = received=%d unmatched=%d pending=%d",
				traffic.received, traffic.unmatchedResponses, len(pending))
		}
		validWindow2 := loadTestReply(peer, source, echo, 2, 0, 64)
		if id, ok := recordLoadReply(validWindow2, len(validWindow2), 2, peer, echo, pending, &traffic, time.Unix(10, 2)); !ok || id != 0 {
			t.Fatalf("valid window 2 reply after stale/malformed replies = (%d, %t)", id, ok)
		}
		if err := traffic.invariant(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("injected_loss_conserved_and_rejected_by_server_gate", func(t *testing.T) {
		app := &loadLossyTransport{
			dropIDs: map[uint64]bool{1: true},
			replies: make(chan []byte, 64),
		}
		tunnel := loadTunnel{
			app:            app,
			managedAddress: func() netip.Addr { return netip.MustParseAddr("10.77.0.2") },
			managedStatus: func() (client.Stats, bool) {
				app.mu.Lock()
				sent := uint64(len(app.requests))
				app.mu.Unlock()
				received := sent
				if sent > 1 {
					received = sent - 1
				}
				return client.Stats{Connections: 1, PacketsSent: sent, PacketsReceived: received}, false
			},
		}
		settings := loadSettings{network: "udp", workload: "64", sessions: 1, windows: 1, batch: 4, pause: 10 * time.Millisecond}
		sample := runLoadWindow(t, settings, []loadTunnel{tunnel}, echo, 350*time.Millisecond, 1, time.Time{})
		if sample.Sent < 4 || sample.UnmatchedAfterDrain != 1 || sample.Received != sample.Sent-1 {
			t.Fatalf("injected loss accounting = sent=%d received=%d unmatched_after_drain=%d",
				sample.Sent, sample.Received, sample.UnmatchedAfterDrain)
		}
		// Now deliver the delayed window-1 dropped packet during window 2 and
		// verify window 2 classifies it as unmatched without inflating received.
		app.mu.Lock()
		var droppedReq []byte
		if len(app.requests) > 1 {
			droppedReq = app.requests[1]
		}
		app.dropIDs = nil
		app.mu.Unlock()
		if droppedReq != nil {
			app.replies <- loadReplyForRequest(droppedReq)
		}
		window2 := runLoadWindow(t, settings, []loadTunnel{tunnel}, echo, 350*time.Millisecond, 2, time.Time{})
		if window2.UnmatchedResponses < 1 || window2.Received != window2.Sent || window2.UnmatchedAfterDrain != 0 {
			t.Fatalf("window 2 cross-window stale reply = unmatched=%d sent=%d recv=%d uad=%d",
				window2.UnmatchedResponses, window2.Sent, window2.Received, window2.UnmatchedAfterDrain)
		}
		counts := serverLoadCounters{
			Delivered: sample.Received, Written: sample.Received,
			RXBytes: sample.PayloadBytes + 28*sample.Received, TXBytes: sample.PayloadBytes + 28*sample.Received,
			MinDelivered: sample.Received, MinWritten: sample.Received,
		}
		if err := validateServerLoad(sample, counts, true); err == nil {
			t.Fatal("injected packet loss passed validateServerLoad as zero-loss")
		}
	})
}
