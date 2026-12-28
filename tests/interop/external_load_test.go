//go:build linux

package interop_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/profile"
)

// TestExternalNativeLoad runs the native packet workload against an explicitly
// authorized remote OpenVPN peer. The echo endpoint must be owned by the lab
// and reachable through the authenticated tunnel. Unlike TestNativeLoad, this
// test does not start a peer or change the client's network namespace.
func TestExternalNativeLoad(t *testing.T) {
	if os.Getenv("OPENVPN_EXTERNAL_LOAD") != "1" {
		t.Skip("explicit opt-in for authorized external load testing")
	}
	settings := loadConfig(t)
	if err := validateLoadWindows(settings, true); err != nil {
		t.Fatal(err)
	}
	if settings.restartEvery != 0 || settings.managed {
		t.Fatal("external load requires restart-every=0 and unmanaged clients")
	}
	profilePath := os.Getenv("OVPN_EXTERNAL_PROFILE")
	if profilePath == "" {
		t.Fatal("set OVPN_EXTERNAL_PROFILE to a private, authorized test profile")
	}
	file, err := openExternalFile(profilePath)
	if err != nil {
		t.Fatal("external test profile is unavailable")
	}
	defer file.Close()

	options := profile.Options{
		AllowPasswordOnly:   os.Getenv("OVPN_EXTERNAL_PASSWORD_ONLY") == "1",
		AccessServerName:    os.Getenv("OVPN_EXTERNAL_ACCESS_SERVER_NAME"),
		ProtonVPNServerName: os.Getenv("OVPN_EXTERNAL_PROTON_SERVER_NAME"),
		ProtonVPNVerifyIP:   os.Getenv("OVPN_EXTERNAL_PROTON_VERIFY_IP") == "1",
		ExpressVPNManual:    os.Getenv("OVPN_EXTERNAL_EXPRESSVPN") == "1",
		PritunlServerName:   os.Getenv("OVPN_EXTERNAL_PRITUNL_SERVER_NAME"),
	}
	if path := os.Getenv("OVPN_EXTERNAL_AUTH_FILE"); path != "" {
		options.Credentials, err = profile.ReadCredentialsFile(path)
		if err != nil {
			t.Fatal("external credential file is unusable")
		}
	}
	if dir := os.Getenv("OVPN_EXTERNAL_ROOT"); dir != "" {
		root, rootErr := os.OpenRoot(dir)
		if rootErr != nil {
			t.Fatal("external profile reference root is unavailable")
		}
		defer root.Close()
		options.Root = root
	}
	cfg, _, err := profile.Parse(file, options)
	if err != nil {
		t.Fatalf("external profile validation failed: %v", err)
	}

	remoteIndex := 1
	if value := os.Getenv("OVPN_EXTERNAL_REMOTE"); value != "" {
		remoteIndex, err = strconv.Atoi(value)
	}
	if err != nil || remoteIndex < 1 || remoteIndex > len(cfg.Endpoints) {
		t.Fatal("invalid OVPN_EXTERNAL_REMOTE index")
	}
	if len(cfg.EndpointControls) != 0 {
		if remoteIndex > len(cfg.EndpointControls) {
			t.Fatal("external profile has incomplete per-remote control settings")
		}
		cfg.Control = cfg.EndpointControls[remoteIndex-1]
		cfg.EndpointControls = nil
	}
	cfg.Endpoints = cfg.Endpoints[remoteIndex-1 : remoteIndex]
	cfg.RemoteRandom = false
	cfg.ConnectTimeout, cfg.HandshakeTimeout = 5*time.Second, 12*time.Second
	cfg.Retry = client.RetryPolicy{
		MaxAttempts:    client.UnlimitedAttempts,
		InitialBackoff: 100 * time.Millisecond,
		MaxBackoff:     time.Second,
	}
	if settings.rekey > 0 {
		cfg.DisableTimedRekey = false
		cfg.RekeyInterval = settings.rekey
	}
	if !strings.HasPrefix(cfg.Endpoints[0].Network, settings.network) {
		t.Fatalf("selected profile remote does not match OPENVPN_LOAD_NETWORK=%s", settings.network)
	}

	echo, err := netip.ParseAddrPort(os.Getenv("OPENVPN_LOAD_ECHO_ADDR"))
	if err != nil || !echo.Addr().Is4() || !echo.Addr().IsGlobalUnicast() || echo.Port() == 0 {
		t.Fatal("set OPENVPN_LOAD_ECHO_ADDR to a lab-owned IPv4 UDP echo endpoint")
	}
	outputPath := os.Getenv("OPENVPN_LOAD_JSON")
	if outputPath == "" {
		t.Fatal("set OPENVPN_LOAD_JSON to a new private report path outside the checkout")
	}
	outputPath, err = filepath.Abs(outputPath)
	if err != nil {
		t.Fatal("invalid external load report path")
	}
	output, err := os.OpenFile(outputPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("could not create private external load report")
	}
	defer output.Close()
	encoder := json.NewEncoder(output)

	var initial loadSample
	readLoadResources(t, &initial)
	t.Cleanup(func() {
		runtime.GC()
		var final loadSample
		readLoadResources(t, &final)
		raw, marshalErr := json.Marshal(map[string]map[string]uint64{
			"initial": {
				"heap_bytes": initial.Heap, "stack_bytes": initial.Stack, "rss_bytes": initial.RSS,
				"fds": uint64(initial.FDs), "goroutines": uint64(initial.Goroutines),
			},
			"after_cleanup": {
				"heap_bytes": final.Heap, "stack_bytes": final.Stack, "rss_bytes": final.RSS,
				"fds": uint64(final.FDs), "goroutines": uint64(final.Goroutines),
			},
		})
		if marshalErr != nil {
			t.Error("could not encode external load cleanup metrics")
		} else if writeErr := os.WriteFile(outputPath+".cleanup.json", raw, 0600); writeErr != nil {
			t.Error("could not write external load cleanup metrics")
		}
	})
	runID := os.Getenv("OPENVPN_LOAD_RUN_ID")
	if runID == "" {
		runID = time.Now().UTC().Format("20060102T150405.000000000Z")
	}
	settings.runID = runID
	dropSchema, err := loadDropCapability()
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := json.MarshalIndent(map[string]any{
		"schema":         1,
		"run_id":         runID,
		"drop_schema":    dropSchema,
		"stage_schema":   1,
		"started_at":     time.Now().UTC().Format(time.RFC3339),
		"go_version":     runtime.Version(),
		"goos":           runtime.GOOS,
		"goarch":         runtime.GOARCH,
		"cpu_count":      runtime.NumCPU(),
		"network":        settings.network,
		"echo_addr":      echo.String(),
		"workload":       settings.workload,
		"sessions":       settings.sessions,
		"window_seconds": int(settings.duration / time.Second),
		"windows":        settings.windows,
		"warmup_seconds": int(settings.warmup / time.Second),
		"rekey_seconds":  int(settings.rekey / time.Second),
		"batch":          settings.batch,
		"pause_us":       int(settings.pause / time.Microsecond),
		"source": map[string]any{
			"commit":                    os.Getenv("OPENVPN_LOAD_SOURCE_COMMIT"),
			"dirty":                     os.Getenv("OPENVPN_LOAD_SOURCE_DIRTY") == "true",
			"native_load_test_sha256":   os.Getenv("OPENVPN_LOAD_NATIVE_HASH"),
			"external_load_test_sha256": os.Getenv("OPENVPN_LOAD_EXTERNAL_HASH"),
			"profile_sha256":            os.Getenv("OPENVPN_LOAD_PROFILE_HASH"),
		},
	}, "", "  ")
	if err != nil {
		t.Fatal("could not encode external load environment metadata")
	}
	if err := os.WriteFile(outputPath+".environment.json", metadata, 0600); err != nil {
		t.Fatal("could not write external load environment metadata")
	}

	tunnels := make([]loadTunnel, settings.sessions)
	for i := range tunnels {
		connection, app := connectData(t, cfg)
		tunnels[i] = loadTunnel{client: connection, app: app}
		info, ok := connection.ControlInfo()
		if !ok || !info.TunnelIP.Is4() {
			t.Fatalf("external session %d did not receive an authenticated IPv4 address", i)
		}
		t.Logf("external session %d authenticated tunnel address: %s", i+1, info.TunnelIP)
	}
	t.Logf("external workload ready: transport=%s tunnels=%d windows=%d", settings.network, settings.sessions, settings.windows)

	if settings.warmup > 0 {
		warmup := runLoadWindow(t, settings, tunnels, echo, settings.warmup, 0, time.Time{})
		if err := validateLoadWarmup(warmup); err != nil {
			t.Fatal(err)
		}
		// The separate Go server counts all packets since admission. Keep
		// window zero out of the measured throughput and latency series.
		raw, err := json.Marshal(warmup)
		if err != nil || os.WriteFile(outputPath+".warmup.json", raw, 0600) != nil {
			t.Fatal("could not write external load warmup evidence")
		}
	}
	for window := 1; window <= settings.windows; window++ {
		sample := runLoadWindow(t, settings, tunnels, echo, settings.duration, window, time.Time{})
		if err := encoder.Encode(sample); err != nil {
			t.Fatal("could not append external load sample")
		}
		if err := output.Sync(); err != nil {
			t.Fatal("could not flush external load sample")
		}
		if sample.Received == 0 || sample.Received > sample.Sent || sample.P99 == 0 ||
			sample.FailedTunnels != 0 || sample.SilentTunnels != 0 || sample.CapHits != 0 {
			t.Fatalf("external load window %d had an invalid, resource-limited or silent tunnel sample", window)
		}
	}
}
