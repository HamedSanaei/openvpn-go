//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/integrations/hostnet"
	"github.com/hamedsanaei/openvpn-go/integrations/tun"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestWindowsSetInterfaceLinkUpConditionalIPv6MTU(t *testing.T) {
	origRunner := runWindowsNetsh
	t.Cleanup(func() { runWindowsNetsh = origRunner })

	t.Run("ipv4_only_success", func(t *testing.T) {
		var calls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			calls = append(calls, strings.Join(args, " "))
			return nil
		}
		down, err := setInterfaceLinkUp(t.Context(), "ovpn0", 1420, true, false)
		if err != nil || down == nil {
			t.Fatalf("setInterfaceLinkUp(ipv4-only) = (%v, %v), want success", down != nil, err)
		}
		if len(calls) != 1 || calls[0] != "interface ipv4 set subinterface ovpn0 mtu=1420 store=active" {
			t.Fatalf("unexpected netsh calls: %v", calls)
		}
	})

	t.Run("ipv4_only_ignores_unavailable_ipv6", func(t *testing.T) {
		var calls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			cmd := strings.Join(args, " ")
			calls = append(calls, cmd)
			if strings.Contains(cmd, "ipv6") {
				return errors.New("IPv6 protocol is not installed")
			}
			return nil
		}
		down, err := setInterfaceLinkUp(t.Context(), "ovpn0", 1500, true, false)
		if err != nil || down == nil {
			t.Fatalf("IPv4-only blocked when IPv6 unavailable: err=%v", err)
		}
		if len(calls) != 1 || strings.Contains(calls[0], "ipv6") {
			t.Fatalf("IPv4-only should not invoke IPv6 netsh: %v", calls)
		}
	})

	t.Run("ipv6_enabled_dual_stack_success", func(t *testing.T) {
		var calls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			calls = append(calls, strings.Join(args, " "))
			return nil
		}
		down, err := setInterfaceLinkUp(t.Context(), "ovpn0", 1400, true, true)
		if err != nil || down == nil {
			t.Fatalf("setInterfaceLinkUp(dual-stack) = (%v, %v), want success", down != nil, err)
		}
		if len(calls) != 2 ||
			calls[0] != "interface ipv4 set subinterface ovpn0 mtu=1400 store=active" ||
			calls[1] != "interface ipv6 set subinterface ovpn0 mtu=1400 store=active" {
			t.Fatalf("unexpected dual-stack netsh calls: %v", calls)
		}
	})

	t.Run("ipv6_only_success", func(t *testing.T) {
		var calls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			calls = append(calls, strings.Join(args, " "))
			return nil
		}
		down, err := setInterfaceLinkUp(t.Context(), "ovpn0", 1380, false, true)
		if err != nil || down == nil {
			t.Fatalf("setInterfaceLinkUp(ipv6-only) = (%v, %v), want success", down != nil, err)
		}
		if len(calls) != 1 || calls[0] != "interface ipv6 set subinterface ovpn0 mtu=1380 store=active" {
			t.Fatalf("unexpected ipv6-only netsh calls: %v", calls)
		}
	})

	t.Run("ipv6_enabled_failure_propagated", func(t *testing.T) {
		ipv6Err := errors.New("element not found")
		var calls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			cmd := strings.Join(args, " ")
			calls = append(calls, cmd)
			if strings.Contains(cmd, "ipv6") {
				return ipv6Err
			}
			return nil
		}
		down, err := setInterfaceLinkUp(t.Context(), "ovpn0", 1500, true, true)
		if down != nil || !errors.Is(err, ipv6Err) {
			t.Fatalf("setInterfaceLinkUp(ipv6 failure) = (down=%v, %v), want wrapped ipv6Err", down != nil, err)
		}
		if len(calls) != 2 {
			t.Fatalf("expected IPv4 then IPv6 netsh call, got %v", calls)
		}
	})

	t.Run("mtu_limits_preserved", func(t *testing.T) {
		called := false
		runWindowsNetsh = func(_ context.Context, _ string, _ ...string) error {
			called = true
			return nil
		}
		for _, tc := range []struct {
			mtu  int
			v4   bool
			v6   bool
			name string
		}{
			{67, true, false, "below_ipv4_min"},
			{16361, true, false, "above_max"},
			{1279, true, true, "below_ipv6_min"},
			{1500, false, false, "no_family"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := setInterfaceLinkUp(t.Context(), "ovpn0", tc.mtu, tc.v4, tc.v6); err == nil {
					t.Fatalf("expected error for %s (mtu=%d v4=%t v6=%t)", tc.name, tc.mtu, tc.v4, tc.v6)
				}
			})
		}
		if called {
			t.Fatal("netsh was invoked for invalid MTU or missing family")
		}
	})
}

func TestWindowsClientIPv6MTUFailureTriggersRollbackAndNoConnectedStatus(t *testing.T) {
	origRunner := runWindowsNetsh
	t.Cleanup(func() { runWindowsNetsh = origRunner })

	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)

	startServer := func(t *testing.T, name, gw4, gw6 string) (string, tunnel.PacketConn, func()) {
		t.Helper()
		port := reserveLoopbackPort(t)
		configureFalse := false
		requirePurposeFalse := false
		srvCfg := defaultServerTemplate()
		srvCfg.Network = "udp"
		srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
		srvCfg.RequireClientPurpose = &requirePurposeFalse
		srvCfg.Gateway = gw4
		srvCfg.GatewayIPv6 = gw6
		srvCfg.ConfigureInterface = &configureFalse
		srvPath := filepath.Join(dir, "server-"+name+".json")
		raw, _ := json.Marshal(srvCfg)
		if err := os.WriteFile(srvPath, raw, 0600); err != nil {
			t.Fatal(err)
		}
		clientProfile := fmt.Sprintf(
			"client\ndev tun\nproto udp\nremote 127.0.0.1 %d\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
			port, string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
		)
		clientPath := filepath.Join(dir, "client-"+name+".ovpn")
		if err := os.WriteFile(clientPath, []byte(clientProfile), 0600); err != nil {
			t.Fatal(err)
		}
		serverSide, serverHost := testkit.PacketPipe(16, 2048)
		srvCtx, srvCancel := context.WithTimeout(t.Context(), 15*time.Second)
		var srvOut, srvErr bytes.Buffer
		srvDone := make(chan int, 1)
		go func() {
			srvDone <- run(srvCtx, []string{"server", "run", "--config", srvPath}, nil, &srvOut, &srvErr, runtimeHooks{
				openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) { return serverSide, cfg.Name, nil },
			})
		}()
		time.Sleep(100 * time.Millisecond)
		stop := func() {
			srvCancel()
			<-srvDone
			_ = serverHost.Close()
		}
		return clientPath, serverHost, stop
	}

	// 1. Dual-stack client with failing IPv6 MTU: real setInterfaceLinkUp returns
	// error -> hostnet rollback clears applied state + deletes journal -> stdout
	// MUST NOT contain "connected:".
	t.Run("dual_stack_ipv6_mtu_failure_rolls_back", func(t *testing.T) {
		clientPath, _, stopSrv := startServer(t, "v6fail", "10.49.0.1/24", "fd00:49::1/64")
		defer stopSrv()

		var netshCalls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			cmd := strings.Join(args, " ")
			netshCalls = append(netshCalls, cmd)
			if strings.Contains(cmd, "ipv6") {
				return errors.New("netsh ipv6 mtu denied")
			}
			return nil
		}

		cliSide, cliHost := testkit.PacketPipe(16, 2048)
		defer cliHost.Close()
		rec := &recordingHostBackend{}
		jDir := filepath.Join(dir, "journal-win-cli-v6fail")
		var cliOut, cliErr bytes.Buffer
		code := run(t.Context(), []string{
			"client", "run",
			"--config", clientPath,
			"--mode", "managed",
			"--tun", "ovpnwin0",
			"--journal-dir", jDir,
			"--server-trust", "common-name",
			"--server-name", testkit.TestServerName,
		}, nil, &cliOut, &cliErr, runtimeHooks{
			openTUN:        func(cfg tun.Config) (tunnel.PacketConn, string, error) { return cliSide, cfg.Name, nil },
			newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) { return rec, nil },
			scopeDir:       func() (string, error) { return filepath.Join(dir, "win-scopes"), nil },
			// Use the real Windows setInterfaceLinkUp!
		})

		if code != exitRuntime {
			t.Fatalf("Windows client IPv6 MTU fail exit = %d, want %d (stderr=%q)", code, exitRuntime, cliErr.String())
		}
		if strings.Contains(cliOut.String(), "connected:") {
			t.Fatalf("Windows client reported connected despite IPv6 MTU failure: %q", cliOut.String())
		}
		if !strings.Contains(cliErr.String(), "set IPv6 MTU") || !strings.Contains(cliErr.String(), "netsh ipv6 mtu denied") {
			t.Fatalf("stderr missing IPv6 MTU failure detail: %q", cliErr.String())
		}
		if len(netshCalls) != 2 || !strings.Contains(netshCalls[0], "ipv4") || !strings.Contains(netshCalls[1], "ipv6") {
			t.Fatalf("unexpected netsh call sequence: %v", netshCalls)
		}
		rec.mu.Lock()
		applied, cleared := len(rec.applied), len(rec.cleared)
		rec.mu.Unlock()
		if applied != 1 || cleared != 1 {
			t.Fatalf("expected 1 Apply and 1 rollback Clear, got applied=%d cleared=%d", applied, cleared)
		}
		if _, err := os.Stat(filepath.Join(jDir, "lease.json")); !os.IsNotExist(err) {
			t.Fatalf("client lease.json remained after IPv6 MTU rollback: err=%v", err)
		}
	})

	// 2. Dual-stack client with succeeding IPv4+IPv6 MTU reports connected and cleans up cleanly on stop.
	t.Run("dual_stack_ipv4_and_ipv6_mtu_success", func(t *testing.T) {
		clientPath, serverHost, stopSrv := startServer(t, "v6ok", "10.50.0.1/24", "fd00:50::1/64")
		defer stopSrv()

		var netshCalls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			netshCalls = append(netshCalls, strings.Join(args, " "))
			return nil
		}
		cliSideOK, cliHostOK := testkit.PacketPipe(16, 2048)
		defer cliHostOK.Close()
		recOK := &recordingHostBackend{}
		jDirOK := filepath.Join(dir, "journal-win-cli-v6ok")
		cliCtxOK, cliCancelOK := context.WithTimeout(t.Context(), 10*time.Second)
		defer cliCancelOK()
		var cliOutOK, cliErrOK bytes.Buffer
		doneOK := make(chan int, 1)
		go func() {
			doneOK <- run(cliCtxOK, []string{
				"client", "run",
				"--config", clientPath,
				"--mode", "managed",
				"--tun", "ovpnwin1",
				"--journal-dir", jDirOK,
				"--server-trust", "common-name",
				"--server-name", testkit.TestServerName,
			}, nil, &cliOutOK, &cliErrOK, runtimeHooks{
				openTUN:        func(cfg tun.Config) (tunnel.PacketConn, string, error) { return cliSideOK, cfg.Name, nil },
				newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) { return recOK, nil },
				scopeDir:       func() (string, error) { return filepath.Join(dir, "win-scopes"), nil },
			})
		}()
		pkt := makeIPv4Packet(netip.MustParseAddr("10.50.0.2"), netip.MustParseAddr("10.50.0.1"), []byte("win-v6-ok"))
		if err := cliHostOK.WritePacket(cliCtxOK, pkt); err != nil {
			t.Fatalf("WritePacket: %v (cliErr=%q)", err, cliErrOK.String())
		}
		buf := make([]byte, 2048)
		if _, err := serverHost.ReadPacket(cliCtxOK, buf); err != nil {
			t.Fatalf("server ReadPacket: %v (cliErr=%q)", err, cliErrOK.String())
		}
		cliCancelOK()
		if codeOK := <-doneOK; codeOK != exitOK {
			t.Fatalf("dual-stack client exit = %d, stderr=%q", codeOK, cliErrOK.String())
		}
		if !strings.Contains(cliOutOK.String(), "connected:") {
			t.Fatalf("dual-stack client did not report connected after MTU success: %q", cliOutOK.String())
		}
		if len(netshCalls) != 2 || !strings.Contains(netshCalls[0], "ipv4") || !strings.Contains(netshCalls[1], "ipv6") {
			t.Fatalf("expected IPv4+IPv6 netsh calls, got %v", netshCalls)
		}
	})

	// 3. IPv4-only client succeeds even when IPv6 netsh would fail (IPv6 unavailable).
	t.Run("ipv4_only_succeeds_when_ipv6_unavailable", func(t *testing.T) {
		clientPath4, serverHost4, stopSrv4 := startServer(t, "v4only", "10.51.0.1/24", "")
		defer stopSrv4()

		var netshCalls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			cmd := strings.Join(args, " ")
			netshCalls = append(netshCalls, cmd)
			if strings.Contains(cmd, "ipv6") {
				return errors.New("ipv6 protocol unavailable")
			}
			return nil
		}
		cliSide4, cliHost4 := testkit.PacketPipe(16, 2048)
		defer cliHost4.Close()
		rec4 := &recordingHostBackend{}
		jDir4 := filepath.Join(dir, "journal-win-cli-v4only")
		cliCtx4, cliCancel4 := context.WithTimeout(t.Context(), 10*time.Second)
		defer cliCancel4()
		var cliOut4, cliErr4 bytes.Buffer
		done4 := make(chan int, 1)
		go func() {
			done4 <- run(cliCtx4, []string{
				"client", "run",
				"--config", clientPath4,
				"--mode", "managed",
				"--tun", "ovpnwin2",
				"--journal-dir", jDir4,
				"--server-trust", "common-name",
				"--server-name", testkit.TestServerName,
			}, nil, &cliOut4, &cliErr4, runtimeHooks{
				openTUN:        func(cfg tun.Config) (tunnel.PacketConn, string, error) { return cliSide4, cfg.Name, nil },
				newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) { return rec4, nil },
				scopeDir:       func() (string, error) { return filepath.Join(dir, "win-scopes"), nil },
			})
		}()
		pkt4 := makeIPv4Packet(netip.MustParseAddr("10.51.0.2"), netip.MustParseAddr("10.51.0.1"), []byte("win-v4only-ok"))
		if err := cliHost4.WritePacket(cliCtx4, pkt4); err != nil {
			t.Fatalf("IPv4-only WritePacket: %v (cliErr=%q)", err, cliErr4.String())
		}
		buf := make([]byte, 2048)
		if _, err := serverHost4.ReadPacket(cliCtx4, buf); err != nil {
			t.Fatalf("IPv4-only server ReadPacket: %v (cliErr=%q)", err, cliErr4.String())
		}
		cliCancel4()
		if code4 := <-done4; code4 != exitOK {
			t.Fatalf("IPv4-only client exit = %d, stderr=%q", code4, cliErr4.String())
		}
		if !strings.Contains(cliOut4.String(), "connected:") {
			t.Fatalf("IPv4-only client did not report connected: %q", cliOut4.String())
		}
		if len(netshCalls) != 1 || !strings.Contains(netshCalls[0], "ipv4") || strings.Contains(netshCalls[0], "ipv6") {
			t.Fatalf("IPv4-only client should invoke only IPv4 netsh, got %v", netshCalls)
		}
	})
}

func TestWindowsServerInterfaceIPv6MTURollbackAndIPv4OnlyTolerance(t *testing.T) {
	origRunner := runWindowsNetsh
	origBackend := newWindowsServerBackend
	t.Cleanup(func() {
		runWindowsNetsh = origRunner
		newWindowsServerBackend = origBackend
	})

	dir := t.TempDir()
	_, _, _, _ = writeTestPKI(t, dir)

	writeServerCfg := func(name, gw4, gw6 string, port int) string {
		t.Helper()
		configureTrue := true
		requirePurposeFalse := false
		cfg := defaultServerTemplate()
		cfg.Network = "udp"
		cfg.Listen = fmt.Sprintf("127.0.0.1:%d", port)
		cfg.RequireClientPurpose = &requirePurposeFalse
		cfg.Gateway = gw4
		cfg.GatewayIPv6 = gw6
		cfg.TunName = name
		cfg.ConfigureInterface = &configureTrue
		p := filepath.Join(dir, name+".json")
		raw, _ := json.Marshal(cfg)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// 1. Dual-stack server: IPv6 MTU fails -> journal rollback invokes backend.Clear
	// and deletes lease.json; server never reports "starting OpenVPN server".
	t.Run("dual_stack_ipv6_mtu_failure_rolls_back", func(t *testing.T) {
		rec := &recordingHostBackend{}
		newWindowsServerBackend = func(string, uint32) (hostnet.Backend, error) { return rec, nil }
		var calls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			cmd := strings.Join(args, " ")
			calls = append(calls, cmd)
			if strings.Contains(cmd, "ipv6") {
				return errors.New("ipv6 subinterface failure")
			}
			return nil
		}

		srvPath := writeServerCfg("ovpnsrvv6f", "10.72.0.1/24", "fd00:72::1/64", reserveLoopbackPort(t))
		jDir := filepath.Join(dir, "srv-j-v6fail")
		var stdout, stderr bytes.Buffer
		code := run(t.Context(), []string{"server", "run", "--config", srvPath, "--journal-dir", jDir}, nil, &stdout, &stderr, runtimeHooks{
			scopeDir: func() (string, error) { return filepath.Join(dir, "srv-scopes"), nil },
			openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) {
				s, _ := testkit.PacketPipe(8, 2048)
				return s, cfg.Name, nil
			},
		})
		if code != exitRuntime {
			t.Fatalf("server exit = %d, want %d (stderr=%q)", code, exitRuntime, stderr.String())
		}
		if strings.Contains(stdout.String(), "starting OpenVPN server") {
			t.Fatalf("server reported ready despite IPv6 MTU failure: %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "set IPv6 MTU") {
			t.Fatalf("stderr missing IPv6 MTU error: %q", stderr.String())
		}
		if len(calls) != 2 || !strings.Contains(calls[0], "ipv4") || !strings.Contains(calls[1], "ipv6") {
			t.Fatalf("unexpected server netsh calls: %v", calls)
		}
		rec.mu.Lock()
		applied, cleared := len(rec.applied), len(rec.cleared)
		rec.mu.Unlock()
		if applied != 1 || cleared != 1 {
			t.Fatalf("server rollback mismatch: applied=%d cleared=%d, want 1/1", applied, cleared)
		}
		if _, err := os.Stat(filepath.Join(jDir, "lease.json")); !os.IsNotExist(err) {
			t.Fatalf("server lease.json remained after rollback: err=%v", err)
		}
	})

	// 2. IPv4-only server succeeds even when IPv6 netsh would fail (IPv6 unavailable).
	t.Run("ipv4_only_succeeds_when_ipv6_unavailable", func(t *testing.T) {
		rec := &recordingHostBackend{}
		newWindowsServerBackend = func(string, uint32) (hostnet.Backend, error) { return rec, nil }
		var calls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			cmd := strings.Join(args, " ")
			calls = append(calls, cmd)
			if strings.Contains(cmd, "ipv6") {
				return errors.New("ipv6 unavailable")
			}
			return nil
		}

		srvPath := writeServerCfg("ovpnsrvv4o", "10.73.0.1/24", "", reserveLoopbackPort(t))
		jDir := filepath.Join(dir, "srv-j-v4only")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var stdout, stderr bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- run(ctx, []string{"server", "run", "--config", srvPath, "--journal-dir", jDir}, nil, &stdout, &stderr, runtimeHooks{
				scopeDir: func() (string, error) { return filepath.Join(dir, "srv-scopes"), nil },
				openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) {
					s, _ := testkit.PacketPipe(8, 2048)
					return s, cfg.Name, nil
				},
			})
		}()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			rec.mu.Lock()
			ok := len(rec.applied) == 1
			rec.mu.Unlock()
			if ok {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		cancel()
		if code := <-done; code != exitOK {
			t.Fatalf("IPv4-only server exit = %d, stderr=%q", code, stderr.String())
		}
		if len(calls) != 1 || !strings.Contains(calls[0], "ipv4") || strings.Contains(calls[0], "ipv6") {
			t.Fatalf("unexpected IPv4-only server netsh calls: %v", calls)
		}
		rec.mu.Lock()
		applied, cleared := len(rec.applied), len(rec.cleared)
		rec.mu.Unlock()
		if applied != 1 || cleared != 1 {
			t.Fatalf("IPv4-only server lifecycle mismatch: applied=%d cleared=%d", applied, cleared)
		}
	})

	// 3. Dual-stack server succeeds when both IPv4 and IPv6 MTU netsh calls succeed.
	t.Run("dual_stack_ipv4_and_ipv6_mtu_success", func(t *testing.T) {
		rec := &recordingHostBackend{}
		newWindowsServerBackend = func(string, uint32) (hostnet.Backend, error) { return rec, nil }
		var calls []string
		runWindowsNetsh = func(_ context.Context, _ string, args ...string) error {
			calls = append(calls, strings.Join(args, " "))
			return nil
		}

		srvPath := writeServerCfg("ovpnsrvv6ok", "10.74.0.1/24", "fd00:74::1/64", reserveLoopbackPort(t))
		jDir := filepath.Join(dir, "srv-j-v6ok")
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		var stdout, stderr bytes.Buffer
		done := make(chan int, 1)
		go func() {
			done <- run(ctx, []string{"server", "run", "--config", srvPath, "--journal-dir", jDir}, nil, &stdout, &stderr, runtimeHooks{
				scopeDir: func() (string, error) { return filepath.Join(dir, "srv-scopes"), nil },
				openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) {
					s, _ := testkit.PacketPipe(8, 2048)
					return s, cfg.Name, nil
				},
			})
		}()
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			rec.mu.Lock()
			ok := len(rec.applied) == 1
			rec.mu.Unlock()
			if ok {
				break
			}
			time.Sleep(25 * time.Millisecond)
		}
		cancel()
		if code := <-done; code != exitOK {
			t.Fatalf("dual-stack server exit = %d, stderr=%q", code, stderr.String())
		}
		if !strings.Contains(stdout.String(), "starting OpenVPN server") {
			t.Fatalf("dual-stack server did not report ready: %q", stdout.String())
		}
		if len(calls) != 2 || !strings.Contains(calls[0], "ipv4") || !strings.Contains(calls[1], "ipv6") {
			t.Fatalf("unexpected dual-stack server netsh calls: %v", calls)
		}
		rec.mu.Lock()
		applied, cleared := len(rec.applied), len(rec.cleared)
		rec.mu.Unlock()
		if applied != 1 || cleared != 1 {
			t.Fatalf("dual-stack server lifecycle mismatch: applied=%d cleared=%d", applied, cleared)
		}
	})
}

func TestWindowsManagedGlobalReservationClientAndServer(t *testing.T) {
	dir := t.TempDir()
	pki, _, _, _ := writeTestPKI(t, dir)
	sharedScope := filepath.Join(dir, "win-global-scopes")
	scopeHook := func() (string, error) { return sharedScope, nil }

	ovpn := fmt.Sprintf(
		"client\ndev tun\nproto udp\nremote 127.0.0.1 1194\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
		string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
	)
	clientPath := filepath.Join(dir, "client.ovpn")
	if err := os.WriteFile(clientPath, []byte(ovpn), 0600); err != nil {
		t.Fatal(err)
	}

	writeSrv := func(name string, configureIface bool) string {
		t.Helper()
		requirePurposeFalse := false
		cfg := defaultServerTemplate()
		cfg.Network = "udp"
		cfg.Listen = fmt.Sprintf("127.0.0.1:%d", reserveLoopbackPort(t))
		cfg.RequireClientPurpose = &requirePurposeFalse
		cfg.Gateway = "10.76.0.1/24"
		cfg.TunName = name
		cfg.ConfigureInterface = &configureIface
		p := filepath.Join(dir, name+".json")
		raw, _ := json.Marshal(cfg)
		if err := os.WriteFile(p, raw, 0600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	srvManagedPath := writeSrv("ovpnsrv1", true)
	srvManaged2Path := writeSrv("ovpnsrv2", true)
	srvManualPath := writeSrv("ovpnsrvman", false)

	// 1. Hold shared Windows host reservation with managed client (--table 1050).
	entered1 := make(chan struct{})
	release1 := make(chan struct{})
	var rel1Once sync.Once
	stop1 := func() { rel1Once.Do(func() { close(release1) }) }
	done1 := make(chan int, 1)
	var out1, err1 bytes.Buffer
	go func() {
		done1 <- run(t.Context(), []string{
			"client", "run", "--config", clientPath,
			"--mode", "managed", "--tun", "ovpnw1",
			"--table", "1050", "--journal-dir", filepath.Join(dir, "j-c1"),
		}, nil, &out1, &err1, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				close(entered1)
				<-release1
				return nil, "", errors.New("stop client 1")
			},
		})
	}()
	t.Cleanup(func() {
		stop1()
		select {
		case <-done1:
		default:
		}
	})
	<-entered1

	// 1a. Second Windows managed client with DIFFERENT --table 1051 must fail before TUN open.
	t.Run("second_managed_client_table_1051_blocked", func(t *testing.T) {
		tunOpened := false
		backendCreated := false
		var out, errBuf bytes.Buffer
		code := run(t.Context(), []string{
			"client", "run", "--config", clientPath,
			"--mode", "managed", "--tun", "ovpnw2",
			"--table", "1051", "--journal-dir", filepath.Join(dir, "j-c2"),
		}, nil, &out, &errBuf, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("unexpected openTUN")
			},
			newHostBackend: func(string, uint32, bool) (hostnet.Backend, error) {
				backendCreated = true
				return nil, errors.New("unexpected backend")
			},
		})
		if code != exitRuntime || tunOpened || backendCreated {
			t.Fatalf("second managed client = (code=%d tun=%t backend=%t stderr=%q), want exitRuntime before TUN open",
				code, tunOpened, backendCreated, errBuf.String())
		}
	})

	// 1b. Windows server with configure_interface=true must fail before TUN open.
	t.Run("managed_server_blocked_while_client_active", func(t *testing.T) {
		tunOpened := false
		applyCalled := false
		var out, errBuf bytes.Buffer
		code := run(t.Context(), []string{
			"server", "run", "--config", srvManagedPath,
			"--journal-dir", filepath.Join(dir, "j-s1"),
		}, nil, &out, &errBuf, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("unexpected openTUN")
			},
			applyServerInterface: func(context.Context, hostnet.Plan, int) error {
				applyCalled = true
				return errors.New("unexpected apply")
			},
		})
		if code != exitRuntime || tunOpened || applyCalled {
			t.Fatalf("managed server = (code=%d tun=%t apply=%t stderr=%q), want exitRuntime before TUN open",
				code, tunOpened, applyCalled, errBuf.String())
		}
	})

	// 1c. Manual TUN mode client must remain unaffected.
	t.Run("manual_client_unaffected_by_managed_lock", func(t *testing.T) {
		tunOpened := false
		var out, errBuf bytes.Buffer
		_ = run(t.Context(), []string{
			"client", "run", "--config", clientPath,
			"--mode", "manual", "--tun", "ovpnman",
		}, nil, &out, &errBuf, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("stop after reaching manual TUN")
			},
		})
		if !tunOpened {
			t.Fatalf("manual mode client was unexpectedly blocked (stderr=%q)", errBuf.String())
		}
	})

	// Release client 1; verify lock is released.
	stop1()
	<-done1

	// 2. Hold shared Windows host reservation with server (configure_interface=true).
	srvEntered := make(chan struct{})
	srvRelease := make(chan struct{})
	var srvRelOnce sync.Once
	stopSrv := func() { srvRelOnce.Do(func() { close(srvRelease) }) }
	srvDone := make(chan int, 1)
	var srvOut, srvErr bytes.Buffer
	go func() {
		srvDone <- run(t.Context(), []string{
			"server", "run", "--config", srvManagedPath,
			"--journal-dir", filepath.Join(dir, "j-s1-active"),
		}, nil, &srvOut, &srvErr, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				close(srvEntered)
				<-srvRelease
				return nil, "", errors.New("stop server 1")
			},
		})
	}()
	t.Cleanup(func() {
		stopSrv()
		select {
		case <-srvDone:
		default:
		}
	})
	<-srvEntered

	// 2a. Managed client with table 1051 blocked while server configures interface.
	t.Run("managed_client_blocked_while_server_active", func(t *testing.T) {
		tunOpened := false
		var out, errBuf bytes.Buffer
		code := run(t.Context(), []string{
			"client", "run", "--config", clientPath,
			"--mode", "managed", "--tun", "ovpnw3",
			"--table", "1051", "--journal-dir", filepath.Join(dir, "j-c3"),
		}, nil, &out, &errBuf, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("unexpected openTUN")
			},
		})
		if code != exitRuntime || tunOpened {
			t.Fatalf("client while server active = (code=%d tun=%t stderr=%q), want exitRuntime before TUN open",
				code, tunOpened, errBuf.String())
		}
	})

	// 2b. Second server configuring host interface is also blocked.
	t.Run("second_managed_server_blocked", func(t *testing.T) {
		tunOpened := false
		var out, errBuf bytes.Buffer
		code := run(t.Context(), []string{
			"server", "run", "--config", srvManaged2Path,
			"--journal-dir", filepath.Join(dir, "j-s2"),
		}, nil, &out, &errBuf, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("unexpected openTUN")
			},
		})
		if code != exitRuntime || tunOpened {
			t.Fatalf("second server = (code=%d tun=%t stderr=%q), want exitRuntime before TUN open",
				code, tunOpened, errBuf.String())
		}
	})

	// 2c. Server with configure_interface=false is unaffected.
	t.Run("unmanaged_server_unaffected", func(t *testing.T) {
		tunOpened := false
		var out, errBuf bytes.Buffer
		_ = run(t.Context(), []string{
			"server", "run", "--config", srvManualPath,
		}, nil, &out, &errBuf, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("stop after reaching unmanaged server TUN")
			},
		})
		if !tunOpened {
			t.Fatalf("configure_interface=false server was unexpectedly blocked (stderr=%q)", errBuf.String())
		}
	})

	// Stop server 1 (startup failure path in openTUN) -> verify lock released cleanly!
	stopSrv()
	<-srvDone

	t.Run("lock_released_after_server_startup_failure", func(t *testing.T) {
		reacquired := false
		var out, errBuf bytes.Buffer
		_ = run(t.Context(), []string{
			"client", "run", "--config", clientPath,
			"--mode", "managed", "--tun", "ovpnw4",
			"--table", "1051", "--journal-dir", filepath.Join(dir, "j-c4"),
		}, nil, &out, &errBuf, runtimeHooks{
			scopeDir: scopeHook,
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				reacquired = true
				return nil, "", errors.New("stop after reacquisition")
			},
		})
		if !reacquired {
			t.Fatalf("could not reacquire Windows managed lock after server failure (stderr=%q)", errBuf.String())
		}
	})
}

func TestWindowsServerApplyRoutePrecheckConflictLeavesNoState(t *testing.T) {
	origRunner := runWindowsNetsh
	origBackend := newWindowsServerBackend
	t.Cleanup(func() {
		runWindowsNetsh = origRunner
		newWindowsServerBackend = origBackend
	})

	dir := t.TempDir()
	_, _, _, _ = writeTestPKI(t, dir)
	configureTrue := true
	requirePurposeFalse := false
	srvCfg := defaultServerTemplate()
	srvCfg.Network = "udp"
	srvCfg.Listen = fmt.Sprintf("127.0.0.1:%d", reserveLoopbackPort(t))
	srvCfg.RequireClientPurpose = &requirePurposeFalse
	srvCfg.Gateway = "10.75.0.1/24"
	srvCfg.TunName = "ovpnsrvconf"
	srvCfg.ConfigureInterface = &configureTrue
	srvPath := filepath.Join(dir, "server-conflict.json")
	raw, _ := json.Marshal(srvCfg)
	if err := os.WriteFile(srvPath, raw, 0600); err != nil {
		t.Fatal(err)
	}

	// Simulate WindowsBackend.Apply failing precheck with ErrScopeConflict
	// before applying any addresses/routes/MTU.
	rec := &recordingHostBackend{}
	var applyAttempts, clearAttempts int
	var netshCalled bool
	runWindowsNetsh = func(context.Context, string, ...string) error {
		netshCalled = true
		return nil
	}
	newWindowsServerBackend = func(string, uint32) (hostnet.Backend, error) {
		return &conflictServerBackend{
			onApply: func() error { applyAttempts++; return hostnet.ErrScopeConflict },
			onClear: func() error { clearAttempts++; return nil },
			rec:     rec,
		}, nil
	}

	jDir := filepath.Join(dir, "srv-j-conflict")
	var stdout, stderr bytes.Buffer
	code := run(t.Context(), []string{"server", "run", "--config", srvPath, "--journal-dir", jDir}, nil, &stdout, &stderr, runtimeHooks{
		scopeDir: func() (string, error) { return filepath.Join(dir, "srv-conflict-scopes"), nil },
		openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) {
			s, _ := testkit.PacketPipe(8, 2048)
			return s, cfg.Name, nil
		},
	})
	if code != exitRuntime {
		t.Fatalf("server exit = %d, want %d (stderr=%q)", code, exitRuntime, stderr.String())
	}
	if applyAttempts != 1 || clearAttempts != 1 || netshCalled {
		t.Fatalf("unexpected server conflict lifecycle: apply=%d clear=%d netsh=%t", applyAttempts, clearAttempts, netshCalled)
	}
	if strings.Contains(stdout.String(), "starting OpenVPN server") {
		t.Fatalf("server reported ready despite route conflict: %q", stdout.String())
	}
	if _, err := os.Stat(filepath.Join(jDir, "lease.json")); !os.IsNotExist(err) {
		t.Fatalf("server lease.json remained after precheck rollback: err=%v", err)
	}
}

type conflictServerBackend struct {
	onApply func() error
	onClear func() error
	rec     *recordingHostBackend
}

func (b *conflictServerBackend) Apply(_ context.Context, _ hostnet.Plan) error {
	return b.onApply()
}

func (b *conflictServerBackend) Clear(_ context.Context, plan hostnet.Plan) error {
	_ = b.rec.Clear(context.Background(), plan)
	return b.onClear()
}

func TestWindowsDoctorDetectsPowerShellAndGetNetRoute(t *testing.T) {
	origSysDir := windowsSystemDirFn
	origProbe := checkWindowsPowerShellRouteCmdlet
	origRunProbe := runWindowsPowerShellProbe
	origTimeout := windowsPowerShellProbeTimeout
	t.Cleanup(func() {
		windowsSystemDirFn = origSysDir
		checkWindowsPowerShellRouteCmdlet = origProbe
		runWindowsPowerShellProbe = origRunProbe
		windowsPowerShellProbeTimeout = origTimeout
	})

	findCheck := func(checks []doctorCheck, name string) (doctorCheck, bool) {
		for _, c := range checks {
			if c.Name == name {
				return c, true
			}
		}
		return doctorCheck{}, false
	}

	makeFakeSysWithPS := func(t *testing.T) string {
		t.Helper()
		fakeSys := t.TempDir()
		psDir := filepath.Join(fakeSys, "WindowsPowerShell", "v1.0")
		if err := os.MkdirAll(psDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(psDir, "powershell.exe"), []byte("stub"), 0600); err != nil {
			t.Fatal(err)
		}
		return fakeSys
	}

	// 1. Missing PowerShell binary => deterministic warning (manual TUN unaffected).
	t.Run("missing_powershell_reports_warn", func(t *testing.T) {
		emptySys := t.TempDir()
		windowsSystemDirFn = func() (string, error) { return emptySys, nil }
		probeCalled := false
		checkWindowsPowerShellRouteCmdlet = func(string) error {
			probeCalled = true
			return nil
		}
		checks := collectPlatformDoctor("")
		psCheck, ok := findCheck(checks, "powershell_routing")
		if !ok || psCheck.Status != "warn" || !strings.Contains(psCheck.Detail, "not found") || !strings.Contains(psCheck.Detail, "manual TUN") {
			t.Fatalf("missing PowerShell check = %+v (found=%t), want status=warn noting not found and manual TUN", psCheck, ok)
		}
		if probeCalled {
			t.Fatal("cmdlet probe should not run when powershell.exe is missing")
		}
	})

	// 2. PowerShell present + NetTCPIP probe succeeds => deterministic OK.
	t.Run("powershell_and_nettcpip_probe_succeeds_reports_ok", func(t *testing.T) {
		fakeSys := makeFakeSysWithPS(t)
		windowsSystemDirFn = func() (string, error) { return fakeSys, nil }
		checkWindowsPowerShellRouteCmdlet = func(string) error { return nil }
		checks := collectPlatformDoctor("")
		psCheck, ok := findCheck(checks, "powershell_routing")
		if !ok || psCheck.Status != "ok" || !strings.Contains(psCheck.Detail, "Get-NetRoute") {
			t.Fatalf("probe ok check = %+v (found=%t), want status=ok mentioning Get-NetRoute", psCheck, ok)
		}
	})

	// 3. PowerShell present + NetTCPIP module unavailable => deterministic warning.
	t.Run("nettcpip_unavailable_reports_warn", func(t *testing.T) {
		fakeSys := makeFakeSysWithPS(t)
		windowsSystemDirFn = func() (string, error) { return fakeSys, nil }
		checkWindowsPowerShellRouteCmdlet = func(string) error {
			return fmt.Errorf("%w: The specified module 'NetTCPIP' was not loaded", errWindowsPowerShellNetTCPIPUnavailable)
		}
		checks := collectPlatformDoctor("")
		psCheck, ok := findCheck(checks, "powershell_routing")
		if !ok || psCheck.Status != "warn" || !strings.Contains(psCheck.Detail, "unavailable") || !strings.Contains(psCheck.Detail, "manual TUN") {
			t.Fatalf("unavailable NetTCPIP check = %+v (found=%t), want status=warn distinguishing unavailable module and manual TUN", psCheck, ok)
		}
	})

	// 4. Probe timeout => deterministic warning distinguishing timeout.
	t.Run("probe_timeout_reports_warn", func(t *testing.T) {
		fakeSys := makeFakeSysWithPS(t)
		windowsSystemDirFn = func() (string, error) { return fakeSys, nil }
		checkWindowsPowerShellRouteCmdlet = func(string) error {
			return fmt.Errorf("%w after 15s", errWindowsPowerShellProbeTimeout)
		}
		checks := collectPlatformDoctor("")
		psCheck, ok := findCheck(checks, "powershell_routing")
		if !ok || psCheck.Status != "warn" || !strings.Contains(psCheck.Detail, "timed out") || !strings.Contains(psCheck.Detail, "manual TUN") {
			t.Fatalf("timeout check = %+v (found=%t), want status=warn distinguishing timeout and manual TUN", psCheck, ok)
		}
	})

	// 5. Probe execution error => deterministic warning distinguishing execution error.
	t.Run("probe_execution_error_reports_warn", func(t *testing.T) {
		fakeSys := makeFakeSysWithPS(t)
		windowsSystemDirFn = func() (string, error) { return fakeSys, nil }
		checkWindowsPowerShellRouteCmdlet = func(string) error {
			return errors.New("CIM query failed: access denied")
		}
		checks := collectPlatformDoctor("")
		psCheck, ok := findCheck(checks, "powershell_routing")
		if !ok || psCheck.Status != "warn" || !strings.Contains(psCheck.Detail, "probe failed") || !strings.Contains(psCheck.Detail, "manual TUN") {
			t.Fatalf("probe error check = %+v (found=%t), want status=warn distinguishing probe failure and manual TUN", psCheck, ok)
		}
	})

	// 6. Probe command construction, bounded output, and error classification.
	t.Run("probe_command_and_error_classification", func(t *testing.T) {
		if origTimeout < 10*time.Second {
			t.Fatalf("default windowsPowerShellProbeTimeout = %s, want >= 10s", origTimeout)
		}
		var gotArgs []string
		var gotDeadline time.Duration
		runWindowsPowerShellProbe = func(ctx context.Context, _ string, args ...string) ([]byte, error) {
			gotArgs = append([]string(nil), args...)
			if dl, ok := ctx.Deadline(); ok {
				gotDeadline = time.Until(dl)
			}
			return nil, nil
		}
		if err := probeWindowsPowerShellRouteCmdlet(`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`); err != nil {
			t.Fatalf("probe success returned error: %v", err)
		}
		joined := strings.Join(gotArgs, " ")
		for _, want := range []string{"-NoProfile", "-NonInteractive", "Import-Module NetTCPIP", "Get-NetRoute -PolicyStore ActiveStore"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("probe args %q missing %q", joined, want)
			}
		}
		if gotDeadline <= 0 || gotDeadline > origTimeout+time.Second {
			t.Fatalf("probe deadline = %s, want bounded <= %s", gotDeadline, origTimeout)
		}

		// Timeout classification
		windowsPowerShellProbeTimeout = 10 * time.Millisecond
		runWindowsPowerShellProbe = func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
			<-ctx.Done()
			return []byte("partial output"), ctx.Err()
		}
		if err := probeWindowsPowerShellRouteCmdlet("powershell.exe"); !errors.Is(err, errWindowsPowerShellProbeTimeout) {
			t.Fatalf("timeout probe err = %v, want errWindowsPowerShellProbeTimeout", err)
		}
		windowsPowerShellProbeTimeout = origTimeout

		// Missing module classification
		runWindowsPowerShellProbe = func(context.Context, string, ...string) ([]byte, error) {
			return []byte("Import-Module : The specified module 'NetTCPIP' was not loaded because no valid module file was found in any module directory."), errors.New("exit status 1")
		}
		if err := probeWindowsPowerShellRouteCmdlet("powershell.exe"); !errors.Is(err, errWindowsPowerShellNetTCPIPUnavailable) {
			t.Fatalf("missing module err = %v, want errWindowsPowerShellNetTCPIPUnavailable", err)
		}

		// Generic execution failure classification + bounded summary
		runWindowsPowerShellProbe = func(context.Context, string, ...string) ([]byte, error) {
			return []byte(strings.Repeat("WMI-ERROR ", 60)), errors.New("exit status 1")
		}
		err := probeWindowsPowerShellRouteCmdlet("powershell.exe")
		if err == nil || errors.Is(err, errWindowsPowerShellProbeTimeout) || errors.Is(err, errWindowsPowerShellNetTCPIPUnavailable) {
			t.Fatalf("execution failure err = %v, want distinct execution error", err)
		}
		if len(err.Error()) > 360 {
			t.Fatalf("execution error was not bounded: len=%d", len(err.Error()))
		}

		// Bounded probe buffer discards overflow cleanly without returning error.
		var buf boundedProbeBuffer
		buf.limit = 16
		n, werr := buf.Write([]byte("0123456789abcdefghijklmnopqrstuvwxyz"))
		if werr != nil || n != 36 || !strings.HasSuffix(string(buf.Bytes()), "...[truncated]") {
			t.Fatalf("boundedProbeBuffer = (n=%d err=%v out=%q), want full count and truncated suffix", n, werr, string(buf.Bytes()))
		}
	})

	// 7. Manual TUN mode remains unaffected when PowerShell/NetTCPIP is absent.
	t.Run("manual_tun_mode_unaffected_without_powershell", func(t *testing.T) {
		emptySys := t.TempDir()
		windowsSystemDirFn = func() (string, error) { return emptySys, nil }
		checkWindowsPowerShellRouteCmdlet = func(string) error {
			return errWindowsPowerShellNetTCPIPUnavailable
		}

		dir := t.TempDir()
		pki, _, _, _ := writeTestPKI(t, dir)
		ovpn := fmt.Sprintf(
			"client\ndev tun\nproto udp\nremote 127.0.0.1 1194\nremote-cert-tls server\n<ca>\n%s\n</ca>\n<cert>\n%s\n</cert>\n<key>\n%s\n</key>\n",
			string(pki.CA), string(pki.Client.Certificate), string(pki.Client.PrivateKey),
		)
		clientPath := filepath.Join(dir, "manual.ovpn")
		if err := os.WriteFile(clientPath, []byte(ovpn), 0600); err != nil {
			t.Fatal(err)
		}
		tunOpened := false
		var out, errBuf bytes.Buffer
		_ = run(t.Context(), []string{"client", "run", "--config", clientPath, "--mode", "manual", "--tun", "ovpnmanps"}, nil, &out, &errBuf, runtimeHooks{
			openTUN: func(tun.Config) (tunnel.PacketConn, string, error) {
				tunOpened = true
				return nil, "", errors.New("stop after reaching manual TUN")
			},
		})
		if !tunOpened {
			t.Fatalf("manual TUN client was unexpectedly blocked without PowerShell: stderr=%q", errBuf.String())
		}
	})
}

func TestWindowsDoctorPowerShellRouteRealHostSmoke(t *testing.T) {
	checks := collectPlatformDoctor("")
	var psCheck doctorCheck
	found := false
	for _, c := range checks {
		if c.Name == "powershell_routing" {
			psCheck = c
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("collectPlatformDoctor missing powershell_routing check: %+v", checks)
	}
	switch psCheck.Status {
	case "ok":
		if !strings.Contains(psCheck.Detail, "Get-NetRoute") {
			t.Fatalf("real-host powershell_routing ok detail = %q, want mention of Get-NetRoute", psCheck.Detail)
		}
	case "warn":
		if !strings.Contains(psCheck.Detail, "manual TUN") {
			t.Fatalf("real-host powershell_routing warn detail = %q, want mention of manual TUN", psCheck.Detail)
		}
		if !strings.Contains(psCheck.Detail, "timed out") &&
			!strings.Contains(psCheck.Detail, "unavailable") &&
			!strings.Contains(psCheck.Detail, "not found") &&
			!strings.Contains(psCheck.Detail, "probe failed") {
			t.Fatalf("real-host powershell_routing warn detail = %q, want actionable failure reason", psCheck.Detail)
		}
		t.Skipf("real-host Windows NetTCPIP route probe unavailable or slow in this environment: %s", psCheck.Detail)
	default:
		t.Fatalf("real-host powershell_routing unexpected status = %+v, want ok or warn (never fail)", psCheck)
	}
}
