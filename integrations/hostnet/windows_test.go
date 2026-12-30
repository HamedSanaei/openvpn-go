//go:build windows

package hostnet

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
)

func TestWindowsFileJournalSurvivesControllerExit(t *testing.T) {
	path := t.TempDir()
	first, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := OpenJournal(path); err == nil {
		other.Close()
		t.Fatal("journal lock was shared on Windows")
	}
	plan, err := samplePolicy().plan(generation().Control.Tunnel)
	if err != nil || first.Save(plan) != nil {
		first.Close()
		t.Fatalf("could not save lease: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := OpenJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	got, err := second.Load()
	if err != nil || got == nil || got.Link != plan.Link || len(got.Routes) != 1 {
		t.Fatalf("recovered journal: %+v, %v", got, err)
	}
	if err := second.Delete(); err != nil {
		t.Fatal(err)
	}
	if got, err := second.Load(); err != nil || got != nil {
		t.Fatalf("delete: %+v, %v", got, err)
	}
}

func TestWindowsBackendApplyClearAndRollback(t *testing.T) {
	var calls []string
	failAt := -1
	runner := func(_ context.Context, path string, args ...string) error {
		idx := len(calls)
		calls = append(calls, path+" "+strings.Join(args, " "))
		if idx == failAt {
			return errors.New("simulated failure")
		}
		return nil
	}

	b, err := newWindowsBackend("testvpn", 1050, true, `C:\Windows\System32\netsh.exe`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`, runner)
	if err != nil {
		t.Fatal(err)
	}
	journal, err := OpenJournal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()

	ctrl, err := New(samplePolicy(), b, journal)
	if err != nil {
		t.Fatal(err)
	}
	rollback, err := ctrl.Configure(t.Context(), generation())
	if err != nil {
		t.Fatalf("Configure: %v", err)
	}
	if len(calls) != 4 {
		t.Fatalf("expected 4 apply commands (addr, route, dns, nrpt), got %d: %v", len(calls), calls)
	}
	if !strings.Contains(calls[0], "address=10.8.0.9 mask=255.255.255.0 store=active") {
		t.Fatalf("unexpected address command: %s", calls[0])
	}
	if !strings.Contains(calls[1], "prefix=10.9.0.0/24 interface=testvpn store=active") {
		t.Fatalf("unexpected route command: %s", calls[1])
	}
	if !strings.Contains(calls[2], "set dnsservers name=testvpn source=static address=10.9.0.53") {
		t.Fatalf("unexpected dns command: %s", calls[2])
	}
	if !strings.Contains(calls[3], "Add-DnsClientNrptRule -Namespace '.corp.test'") || !strings.Contains(calls[3], "openvpn-go:testvpn") {
		t.Fatalf("unexpected NRPT command: %s", calls[3])
	}

	calls = nil
	rollback()
	if ctrl.CleanupError() != nil {
		t.Fatalf("CleanupError = %v", ctrl.CleanupError())
	}
	if len(calls) != 4 || !strings.Contains(calls[0], "Remove-DnsClientNrptRule") || !strings.Contains(calls[3], "delete address") {
		t.Fatalf("unexpected rollback commands: %v", calls)
	}

	// Partial failure during Apply triggers automatic rollback and clears journal.
	calls = nil
	failAt = 1
	if rb, err := ctrl.Configure(t.Context(), generation()); rb != nil || !errors.Is(err, ErrApply) {
		t.Fatalf("partial Apply = (hasRollback=%t, %v), want ErrApply", rb != nil, err)
	}
	if ctrl.CleanupError() != nil {
		t.Fatalf("rollback after partial Apply failed: %v", ctrl.CleanupError())
	}

	// Reject DNS policy when DNS is disabled on backend.
	noDNS, err := newWindowsBackend("testvpn", 1050, false, `C:\Windows\System32\netsh.exe`, "", runner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(samplePolicy(), noDNS, journal); !errors.Is(err, ErrPolicy) {
		t.Fatalf("expected ErrPolicy when DNS disabled on backend, got %v", err)
	}

	// IPv6 address and route formatting.
	calls = nil
	failAt = -1
	v6Plan := Plan{
		Link:      "testvpn",
		Table:     1050,
		Addresses: []netip.Prefix{netip.MustParsePrefix("fd00:49::2/64")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("fd00:50::/48")},
	}
	if err := noDNS.Apply(t.Context(), v6Plan); err != nil {
		t.Fatalf("IPv6 Apply: %v", err)
	}
	if len(calls) != 2 || !strings.Contains(calls[0], "ipv6 add address interface=testvpn address=fd00:49::2/64 store=active") ||
		!strings.Contains(calls[1], "ipv6 add route prefix=fd00:50::/48 interface=testvpn store=active") {
		t.Fatalf("unexpected IPv6 commands: %v", calls)
	}
}
