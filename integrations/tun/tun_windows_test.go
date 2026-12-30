//go:build windows

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/tunnel"
	"golang.org/x/sys/windows"
)

func TestWintunVerifyRejectsUntrustedPaths(t *testing.T) {
	dir := t.TempDir()
	fakeDLL := filepath.Join(dir, "wintun.dll")
	if err := os.WriteFile(fakeDLL, []byte("not-a-valid-wintun-dll"), 0600); err != nil {
		t.Fatal(err)
	}
	wrongName := filepath.Join(dir, "other.dll")
	if err := os.WriteFile(wrongName, []byte("other"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		path string
	}{
		{"empty", ""},
		{"relative", "wintun.dll"},
		{"unc", `\\server\share\wintun.dll`},
		{"wrong filename", wrongName},
		{"missing file", filepath.Join(dir, "missing", "wintun.dll")},
		{"tampered hash", fakeDLL},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyWintunDLL(tc.path); !errors.Is(err, ErrDriver) {
				t.Fatalf("VerifyWintunDLL(%q) = %v, want ErrDriver", tc.path, err)
			}
		})
	}
	if _, err := verifyWintunDLLForArch(fakeDLL, "386", func(string) error { return nil }); !errors.Is(err, ErrDriver) {
		t.Fatalf("unsupported arch = %v, want ErrDriver", err)
	}
}

type fakeWintunSession struct {
	mu           sync.Mutex
	rx           [][]byte
	tx           [][]byte
	released     int
	overflowOnce bool
	rxReady      chan struct{}
	closed       bool
	closeCount   int
}

func newFakeWintunSession() *fakeWintunSession {
	return &fakeWintunSession{rxReady: make(chan struct{}, 16)}
}

func (f *fakeWintunSession) pushRX(pkt []byte) {
	f.mu.Lock()
	f.rx = append(f.rx, append([]byte(nil), pkt...))
	f.mu.Unlock()
	select {
	case f.rxReady <- struct{}{}:
	default:
	}
}

func (f *fakeWintunSession) ReceivePacket() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, windows.ERROR_HANDLE_EOF
	}
	if len(f.rx) == 0 {
		return nil, windows.ERROR_NO_MORE_ITEMS
	}
	pkt := f.rx[0]
	f.rx = f.rx[1:]
	return pkt, nil
}

func (f *fakeWintunSession) ReleaseReceivePacket([]byte) {
	f.mu.Lock()
	f.released++
	f.mu.Unlock()
}

func (f *fakeWintunSession) AllocateSendPacket(size int) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil, windows.ERROR_HANDLE_EOF
	}
	if f.overflowOnce {
		f.overflowOnce = false
		return nil, windows.ERROR_BUFFER_OVERFLOW
	}
	return make([]byte, size), nil
}

func (f *fakeWintunSession) SendPacket(pkt []byte) {
	f.mu.Lock()
	f.tx = append(f.tx, append([]byte(nil), pkt...))
	f.mu.Unlock()
}

func (f *fakeWintunSession) WaitReadable(ctx context.Context, closeCh <-chan struct{}) error {
	select {
	case <-f.rxReady:
		return nil
	case <-closeCh:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (f *fakeWintunSession) Close() error {
	f.mu.Lock()
	f.closed = true
	f.closeCount++
	f.mu.Unlock()
	return nil
}

func validIPv4Packet(totalLen int) []byte {
	pkt := make([]byte, totalLen)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(totalLen))
	return pkt
}

func TestWindowsDevicePacketContractAndCancellation(t *testing.T) {
	sess := newFakeWintunSession()
	dev := newDevice("ovpn0", 42, 1280, sess)
	if dev.Name() != "ovpn0" || dev.LUID() != 42 {
		t.Fatalf("unexpected identity: name=%q luid=%d", dev.Name(), dev.LUID())
	}

	// Write validation: empty, malformed, oversized rejected before session I/O.
	if err := dev.WritePacket(t.Context(), nil); !errors.Is(err, tunnel.ErrInvalidPacket) {
		t.Fatalf("empty write = %v, want ErrInvalidPacket", err)
	}
	if err := dev.WritePacket(t.Context(), []byte{0x45, 0x00}); !errors.Is(err, tunnel.ErrInvalidPacket) {
		t.Fatalf("short write = %v, want ErrInvalidPacket", err)
	}
	if err := dev.WritePacket(t.Context(), validIPv4Packet(1281)); !errors.Is(err, tunnel.ErrMTUExceeded) {
		t.Fatalf("oversized write = %v, want ErrMTUExceeded", err)
	}

	// Transient ring overflow backs off and succeeds.
	sess.overflowOnce = true
	wantTX := validIPv4Packet(64)
	if err := dev.WritePacket(t.Context(), wantTX); err != nil {
		t.Fatalf("WritePacket after transient overflow: %v", err)
	}
	if len(sess.tx) != 1 || !bytes.Equal(sess.tx[0], wantTX) {
		t.Fatalf("unexpected TX capture: %d packets", len(sess.tx))
	}

	// Oversized read returns ErrShortBuffer, releases packet, and next valid read succeeds.
	sess.pushRX(validIPv4Packet(1281))
	dst := make([]byte, 1280)
	if _, err := dev.ReadPacket(t.Context(), dst); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("oversized read = %v, want io.ErrShortBuffer", err)
	}
	wantRX := validIPv4Packet(80)
	sess.pushRX(wantRX)
	n, err := dev.ReadPacket(t.Context(), dst)
	if err != nil || n != len(wantRX) || !bytes.Equal(dst[:n], wantRX) {
		t.Fatalf("ReadPacket = (%d, %v), want %d", n, err, len(wantRX))
	}
	if sess.released != 2 {
		t.Fatalf("released = %d, want 2", sess.released)
	}

	// Blocked ReadPacket honors context cancellation immediately.
	cancelCtx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
	defer cancel()
	if _, err := dev.ReadPacket(cancelCtx, dst); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timed out ReadPacket = %v, want DeadlineExceeded", err)
	}

	// Concurrent Close unblocks in-flight ReadPacket and closes session exactly once.
	readDone := make(chan error, 1)
	go func() {
		_, err := dev.ReadPacket(t.Context(), dst)
		readDone <- err
	}()
	time.Sleep(15 * time.Millisecond)
	if err := dev.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := <-readDone; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ReadPacket during Close = %v, want net.ErrClosed", err)
	}
	if err := dev.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if sess.closeCount != 1 {
		t.Fatalf("session closed %d times, want 1", sess.closeCount)
	}
	if err := dev.WritePacket(t.Context(), wantTX); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("WritePacket after Close = %v, want net.ErrClosed", err)
	}
}

func TestWintunAdapterLockExclusivityAndPreExistingRejection(t *testing.T) {
	lock1, err := acquireWintunAdapterLock("ovpnlock0")
	if err != nil {
		t.Fatalf("acquire lock1: %v", err)
	}
	// Second concurrent owner for same adapter name (case-insensitive) must fail closed.
	if lock2, err := acquireWintunAdapterLock("OVPNLOCK0"); !errors.Is(err, ErrAdapterBusy) {
		if lock2 != nil {
			_ = lock2.Close()
		}
		t.Fatalf("concurrent same-name lock = %v, want ErrAdapterBusy", err)
	}
	// Distinct adapter name can coexist.
	lockOther, err := acquireWintunAdapterLock("ovpnlock1")
	if err != nil {
		_ = lock1.Close()
		t.Fatalf("acquire distinct lock: %v", err)
	}
	if err := lockOther.Close(); err != nil {
		_ = lock1.Close()
		t.Fatalf("close lockOther: %v", err)
	}
	// After release, the original adapter name can be cleanly re-acquired.
	if err := lock1.Close(); err != nil {
		t.Fatalf("close lock1: %v", err)
	}
	lockReacquired, err := acquireWintunAdapterLock("ovpnlock0")
	if err != nil {
		t.Fatalf("reacquire after close: %v", err)
	}
	if err := lockReacquired.Close(); err != nil {
		t.Fatalf("close lockReacquired: %v", err)
	}

	// Pre-existing adapter detection must close the probe handle and fail closed.
	var closedHandle uintptr
	err = ensureFreshAdapter(
		"ovpnexist0",
		func() uintptr { return 0xdeadbeef },
		func(h uintptr) { closedHandle = h },
	)
	if !errors.Is(err, ErrAdapterBusy) || closedHandle != 0xdeadbeef {
		t.Fatalf("pre-existing adapter probe = (%v, closed=%#x), want ErrAdapterBusy and handle closed", err, closedHandle)
	}
	if err := ensureFreshAdapter("ovpnfresh0", func() uintptr { return 0 }, func(uintptr) {
		t.Fatal("unexpected close on absent adapter")
	}); err != nil {
		t.Fatalf("absent adapter probe failed: %v", err)
	}
}

func TestWindowsLiveWintunAdapter(t *testing.T) {
	if os.Getenv("OPENVPN_WINTUN_TEST") != "1" {
		t.Skip("requires Administrator privileges and a pinned official wintun.dll (set OPENVPN_WINTUN_TEST=1)")
	}
	// Exercise repeated Open/Close on the same adapter name and verify the
	// nonpersistent Wintun 0.14.1 adapter is removed after Close.
	for i := range 2 {
		dev, err := Open(Config{Name: "ovpntest0", MTU: 1500, WintunDLL: os.Getenv("OPENVPN_WINTUN_DLL")})
		if err != nil {
			t.Fatalf("iteration %d Open live Wintun adapter: %v", i, err)
		}
		t.Cleanup(func() { _ = dev.Close() })
		if dev.LUID() == 0 {
			t.Fatalf("iteration %d expected nonzero interface LUID", i)
		}
		if err := dev.Close(); err != nil {
			t.Fatalf("iteration %d Close live Wintun adapter: %v", i, err)
		}
		if iface, err := net.InterfaceByName("ovpntest0"); err == nil {
			t.Fatalf("iteration %d Wintun adapter %q still present after Close: %+v", i, iface.Name, iface)
		}
	}
}
