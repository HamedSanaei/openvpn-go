//go:build !linux && !windows

package tun

import (
	"context"
	"errors"
	"testing"
)

func TestUnsupportedPlatform(t *testing.T) {
	device, err := Open(Config{Name: "ovpn-test0", MTU: 1500})
	if device != nil || !errors.Is(err, ErrUnsupported) {
		t.Fatalf("Open on non-Linux = (%v, %v), want (nil, ErrUnsupported)", device, err)
	}
	var unavailable Device
	if unavailable.Name() != "" {
		t.Fatalf("unavailable adapter name = %q", unavailable.Name())
	}
	if state, err := unavailable.ReadPacket(context.Background(), make([]byte, 64)); state != 0 || !errors.Is(err, ErrUnsupported) {
		t.Fatalf("ReadPacket = (%d, %v), want (0, ErrUnsupported)", state, err)
	}
	if err := unavailable.WritePacket(context.Background(), make([]byte, 20)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("WritePacket = %v, want ErrUnsupported", err)
	}
	if err := unavailable.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
}
