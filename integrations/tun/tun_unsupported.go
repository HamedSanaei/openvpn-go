//go:build !linux

package tun

import (
	"context"
	"errors"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// ErrUnsupported reports that the optional TUN adapter is Linux-only.
var ErrUnsupported = errors.New("Linux TUN adapter is unavailable on this platform")

// Device is an unavailable Linux TUN adapter placeholder on other platforms.
type Device struct{}

var _ tunnel.PacketConn = (*Device)(nil)

// Open validates cfg and reports ErrUnsupported on non-Linux platforms.
func Open(cfg Config) (*Device, error) {
	if _, err := cfg.normalize(); err != nil {
		return nil, err
	}
	return nil, ErrUnsupported
}

func (*Device) Name() string { return "" }

func (*Device) ReadPacket(context.Context, []byte) (int, error) { return 0, ErrUnsupported }

func (*Device) WritePacket(context.Context, []byte) error { return ErrUnsupported }

func (*Device) Close() error { return nil }
