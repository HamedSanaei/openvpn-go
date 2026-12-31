//go:build !linux && !windows

package tun

import (
	"context"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// Device is an unavailable Linux TUN adapter placeholder on other platforms.
// A zero Device is not a usable adapter; obtain one through Open.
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
