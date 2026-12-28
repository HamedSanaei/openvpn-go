package xray

import (
	"context"
	"sync/atomic"

	"github.com/hamedsanaei/openvpn-go/internal/mss"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type mssDevice struct {
	tunnel.PacketConn
	mtu atomic.Int32
}

func (d *mssDevice) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	n, err := d.PacketConn.ReadPacket(ctx, dst)
	if err == nil && n > 0 && n <= len(dst) {
		mss.Clamp(dst[:n], d.limit(dst[:n]))
	}
	return n, err
}

func (d *mssDevice) WritePacket(ctx context.Context, packet []byte) error {
	payload, changed := mss.ClampCopy(packet, d.limit(packet))
	if changed {
		defer clear(payload)
	}
	return d.PacketConn.WritePacket(ctx, payload)
}

func (d *mssDevice) limit(packet []byte) int {
	mtu := int(d.mtu.Load())
	if mtu < 1280 && len(packet) > 0 && packet[0]>>4 == 6 {
		return 0 // The Xray option represents a provisioned interface MTU.
	}
	return mtu
}
