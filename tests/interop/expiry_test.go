//go:build linux

package interop_test

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type expiryDevice struct {
	transport.PacketConn
	drops atomic.Int64
}

func (d *expiryDevice) WritePacket(ctx context.Context, packet []byte) error {
	if len(packet) > 256 {
		d.drops.Add(1)
		return tunnel.ErrMTUExceeded
	}
	return d.PacketConn.WritePacket(ctx, packet)
}

func TestSessionExpiryOpenVPN(t *testing.T) {
	pki := testkit.NewPKI(t)
	f := makePKIFixture(t, interopPeer(t), pki)
	for _, option := range []string{"session-timeout 3", "inactive 3 4096", "inactive 3 150"} {
		t.Run(option, func(t *testing.T) {
			port, echo := startDataPeer(t, f, "tcp", "tls", false, "1.3", "AES-256-GCM", "--push", option, "--reneg-sec", "0")
			cfg := f.config(pki, "tcp", "tls", port, false)
			cfg.Retry.MaxAttempts = client.UnlimitedAttempts
			cfg.RekeyInterval = time.Second
			c, err := client.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 9*time.Second)
			defer cancel()
			if err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			info, ok := c.ControlInfo()
			if !ok {
				t.Fatal("missing negotiation")
			}
			device, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
			defer device.Close()
			defer app.Close()
			done := make(chan error, 1)
			sink := &expiryDevice{PacketConn: device}
			go func() { done <- c.Run(ctx, sink) }()
			roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("before expiration"))
			waitForKeyID(t, c, 1)
			roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("after rekey"))
			// Together the two completed round trips cross the 150-byte
			// threshold only after the reply following the soft reset.
			if option == "inactive 3 150" {
				activity := time.Now()
				remote := &net.UDPAddr{IP: info.TunnelIP.AsSlice(), Port: 26617}
				tick := time.NewTicker(400 * time.Millisecond)
				defer tick.Stop()
			drain:
				for {
					select {
					case err = <-done:
						break drain
					case <-tick.C:
						if _, writeErr := echo.WriteToUDP(make([]byte, 320), remote); writeErr != nil {
							t.Fatal(writeErr)
						}
					}
				}
				if sink.drops.Load() < 2 || time.Since(activity) < 2500*time.Millisecond || time.Since(activity) > 4500*time.Millisecond {
					t.Fatalf("time since activity=%v, drops=%d", time.Since(activity), sink.drops.Load())
				}
			} else {
				err = <-done
			}
			elapsed := time.Since(start)
			var stop *client.Error
			if !errors.As(err, &stop) || stop.Code != client.CodeSessionExpired || c.Stats().Attempts != 1 || elapsed < 2500*time.Millisecond || elapsed > 6*time.Second {
				t.Fatalf("Run after %v: %v, attempts=%d", elapsed, err, c.Stats().Attempts)
			}
		})
	}
}
