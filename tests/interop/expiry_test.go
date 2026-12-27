//go:build linux

package interop_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func TestSessionExpiryOpenVPN(t *testing.T) {
	pki := testkit.NewPKI(t)
	f := makePKIFixture(t, interopPeer(t), pki)
	for _, option := range []string{"session-timeout 3", "inactive 3 4096"} {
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
			go func() { done <- c.Run(ctx, device) }()
			roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("before expiration"))
			waitForKeyID(t, c, 1)
			roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("after rekey"))
			err = <-done
			elapsed := time.Since(start)
			var stop *client.Error
			if !errors.As(err, &stop) || stop.Code != client.CodeSessionExpired || c.Stats().Attempts != 1 || elapsed < 2500*time.Millisecond || elapsed > 5*time.Second {
				t.Fatalf("Run after %v: %v, attempts=%d", elapsed, err, c.Stats().Attempts)
			}
		})
	}
}
