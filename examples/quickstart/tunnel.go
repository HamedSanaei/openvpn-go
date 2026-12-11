package main

import "context"

// discardTunnel is a compile-safe example boundary. A real embedding should
// replace it with a TUN device or userspace adapter that owns routes, DNS and
// firewall policy. The client borrows and never closes the tunnel.
type discardTunnel struct{}

func (*discardTunnel) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func (*discardTunnel) WritePacket(ctx context.Context, _ []byte) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

func (*discardTunnel) Close() error { return nil }
