//go:build linux

package interop_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// Exercise the official server's address allocation and authenticated pushes.
// The test adapter cannot block outside DNS and must reject setup before I/O.
func TestTunnelMetadataOpenVPN(t *testing.T) {
	binary := interopPeer(t)
	pki := testkit.NewPKI(t)
	for _, tc := range []struct {
		name, directive string
		want            tunnel.Redirect
	}{
		{"private", "redirect-private autolocal block-local", tunnel.Redirect{
			Mode: tunnel.RedirectPrivate, AutoLocal: true, BlockLocal: true,
		}},
		{"gateway", "redirect-gateway def1 ipv6", tunnel.Redirect{
			Mode: tunnel.RedirectGateway, Def1: true, IPv6: true,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makePKIFixture(t, binary, pki)
			port := f.start(t, "tcp", "tls", false, "--server-ipv6", "fd4d:49::/64",
				"--push", "route-ipv6-gateway fd4d:49::1",
				"--push", "route 10.60.0.0 255.255.0.0",
				"--push", "route 10.60.8.0 255.255.255.0 net_gateway 7",
				"--push", "route-ipv6 fd4d:60::/48",
				"--push", tc.directive, "--push", "block-outside-dns",
				"--push", "dhcp-option DNS 10.49.0.53")
			c, err := client.New(f.config(pki, "tcp", "tls", port, false))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.Connect(t.Context()); err != nil {
				t.Fatal(err)
			}
			info, ok := c.ControlInfo()
			cfg := info.Tunnel
			if !ok || !netip.MustParsePrefix("10.49.0.0/24").Contains(info.TunnelIP) ||
				!netip.MustParsePrefix("fd4d:49::/64").Contains(info.TunnelIPv6.Addr()) ||
				!slices.Equal(cfg.Addresses(), []netip.Prefix{netip.PrefixFrom(info.TunnelIP, 24), info.TunnelIPv6}) ||
				cfg.GatewayIPv4.String() != "10.49.0.1" || cfg.GatewayIPv6.String() != "fd4d:49::1" ||
				cfg.Redirect != tc.want || !cfg.BlockOutsideDNS || len(cfg.DNS().Servers) != 1 {
				t.Fatalf("unexpected tunnel metadata: %+v", cfg)
			}
			if !slices.Equal(cfg.Routes(), []tunnel.Route{
				{Destination: netip.MustParsePrefix("10.60.0.0/16")},
				{Destination: netip.MustParsePrefix("fd4d:60::/48")},
			}) || !slices.Equal(cfg.ExcludedRoutes(), []tunnel.ExcludedRoute{
				{Destination: netip.MustParsePrefix("10.60.8.0/24"), Metric: 7, HasMetric: true},
			}) {
				t.Fatalf("unexpected VPN routes %v or exclusions %v", cfg.Routes(), cfg.ExcludedRoutes())
			}

			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			dev := new(noDNSGuard)
			var restored int
			err = c.RunConfigured(ctx, dev, func(_ context.Context, g client.TunnelGeneration) (func(), error) {
				if !g.Control.Tunnel.BlockOutsideDNS {
					return nil, nil
				}
				return func() { restored++ }, errors.New("private adapter diagnostic")
			})
			var failure *client.Error
			if !errors.As(err, &failure) || failure.Code != client.CodeTunnel ||
				strings.Contains(err.Error(), "private adapter diagnostic") || restored != 1 || dev.calls.Load() != 0 {
				t.Fatalf("unsafe adapter rejection: %v, restored=%d, calls=%d", err, restored, dev.calls.Load())
			}
		})
	}
}

type noDNSGuard struct{ calls atomic.Int32 }

func (d *noDNSGuard) ReadPacket(context.Context, []byte) (int, error) {
	d.calls.Add(1)
	return 0, errors.New("unexpected read")
}

func (d *noDNSGuard) WritePacket(context.Context, []byte) error {
	d.calls.Add(1)
	return errors.New("unexpected write")
}

func (*noDNSGuard) Close() error { return nil }
