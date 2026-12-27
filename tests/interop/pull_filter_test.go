//go:build linux

package interop_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/profile"
)

func TestPullFiltersOpenVPN(t *testing.T) {
	binary := interopPeer(t)
	pki := testkit.NewPKI(t)
	for _, tc := range []struct {
		name, rules string
		routes, dns int
		reject      bool
	}{
		{"default", "", 2, 2, false},
		{"select", "pull-filter accept 'route 10.42.'\npull-filter ignore 'route '\n" +
			"pull-filter ignore 'dhcp-option DNS 10.49.0.53'\n", 1, 1, false},
		{"nopull", "route-nopull\npull-filter accept route\n", 0, 0, false},
		{"reject", "pull-filter reject 'dhcp-option DNS'\n", 0, 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := makeFixture(t, binary, pki)
			port := f.start(t, "tcp", "tls", false,
				"--push", "route 10.42.0.0 255.255.0.0", "--push", "route 10.43.0.0 255.255.0.0",
				"--push", "dhcp-option DNS 10.49.0.53", "--push", "dhcp-option DNS 10.49.0.54")
			source := fmt.Sprintf("client\ndev tun\nremote 127.0.0.1 %d tcp4\nremote-cert-tls server\nverify-x509-name %s name\n",
				port, testkit.TestServerName) + tc.rules + profilePKI(pki)
			cfg, warnings, err := profile.Parse(strings.NewReader(source), profile.Options{})
			if err != nil || len(warnings) != 0 {
				t.Fatalf("profile: %v, %v", warnings, err)
			}
			c, err := client.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.Connect(t.Context())
			info, ok := c.ControlInfo()
			if tc.reject {
				var failure *client.Error
				if !errors.As(err, &failure) || failure.Code != client.CodeProtocol || ok {
					t.Fatalf("rejected DNS push: connected=%t err=%v", ok, err)
				}
				return
			}
			if err != nil || !ok || !info.Tunnel.IPv4.IsValid() || info.DataCipher != "AES-256-GCM" {
				t.Fatalf("tunnel negotiation: connected=%t err=%v", ok, err)
			}
			routes, dns := info.Tunnel.Routes(), info.Tunnel.DNS()
			if len(routes) != tc.routes || info.Tunnel.GatewayIPv4.IsValid() != (tc.routes != 0) ||
				tc.routes == 1 && routes[0].Destination.String() != "10.42.0.0/16" {
				t.Fatal("unexpected route or gateway selection")
			}
			if tc.dns == 0 {
				if len(dns.Servers) != 0 {
					t.Fatal("route-nopull published DNS")
				}
			} else if len(dns.Servers) != 1 || len(dns.Servers[0].Addresses) != tc.dns ||
				tc.dns == 1 && dns.Servers[0].Addresses[0].String() != "10.49.0.54:53" {
				t.Fatal("unexpected DNS selection")
			}
		})
	}
}
