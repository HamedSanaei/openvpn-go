//go:build linux

package interop_test

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/profile"
)

// A generated IP SAN and mutual TLS exercise the ordinary import policy.
// The first packet fits a single record. The second needs at least three
// when fragmentation is enabled, in each direction and across the rekey.
func TestUDPFragmentAndStubOpenVPN(t *testing.T) {
	binary := interopPeer(t)
	pki := testkit.NewPKI(t)
	f := makeFixture(t, binary, pki)
	for _, tc := range []struct {
		network, framing string
		fragment         bool
	}{
		{"udp", "", true},
		{"udp", "comp-lzo no", true},
		{"udp", "compress stub", true},
		{"udp", "compress stub-v2", true},
		{"udp", "compress stub", false},
		{"udp", "compress stub-v2", false},
		{"tcp", "compress stub", false},
		{"tcp", "compress stub-v2", false},
	} {
		t.Run(fmt.Sprintf("%s/fragment=%t/%s", tc.network, tc.fragment, tc.framing), func(t *testing.T) {
			var args []string
			var directives string
			if tc.fragment {
				args = append(args, "--fragment", "600")
				directives += "fragment 600\n"
			}
			if tc.framing != "" {
				option, mode, _ := strings.Cut(tc.framing, " ")
				policy := "no"
				if option == "comp-lzo" {
					policy = "asym" // Required by the reference peer for legacy framing.
				}
				args = append(args, "--allow-compression", policy, "--"+option, mode, "--push", tc.framing)
				directives += tc.framing + "\n"
			}
			port, echo := startDataPeer(t, f, tc.network, "tls", false, "1.3", "AES-256-GCM", args...)
			text := fmt.Sprintf("client\ndev tun\nremote 127.0.0.1 %d %s\nremote-cert-tls server\n", port, tc.network)
			cfg, _, err := profile.Parse(strings.NewReader(text+directives+profilePKI(pki)), profile.Options{
				AllowLegacyUDPFragmentation: tc.fragment, AllowStubFraming: tc.framing != "",
			})
			if err != nil {
				t.Fatal(err)
			}
			cfg.RekeyInterval = 2 * time.Second
			c, app := connectData(t, cfg)
			info, ok := c.ControlInfo()
			if !ok || info.MaxTunnelPacketSize != 1500 || info.KeyDerivation != client.KeyDerivationTLSExporter {
				t.Fatal("unexpected tunnel budget or key derivation")
			}
			source := info.TunnelIP.AsSlice()
			roundtrip(t, app, echo, source, []byte("small datagram"))
			payload := bytes.Repeat([]byte{0xfa, 0xfb, 0x50, 0x00}, 350)
			roundtrip(t, app, echo, source, payload)
			waitForKeyID(t, c, 1)
			roundtrip(t, app, echo, source, payload)
		})
	}
}
