package session

import (
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestMSSBudget(t *testing.T) {
	for _, tc := range []struct {
		network            string
		mode               tunnel.MSSMode
		max                int
		v1, stub, fragment bool
		want               int // -1 is invalid.
	}{
		{"udp", tunnel.MSSDisabled, 0, false, false, false, 0},
		{"udp", tunnel.MSSDisabled, 1, false, false, false, -1},
		{"udp4", tunnel.MSSMTU, 1492, false, false, false, 1440},
		{"udp6", tunnel.MSSMTU, 1492, false, false, false, 1420},
		{"udp6", tunnel.MSSPayload, 1400, false, false, false, 1376},
		{"udp4", tunnel.MSSPayload, 1400, true, false, false, 1379},
		{"udp4", tunnel.MSSPayload, 1400, false, true, false, 1375},
		{"udp4", tunnel.MSSPayload, 1400, false, true, true, 1371},
		{"udp6", tunnel.MSSFixed, 1300, false, true, true, 1300},
		{"tcp", tunnel.MSSFixed, 1300, false, false, false, 1300},
		{"tcp6", tunnel.MSSMTU, 1300, false, false, false, -1},
		{"udp", tunnel.MSSPayload, -1, false, false, false, -1},
		{"udp", tunnel.MSSFixed, 65536, false, false, false, -1},
		{"udp", 255, 1400, false, false, false, -1},
		{"udp6", tunnel.MSSMTU, 139, false, false, false, -1},
		{"udp6", tunnel.MSSMTU, 140, false, false, false, 68},
		{"udp4", tunnel.MSSMTU, 124, false, true, true, -1},
	} {
		opts := Options{TLS: tlscontrol.Options{Network: tc.network, FixedDataV1: tc.v1},
			MSSFix: tunnel.MSSFix{Mode: tc.mode, Max: tc.max}}
		if tc.stub {
			opts.TLS.Framing = tlscontrol.LZOStub
		}
		if tc.fragment {
			opts.FragmentSize = 1400
		}
		if got, ok := opts.MSSMTU(); ok != (tc.want >= 0) || ok && got != tc.want {
			t.Errorf("%+v: got %d, valid %v", tc, got, ok)
		}
	}
}

func TestMSSFragmentFramingBudget(t *testing.T) {
	for framing, want := range map[tlscontrol.Framing]int{"": 1372, tlscontrol.LZOStub: 1371, tlscontrol.Stub: 1371, tlscontrol.StubV2: 1372} {
		opts := Options{TLS: tlscontrol.Options{Network: "udp4", Framing: framing}, FragmentSize: 1400, MSSFix: tunnel.MSSFix{Mode: tunnel.MSSPayload, Max: 1400}}
		if mtu, ok := opts.MSSMTU(); !ok || mtu != want {
			t.Errorf("framing %q: got %d, valid %v, want %d", framing, mtu, ok, want)
		}
	}
}
