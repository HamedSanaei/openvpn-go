package session

import (
	"strings"

	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// MSSMTU converts an OpenVPN mssfix maximum to an inner IP ceiling.
// Network is updated for the actual remote after DNS and failover.
func (o Options) MSSMTU() (int, bool) {
	fix := o.MSSFix
	if fix.Mode == tunnel.MSSDisabled {
		return 0, fix.Max == 0
	}
	if fix.Max <= 0 || fix.Max > 65535 {
		return 0, false
	}
	if fix.Mode == tunnel.MSSFixed {
		return fix.Max, tunnel.ValidMTU(fix.Max)
	}
	if !strings.HasPrefix(o.TLS.Network, "udp") {
		return 0, false
	}
	limit := fix.Max
	switch fix.Mode {
	case tunnel.MSSMTU:
		limit -= 20 + 8
		if o.TLS.Network == "udp6" {
			limit -= 20
		}
	case tunnel.MSSPayload:
		// The limit already excludes IP and UDP.
	default:
		return 0, false
	}
	if o.TLS.FixedDataV1 {
		limit -= data.OverheadV1
	} else {
		limit -= data.Overhead
	}
	if o.FragmentSize != 0 {
		limit -= fragmentHeaderSize
	}
	if o.TLS.AllowLZOStub || o.FragmentSize != 0 {
		limit-- // The uncompressed marker is part of every packet.
	}
	return limit, limit >= 68
}
