// Package tun provides an optional Linux Layer 3 TUN adapter implementing
// tunnel.PacketConn for an embedding server or another packet application.
// The adapter owns only the fresh, nonpersistent interface it creates; host
// addresses, MTU, routes, DNS, NAT, forwarding and privileges remain
// application-owned.
package tun

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// DefaultMTU is used when Config.MTU is zero.
const DefaultMTU = 1500

// ErrConfig reports an invalid adapter configuration.
var ErrConfig = errors.New("invalid Linux TUN adapter configuration")

// ErrUnsupported reports that the optional TUN adapter is unavailable on this
// platform.
var ErrUnsupported = errors.New("Linux TUN adapter is unavailable on this platform")

// Config names a fresh nonpersistent Linux TUN interface and bounds its
// complete Layer 3 packets. The caller remains responsible for configuring
// the interface address, MTU, link state, routes and cleanup of any separately
// provisioned host resources.
type Config struct {
	Name string
	// MTU is the adapter packet ceiling. Zero uses DefaultMTU. Values outside
	// tunnel.ValidMTU's supported range are rejected.
	MTU int
}

func (c Config) normalize() (Config, error) {
	if len(c.Name) == 0 || len(c.Name) > 15 || c.Name == "." || c.Name == ".." {
		return Config{}, ErrConfig
	}
	for i := 0; i < len(c.Name); i++ {
		ch := c.Name[i]
		if ch <= 32 || ch >= 127 || ch == '/' || ch == ':' || ch == '%' {
			return Config{}, fmt.Errorf("%w: invalid interface name", ErrConfig)
		}
	}
	if c.MTU == 0 {
		c.MTU = DefaultMTU
	}
	if !tunnel.ValidMTU(c.MTU) || c.MTU < 68 || c.MTU > transport.MaxPacketSize {
		return Config{}, ErrConfig
	}
	return c, nil
}

func validIPPacket(packet []byte) bool {
	if len(packet) < 20 {
		return false
	}
	switch packet[0] >> 4 {
	case 4:
		ihl := int(packet[0]&15) * 4
		return ihl >= 20 && ihl <= len(packet) && int(binary.BigEndian.Uint16(packet[2:4])) == len(packet)
	case 6:
		return len(packet) >= 40 && int(binary.BigEndian.Uint16(packet[4:6]))+40 == len(packet)
	default:
		return false
	}
}
