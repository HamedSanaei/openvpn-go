// Package tun provides an optional Layer 3 TUN adapter implementing
// tunnel.PacketConn for an embedding server, client or packet application.
// On Linux it uses /dev/net/tun; on Windows it loads a verified, pinned,
// Authenticode-signed official Wintun DLL. The adapter owns only the fresh,
// nonpersistent interface it creates; host addresses, MTU, routes, DNS, NAT,
// forwarding and privileges remain application-owned.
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

// Pinned official Wintun prebuilt release metadata (https://www.wintun.net/).
// The prebuilt signed DLL is not bundled in this MIT source repository; users
// install it through the verified setup flow and Open verifies its exact
// SHA-256 digest and Authenticode signature before loading.
const (
	WintunVersion           = "0.14.1"
	WintunArchiveURL        = "https://www.wintun.net/builds/wintun-0.14.1.zip"
	WintunArchiveSHA256     = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
	WintunAMD64DLLSHA256    = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
	WintunARM64DLLSHA256    = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"
	WintunLicenseTextSHA256 = "183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2"
)

// WintunExpectedSHA256 returns the pinned official wintun.dll SHA-256 digest
// for the given Go architecture name.
func WintunExpectedSHA256(goarch string) (string, bool) {
	switch goarch {
	case "amd64":
		return WintunAMD64DLLSHA256, true
	case "arm64":
		return WintunARM64DLLSHA256, true
	default:
		return "", false
	}
}

// ErrConfig reports an invalid adapter configuration.
var ErrConfig = errors.New("invalid TUN adapter configuration")

// ErrUnsupported reports that the optional TUN adapter is unavailable on this
// platform.
var ErrUnsupported = errors.New("TUN adapter is unavailable on this platform")

// ErrDriver reports that the platform tunnel driver (such as a verified
// official wintun.dll on Windows) is missing, unverified or cannot be loaded.
var ErrDriver = errors.New("TUN driver unavailable or unverified")

// Config names a fresh nonpersistent Layer 3 TUN interface and bounds its
// complete Layer 3 packets. The caller remains responsible for configuring
// the interface address, MTU, link state, routes and cleanup of any separately
// provisioned host resources.
type Config struct {
	Name string
	// MTU is the adapter packet ceiling. Zero uses DefaultMTU. Values outside
	// tunnel.ValidMTU's supported range are rejected.
	MTU int
	// WintunDLL optionally specifies the exact absolute path to a pinned,
	// signed official wintun.dll on Windows. Ignored on non-Windows platforms.
	// When empty on Windows, Open checks only fixed local installation paths
	// (never the current working directory or PATH).
	WintunDLL string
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
