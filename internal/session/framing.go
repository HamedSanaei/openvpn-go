package session

import "github.com/hamedsanaei/openvpn-go/internal/tlscontrol"

const (
	uncompressedLZO  = 0xfa
	uncompressedSwap = 0xfb
	stubV2Escape     = 0x50
)

// Framing is applied once per tunnel packet, inside any fragment headers.
// Only the two single-byte modes require a scratch buffer. Valid TUN IP
// packets and the OpenVPN keepalive never start with the v2 escape byte.
func framingOverhead(mode tlscontrol.Framing) int {
	if mode == tlscontrol.LZOStub || mode == tlscontrol.Stub {
		return 1
	}
	return 0
}

func framePacket(mode tlscontrol.Framing, scratch, packet []byte) []byte {
	switch mode {
	case tlscontrol.LZOStub:
		return append(append(scratch[:0], uncompressedLZO), packet...)
	case tlscontrol.Stub:
		framed := append(scratch[:0], packet...)
		framed = append(framed, packet[0])
		framed[0] = uncompressedSwap
		return framed
	default:
		return packet
	}
}

// unframePacket consumes authenticated, owned plaintext. Never interpret
// compressed bytes or strip a v2 escape to reveal a hidden IP packet.
func unframePacket(mode tlscontrol.Framing, packet []byte) []byte {
	switch mode {
	case "":
		return packet
	case tlscontrol.LZOStub:
		if len(packet) > 1 && packet[0] == uncompressedLZO {
			return packet[1:]
		}
	case tlscontrol.Stub:
		if len(packet) > 1 && packet[0] == uncompressedSwap {
			last := len(packet) - 1
			packet[0], packet[last] = packet[last], 0
			return packet[:last]
		}
	case tlscontrol.StubV2:
		if len(packet) != 0 && packet[0] != stubV2Escape {
			return packet
		}
	}
	clear(packet)
	return nil
}
