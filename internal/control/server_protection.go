package control

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/pemutil"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
)

const (
	serverV2KeySize   = 128
	minWrappedKeySize = sha256.Size + staticSize + 2
	maxV2MetadataSize = 733
	earlyNegotiation  = 0x0f000000
	earlyMask         = 0xff000000
)

// ServerProtection holds validated outer control-channel protection for an
// inbound OpenVPN server: plain, tls-auth, tls-crypt, or tls-crypt-v2.
// It is immutable after construction and safe for concurrent stateless checks.
type ServerProtection struct {
	mode     Mode
	base     Protection
	wrapEnc  cipher.Block
	wrapAuth []byte
}

// NewServerProtection validates and snapshots outer control protection for the
// server role. For tls-crypt, server sends with slot 0 and receives with slot 1.
// For tls-crypt-v2, encoded must contain an "OpenVPN tls-crypt-v2 server key"
// PEM block (128 bytes: AES-256 wrap key in [0:32], HMAC-SHA256 key in [64:96]).
func NewServerProtection(mode Mode, direction Direction, digest string, encoded []byte) (ServerProtection, error) {
	if len(encoded) > 16*1024 {
		return ServerProtection{}, ErrProtection
	}
	switch mode {
	case Plain:
		if len(encoded) != 0 || direction != Bidirectional || digest != "" {
			return ServerProtection{}, ErrProtection
		}
		return ServerProtection{mode: Plain}, nil
	case TLSAuth:
		base, err := NewProtection(TLSAuth, direction, digest, encoded)
		if err != nil {
			return ServerProtection{}, err
		}
		return ServerProtection{mode: TLSAuth, base: base}, nil
	case TLSCrypt:
		if direction != Bidirectional || digest != "" {
			return ServerProtection{}, ErrProtection
		}
		raw, err := parseStaticKey(encoded)
		if err != nil {
			return ServerProtection{}, err
		}
		defer clear(raw)
		p := Protection{mode: TLSCrypt, digest: sha256.New}
		// Server uses slot 0 to transmit and slot 1 to receive (Direction0).
		p.tx = p.newKey(raw[:128])
		p.rx = p.newKey(raw[128:256])
		return ServerProtection{mode: TLSCrypt, base: p}, nil
	case TLSCryptV2:
		if direction != Bidirectional || digest != "" {
			return ServerProtection{}, ErrProtection
		}
		block, trailing := pemutil.Next(encoded)
		if block == nil || block.Type != "OpenVPN tls-crypt-v2 server key" || len(bytes.TrimSpace(trailing)) != 0 {
			return ServerProtection{}, ErrProtection
		}
		raw := block.Bytes
		defer clear(raw)
		if len(raw) != serverV2KeySize {
			return ServerProtection{}, ErrProtection
		}
		enc, err := aes.NewCipher(raw[:32])
		if err != nil {
			return ServerProtection{}, ErrProtection
		}
		return ServerProtection{
			mode:     TLSCryptV2,
			wrapEnc:  enc,
			wrapAuth: bytes.Clone(raw[64 : 64+sha256.Size]),
		}, nil
	default:
		return ServerProtection{}, ErrProtection
	}
}

// Mode returns the configured outer control protection mode.
func (sp ServerProtection) Mode() Mode { return sp.mode }

// ControlChunkSize validates the server outbound control frame budget.
func (sp ServerProtection) ControlChunkSize(limit int) (int, error) {
	if sp.mode == TLSCryptV2 {
		// Server never appends a wrapped client key to outbound control frames.
		frameLimit := min(limit, 1250)
		overhead := outerIDSize + sha256.Size + maxControlHeader
		if frameLimit <= overhead {
			return 0, ErrProtection
		}
		return frameLimit - overhead, nil
	}
	return sp.base.ControlChunkSize(limit)
}

// Clear wipes retained server wrapping key slices on server shutdown.
func (sp *ServerProtection) Clear() {
	clear(sp.wrapAuth)
	sp.wrapAuth = nil
	sp.wrapEnc = nil
	clear(sp.base.tx.mac)
	clear(sp.base.rx.mac)
	sp.base.tx.mac = nil
	sp.base.rx.mac = nil
}

// SupportsEarlyNegotiation reports whether the client outer counter carries
// OpenVPN's early protocol negotiation marker (0x0f000000).
func SupportsEarlyNegotiation(counter uint32) bool {
	return counter&earlyMask == earlyNegotiation
}

// OpenInitial statelessly authenticates an inbound initial reset or cookie
// continuation packet before any candidate state or goroutine is allocated.
// For TLSCryptV2 it verifies and unwraps the trailing wrapped client key and
// returns the derived server-oriented per-client Protection.
func (sp ServerProtection) OpenInitial(packet []byte) (wire.ControlPacket, uint32, uint32, Protection, error) {
	if len(packet) <= wire.PrefixSize {
		return wire.ControlPacket{}, 0, 0, Protection{}, wire.ErrPacket
	}
	switch sp.mode {
	case Plain, TLSAuth, TLSCrypt:
		c := newCodec(sp.base, 0)
		p, counter, timestamp, err := c.open(packet)
		if err != nil {
			return wire.ControlPacket{}, 0, 0, Protection{}, err
		}
		return p, counter, timestamp, sp.base, nil
	case TLSCryptV2:
		h, err := wire.ParseHeader(packet)
		if err != nil || (h.Opcode != wire.ClientV3 && h.Opcode != wire.WrappedKey) {
			return wire.ControlPacket{}, 0, 0, Protection{}, wire.ErrPacket
		}
		clientProt, core, err := sp.unwrapClientV2(packet)
		if err != nil {
			return wire.ControlPacket{}, 0, 0, Protection{}, err
		}
		c := newCodec(clientProt, 0)
		p, counter, timestamp, err := c.openCore(core)
		if err != nil {
			return wire.ControlPacket{}, 0, 0, Protection{}, err
		}
		return p, counter, timestamp, clientProt, nil
	default:
		return wire.ControlPacket{}, 0, 0, Protection{}, ErrProtection
	}
}

// unwrapClientV2 splits and authenticates the trailing wrapped client key WKc:
// WKc = HMAC-SHA256(Ka, len || Kc || metadata) || AES-256-CTR(Ke, tag[:16], Kc || metadata) || u16(len(WKc)).
func (sp ServerProtection) unwrapClientV2(packet []byte) (Protection, []byte, error) {
	if sp.wrapEnc == nil || len(sp.wrapAuth) != sha256.Size {
		return Protection{}, nil, ErrProtection
	}
	core, wkc, err := splitWrappedKey(packet)
	if err != nil {
		return Protection{}, nil, err
	}
	tag := wkc[:sha256.Size]
	lenBytes := wkc[len(wkc)-2:]
	ciphertext := wkc[sha256.Size : len(wkc)-2]
	if len(ciphertext) < staticSize {
		return Protection{}, nil, wire.ErrPacket
	}
	plain := make([]byte, len(ciphertext))
	defer clear(plain)
	cipher.NewCTR(sp.wrapEnc, tag[:aes.BlockSize]).XORKeyStream(plain, ciphertext)

	mac := hmac.New(sha256.New, sp.wrapAuth)
	mac.Write(lenBytes)
	mac.Write(plain)
	want := mac.Sum(nil)
	if !hmac.Equal(tag, want) {
		return Protection{}, nil, wire.ErrPacket
	}
	p := Protection{mode: TLSCryptV2, digest: sha256.New}
	// Server transmits with slot 0 and receives with slot 1.
	p.tx = p.newKey(plain[:128])
	p.rx = p.newKey(plain[128:256])
	return p, core, nil
}

func splitWrappedKey(packet []byte) (core, wkc []byte, err error) {
	if len(packet) < wire.PrefixSize+outerIDSize+sha256.Size+1+minWrappedKeySize {
		return nil, nil, wire.ErrPacket
	}
	wkcLen := int(binary.BigEndian.Uint16(packet[len(packet)-2:]))
	if wkcLen < minWrappedKeySize || wkcLen > maxWrappedSize || len(packet)-wkcLen <= wire.PrefixSize+outerIDSize+sha256.Size {
		return nil, nil, wire.ErrPacket
	}
	split := len(packet) - wkcLen
	return packet[:split], packet[split:], nil
}

// SealStatelessServerReset builds a single stateless P_CONTROL_HARD_RESET_SERVER_V2
// cookie challenge packet (outer counter=1 when protected) without retaining
// per-peer session state.
func SealStatelessServerReset(prot Protection, serverSID, clientSID wire.SessionID, timestamp uint32, resendWKC bool) ([]byte, error) {
	var payload []byte
	if resendWKC {
		// TLV type=1 (early negotiation flags), len=2, bit 0 (RESEND_WKC).
		payload = []byte{0x00, 0x01, 0x00, 0x02, 0x00, 0x01}
	}
	pkt := wire.ControlPacket{
		Header:    wire.Header{Opcode: wire.ServerReset, KeyID: 0},
		Sender:    serverSID,
		ACKs:      [wire.MaxACKs]uint32{0},
		ACKCount:  1,
		ACKTarget: clientSID,
		ID:        0,
		Payload:   payload,
	}
	// Construct a fresh codec starting at counter=0 so seal emits counter=1.
	c := codec{Protection: prot, counter: 0, timestamp: timestamp}
	return c.seal(pkt)
}

// GenerateTLSCryptV2Keys creates a fresh server wrapping key PEM and a matching
// wrapped client key PEM using the OpenVPN tls-crypt-v2 format. Intended for
// self-contained tests and key-wrapping validation.
func GenerateTLSCryptV2Keys(metadata []byte) (serverPEM, clientPEM []byte, err error) {
	var serverRaw [serverV2KeySize]byte
	defer clear(serverRaw[:])
	if _, err := rand.Read(serverRaw[:]); err != nil {
		return nil, nil, err
	}
	serverPEM = pem.EncodeToMemory(&pem.Block{
		Type:  "OpenVPN tls-crypt-v2 server key",
		Bytes: serverRaw[:],
	})
	clientPEM, err = WrapTLSCryptV2ClientKey(serverPEM, metadata)
	if err != nil {
		return nil, nil, err
	}
	return serverPEM, clientPEM, nil
}

// WrapTLSCryptV2ClientKey wraps a freshly generated 256-byte client key with
// optional metadata using a validated "OpenVPN tls-crypt-v2 server key" PEM.
func WrapTLSCryptV2ClientKey(serverPEM, metadata []byte) ([]byte, error) {
	if len(metadata) > maxV2MetadataSize {
		return nil, ErrProtection
	}
	sp, err := NewServerProtection(TLSCryptV2, Bidirectional, "", serverPEM)
	if err != nil {
		return nil, err
	}
	defer sp.Clear()

	var kc [staticSize]byte
	defer clear(kc[:])
	if _, err := rand.Read(kc[:]); err != nil {
		return nil, err
	}
	var meta []byte
	if len(metadata) == 0 {
		// Default timestamp metadata: type 0x01 + big-endian 64-bit Unix time.
		meta = make([]byte, 9)
		meta[0] = 0x01
		binary.BigEndian.PutUint64(meta[1:], uint64(time.Now().Unix()))
	} else {
		meta = make([]byte, 1+len(metadata))
		meta[0] = 0x00
		copy(meta[1:], metadata)
	}
	plain := make([]byte, staticSize+len(meta))
	defer clear(plain)
	copy(plain[:staticSize], kc[:])
	copy(plain[staticSize:], meta)

	wkcLen := sha256.Size + len(plain) + 2
	if wkcLen > maxWrappedSize {
		return nil, ErrProtection
	}
	var lenBytes [2]byte
	binary.BigEndian.PutUint16(lenBytes[:], uint16(wkcLen))

	mac := hmac.New(sha256.New, sp.wrapAuth)
	mac.Write(lenBytes[:])
	mac.Write(plain)
	tag := mac.Sum(nil)

	ciph := make([]byte, len(plain))
	cipher.NewCTR(sp.wrapEnc, tag[:aes.BlockSize]).XORKeyStream(ciph, plain)

	blob := make([]byte, 0, staticSize+wkcLen)
	blob = append(blob, kc[:]...)
	blob = append(blob, tag...)
	blob = append(blob, ciph...)
	blob = append(blob, lenBytes[:]...)
	defer clear(blob)

	return pem.EncodeToMemory(&pem.Block{
		Type:  "OpenVPN tls-crypt-v2 client key",
		Bytes: blob,
	}), nil
}
