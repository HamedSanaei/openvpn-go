package tlscontrol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/observability"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const keyMethod = 2

const (
	protoDataV2      = 1 << 1
	protoTLSExporter = 1 << 3
	protoAuthPending = 1 << 4
	protoDNS26       = 1 << 6
	protoExitNotify  = 1 << 7
	protoAuthTemp    = 1 << 8
	protoDNS27       = 1 << 11
	protoPushUpdate  = 1 << 12
)

func writeKeyMethod(w io.Writer, network, digest string, ciphers []string, user Credentials) error {
	return writeKeyMethodOptions(w, network, digest, ciphers, user, Options{}, nil)
}

func writeKeyMethodOptions(w io.Writer, network, digest string, ciphers []string, user Credentials, cfg Options, classic *crypt.ClassicMaterial) error {
	// Key method 2 includes legacy entropy fields even when both peers
	// negotiate data-channel keying material via the TLS exporter.
	message := make([]byte, 5+48+32+32, 5+48+32+32+4*maxKeyString)
	defer func() { clear(message) }()
	message[4] = keyMethod
	if _, err := rand.Read(message[5:]); err != nil {
		return ErrNegotiation
	}
	if classic != nil {
		copy(classic.Premaster[:], message[5:53])
		copy(classic.ClientRandom1[:], message[53:85])
		copy(classic.ClientRandom2[:], message[85:117])
	}

	proto := "UDPv4"
	if strings.HasPrefix(network, "tcp") {
		proto = "TCPv4_CLIENT"
	}
	if strings.HasSuffix(network, "6") {
		proto = strings.Replace(proto, "v4", "v6", 1)
	}
	if digest == "" {
		digest = "SHA1"
	}
	if len(ciphers) == 0 {
		return ErrNegotiation
	}
	optionCipher := ciphers[0]
	if cfg.ClassicKM2 && cfg.DataCipherFallback != "" {
		optionCipher = cfg.DataCipherFallback
	}
	keyBits, ok := crypt.CipherKeyBits(optionCipher)
	if !ok {
		return ErrNegotiation
	}
	keySize := strconv.Itoa(keyBits)
	mtu := cfg.TunnelMTU
	if mtu == 0 {
		mtu = 1500
	}
	mtuText := strconv.Itoa(mtu)
	options := "V4,dev-type tun,link-mtu " + strconv.Itoa(mtu+55) + ",tun-mtu " + mtuText + ",proto " + proto +
		",cipher " + optionCipher + ",auth " + digest + ",keysize " + keySize + ",key-method 2,tls-client"

	if cfg.Framing == LZOStub || cfg.Framing == Stub {
		options += ",comp-lzo"
	}
	if cfg.AdvertiseFragment {
		options += ",fragment"
	}
	// Bit 1 advertises DATA_V2. Bit 3 selects the TLS exporter when both
	// peers support it. Address floating and dynamic wrapping are omitted.
	flags := protoDataV2
	if cfg.FixedDataV1 {
		flags = 0
	}
	if cfg.AdvertiseAuthTemp {
		flags |= protoAuthTemp
	}
	if cfg.FixedAEAD == "" && !cfg.ClassicKM2 {
		flags |= protoTLSExporter
		if cfg.PushUpdate {
			flags |= protoPushUpdate
		}
		if cfg.AdvertiseDNS && cfg.PushPolicy.DNS == tunnel.PushAccept && !cfg.PushPolicy.RouteNoPull {
			flags |= protoDNS26 | protoDNS27
		}
	}
	extra := cfg.Interaction.peerInfo()
	if extra != "" || cfg.Interaction.AllowPassivePending {
		flags |= protoAuthPending
	}
	if cfg.ExitNotify {
		flags |= protoExitNotify
	}
	peer := "IV_PROTO=" + strconv.Itoa(flags) + "\nIV_CIPHERS=" + strings.Join(ciphers, ":") + "\n"
	// OpenVPN 2.4 NCP uses IV_NCP=2 to indicate support for both AES-128-GCM
	// and AES-256-GCM. Advertise it only with explicit classic authorization
	// when both algorithms are genuinely in the effective offer.
	if cfg.ClassicKM2 && slices.Contains(ciphers, crypt.AES256GCM) && slices.Contains(ciphers, crypt.AES128GCM) {
		peer += "IV_NCP=2\n"
	}
	peer += extra
	for _, field := range []string{options, user.Username, user.Password, peer} {
		if field == "" {
			message = binary.BigEndian.AppendUint16(message, 0)
		} else {
			message = binary.BigEndian.AppendUint16(message, uint16(len(field)+1))
			message = append(message, field...)
			message = append(message, 0)
		}
	}
	n, err := w.Write(message)
	if err == nil && n != len(message) {
		return io.ErrShortWrite
	}
	return err
}

func readKeyMethod(r *bufio.Reader) error {
	return readPeerKeyMethod(context.Background(), r, "", nil)
}

func readPeerKeyMethod(ctx context.Context, r *bufio.Reader, fixed string, classic *crypt.ClassicMaterial) error {
	_, err := readPeerKeyMethodInternal(ctx, r, fixed, classic, false, false)
	return err
}

func readPeerKeyMethodForFormat(ctx context.Context, r *bufio.Reader, fixed string, classic *crypt.ClassicMaterial, fixedDataV1 bool) error {
	_, err := readPeerKeyMethodInternal(ctx, r, fixed, classic, fixedDataV1, false)
	return err
}

type peerKeyMetadata struct {
	optionCipher string
	// optionCipherState is 0 when absent, 1 when exactly one well-formed
	// cipher option was parsed, and 2 when malformed or ambiguous.
	optionCipherState uint8
}

func readPeerKeyMethodClassic(ctx context.Context, r *bufio.Reader, classic *crypt.ClassicMaterial) (peerKeyMetadata, error) {
	return readPeerKeyMethodInternal(ctx, r, "", classic, false, true)
}

func readPeerKeyMethodInternal(ctx context.Context, r *bufio.Reader, fixed string, classic *crypt.ClassicMaterial, fixedDataV1, classicKM2 bool) (peerKeyMetadata, error) {
	var metadata peerKeyMetadata
	first, err := r.Peek(1)
	if err != nil {
		return metadata, err
	}
	if first[0] != 0 {
		var commands commandReader
		msg, err := commands.read(r)
		if err != nil {
			return metadata, err
		}
		defer clear(msg)
		return metadata, unexpectedCommand(msg)
	}

	var header [5 + 64]byte
	defer clear(header[:])
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return metadata, err
	}
	if !bytes.Equal(header[:5], []byte{0, 0, 0, 0, keyMethod}) {
		return metadata, ErrNegotiation
	}
	if classic != nil {
		copy(classic.ServerRandom1[:], header[5:37])
		copy(classic.ServerRandom2[:], header[37:69])
	}
	observability.Enter(ctx, observability.PhaseKeyMethodFields)
	var field [maxKeyString]byte
	defer clear(field[:])
	fields := 4
	if fixed != "" && !fixedDataV1 {
		fields = 1
	}
	for i := range fields {
		var length [2]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			return metadata, err
		}
		n := int(binary.BigEndian.Uint16(length[:]))
		if n > len(field) || (i == 0 && n < 2) {
			return metadata, ErrNegotiation
		}
		if n == 0 {
			if fixed != "" && !fixedDataV1 {
				return metadata, ErrNegotiation
			}
			observability.Step(ctx)
			continue
		}
		if _, err := io.ReadFull(r, field[:n]); err != nil {
			return metadata, err
		}
		if field[n-1] != 0 || bytes.IndexByte(field[:n-1], 0) != -1 {
			return metadata, ErrNegotiation
		}
		observability.Step(ctx)
		if i == 0 {
			if classicKM2 {
				metadata.optionCipher, metadata.optionCipherState = parsePeerOptionCipher(field[:n-1])
			}
			if fixed != "" && !matchFixedOptions(field[:n-1], fixed) {
				return metadata, ErrNegotiation
			}
		}
	}
	return metadata, nil
}

// parsePeerOptionCipher extracts only the cipher hint from the bounded
// standard key-method options field. It distinguishes an absent option (0),
// one well-formed option (1), and a malformed or duplicate option (2).
func parsePeerOptionCipher(options []byte) (string, uint8) {
	var cipher string
	var found bool
	for option := range bytes.SplitSeq(options, []byte{','}) {
		fields := bytes.Fields(option)
		if len(fields) == 0 || string(fields[0]) != "cipher" {
			continue
		}
		if found || len(fields) != 2 || len(fields[1]) > 64 || string(option) != "cipher "+string(fields[1]) {
			return "", 2
		}
		cipher, found = string(fields[1]), true
	}
	if !found {
		return "", 0
	}
	return cipher, 1
}

func matchFixedOptions(options []byte, fixed string) bool {
	var found bool
	for option := range bytes.SplitSeq(options, []byte{','}) {
		fields := bytes.Fields(option)
		if len(fields) == 0 || string(fields[0]) != "cipher" {
			continue
		}
		if found || string(option) != "cipher "+fixed {
			return false
		}
		found = true
	}
	return found
}

const maxCommand = 16 * 1024

type commandReader struct{ partial []byte }

func (c *commandReader) read(r *bufio.Reader) ([]byte, error) {
	for {
		fragment, err := r.ReadSlice(0)
		if len(fragment) > maxCommand+1-len(c.partial) {
			return nil, ErrNegotiation
		}
		c.partial = append(c.partial, fragment...)
		switch {
		case err == nil:
			message := c.partial[:len(c.partial)-1]
			c.partial = nil
			return message, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}

func unexpectedCommand(message []byte) error {
	command, detail, _ := bytes.Cut(message, []byte{','})
	switch string(command) {
	case "AUTH_FAILED":
		return parseAuthFailure(message)
	case "AUTH_PENDING":
		return ErrAuth
	case "HALT", "EXIT":
		return ErrPeerStopped
	case "RESTART":
		if len(detail) == 0 || detail[0] != '[' {
			return ErrPeerRestart
		}
		flags, _, ok := bytes.Cut(detail[1:], []byte{']'})
		if !ok {
			return ErrNegotiation
		}
		var purge, same bool
		for _, flag := range flags {
			switch {
			case flag == 'P' && !purge:
				purge = true
			case flag == 'N' && !same:
				same = true
			default:
				return ErrNegotiation
			}
		}
		if purge {
			// A purge needs new credentials from the embedding application.
			return ErrAuth
		}
		if same {
			return ErrPeerRestartSame
		}
		return ErrPeerRestart
	default:
		return ErrNegotiation
	}
}
