package tlscontrol

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/observability"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	maxServerPushRequests   = 8
	maxServerPushBytes      = 16 << 10
	serverKeyHeaderSize     = 5 + 48 + 32 + 32
	serverReplyHeaderSize   = 5 + 32 + 32
	serverAlertFlushTimeout = 250 * time.Millisecond
)

// ServerAssignment carries the unique peer ID, tunnel configuration and typed
// redirect policy allocated for one authorized inbound session.
type ServerAssignment struct {
	PeerID       uint32
	Tunnel       tunnel.Configuration
	RedirectIPv4 bool
	RedirectIPv6 bool
}

// ServerOptions selects the tunnel parameters, authentication policy and
// optional admission callback published after the key-method exchange.
type ServerOptions struct {
	TLS          *tls.Config
	Network      string
	Gateway      netip.Addr
	ClientIP     netip.Addr
	Prefix       netip.Prefix
	PeerID       uint32
	Tunnel       tunnel.Configuration
	TunnelMTU    int
	PingInterval time.Duration
	PingTimeout  time.Duration
	AuthMode     ServerAuthMode
	Authenticate ServerAuthenticator
	// Ciphers is an optional ordered server data-cipher allow-list. Empty
	// preserves the default supported offer; AES-192-GCM must be explicit.
	Ciphers []string
	// CheckSession optionally revalidates caller-owned account policy after
	// rekey authentication and identity continuity verification, before new
	// keys are installed. Its error text is never exposed to the peer.
	CheckSession func(context.Context, string) error
	// Admit optionally reserves the authenticated identity, unique peer ID
	// and tunnel addresses after authorization succeeds and before KM2/PUSH
	// replies are written. If EstablishServer fails afterward, release is run.
	Admit func(ServerIdentity) (ServerAssignment, func(), error)
}

// ServerTLSConfig validates and snapshots the server identity and explicit
// client trust. The caller keeps the signer valid through Close.
func ServerTLSConfig(certificate tls.Certificate, clientCAs *x509.CertPool) (*tls.Config, error) {
	return NewServerTLSConfig(ServerTLSConfigParams{
		Certificate: certificate, ClientCAs: clientCAs, ClientAuth: tls.RequireAndVerifyClientCert,
	})
}

func snapshotServerCertificate(certificate tls.Certificate) (tls.Certificate, error) {
	if len(certificate.Certificate) == 0 || len(certificate.Certificate) > 16 || certificate.PrivateKey == nil {
		return tls.Certificate{}, ErrConfig
	}
	chain := make([][]byte, len(certificate.Certificate))
	parsed := make([]*x509.Certificate, len(certificate.Certificate))
	for i, der := range certificate.Certificate {
		if len(der) == 0 {
			return tls.Certificate{}, ErrConfig
		}
		owned := bytes.Clone(der)
		cert, err := x509.ParseCertificate(owned)
		if err != nil {
			return tls.Certificate{}, ErrConfig
		}
		parsed[i], chain[i] = cert, owned
	}
	leaf := parsed[0]
	signer, ok := certificate.PrivateKey.(crypto.Signer)
	if !ok {
		return tls.Certificate{}, ErrConfig
	}
	if value := reflect.ValueOf(signer); value.Kind() == reflect.Pointer && value.IsNil() {
		return tls.Certificate{}, ErrConfig
	}
	public, err := x509.MarshalPKIXPublicKey(signer.Public())
	if err != nil || !bytes.Equal(public, leaf.RawSubjectPublicKeyInfo) {
		return tls.Certificate{}, ErrConfig
	}
	scts := make([][]byte, len(certificate.SignedCertificateTimestamps))
	for i, entry := range certificate.SignedCertificateTimestamps {
		scts[i] = bytes.Clone(entry)
	}
	return tls.Certificate{
		Certificate:                 chain,
		PrivateKey:                  certificate.PrivateKey,
		OCSPStaple:                  bytes.Clone(certificate.OCSPStaple),
		SignedCertificateTimestamps: scts,
		Leaf:                        leaf,
	}, nil
}

// ServerLink owns the authenticated server TLS stream and negotiated data
// parameters. It does not expose client credential or retry paths.
type ServerLink struct {
	Info      Negotiation
	Identity  ServerIdentity
	stream    *control.Stream
	reader    *bufio.Reader
	conn      *tls.Conn
	pushReply []byte

	keyMu   sync.Mutex
	keys    crypt.DataKeys
	keyErr  error
	derived bool
}

// handshakeServerTLS waits for the reliable control reset, completes TLS
// authentication, and binds application deadlines to ctx for both initial and
// soft-reset server handshakes.
func handshakeServerTLS(ctx context.Context, stream *control.Stream, opts ServerOptions) (*tls.Conn, *bufio.Reader, func(), error) {
	observability.Enter(ctx, observability.PhaseResetACK)
	if err := stream.WaitReady(ctx); err != nil {
		return nil, nil, nil, err
	}
	observability.Enter(ctx, observability.PhaseTLS)
	conn := tls.Server(stream.Conn(), opts.TLS.Clone())
	if err := conn.HandshakeContext(ctx); err != nil {
		if ctx.Err() != nil {
			return nil, nil, nil, ctx.Err()
		}
		// Give the TLS alert a bounded opportunity to leave over reliable
		// control before the caller tears the candidate down. Never wait
		// indefinitely for an unauthenticated peer.
		flushCtx, cancel := context.WithTimeout(ctx, serverAlertFlushTimeout)
		_ = stream.Drain(flushCtx)
		cancel()
		return nil, nil, nil, classifyServerTLS(err)
	}

	// HandshakeContext does not interrupt later application reads or writes.
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, nil, nil, err
		}
	} else if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, nil, nil, err
	}
	done := make(chan struct{})
	stopDeadline := context.AfterFunc(ctx, func() {
		defer close(done)
		conn.SetDeadline(time.Now())
	})
	cleanup := func() {
		if !stopDeadline() {
			<-done
		}
		conn.SetDeadline(time.Time{})
	}
	return conn, bufio.NewReaderSize(conn, 4096), cleanup, nil
}

// denyServerAuth sends the required KM2 reply followed by a generic AUTH_FAILED
// command and bounded peer-consumption wait for ErrAuth denials, preserving
// typed denial errors, context cancellation, and genuine transport failures.
func denyServerAuth(ctx context.Context, conn *tls.Conn, reader *bufio.Reader, stream *control.Stream, opts ServerOptions, cipher string, cause error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !errors.Is(cause, ErrAuth) {
		return cause
	}
	// OpenVPN peers expect the key-method response before a generic
	// authenticated AUTH_FAILED control command. Never send PUSH or
	// install data keys on this path.
	observability.Enter(ctx, observability.PhaseKeyMethodWrite)
	if err := writeServerKeyMethod(conn, opts, cipher); err != nil {
		return ctxError(ctx, err)
	}
	if err := rejectServerAuth(ctx, conn, reader, stream); err != nil && !errors.Is(err, ErrAuth) {
		return err
	}
	return cause
}

// EstablishServer completes the server key-method exchange and waits for the
// authenticated PUSH_REQUEST before returning. PUSH_REPLY is drained on the
// reliable control channel before the caller starts forwarding.
func EstablishServer(ctx context.Context, stream *control.Stream, opts ServerOptions) (_ *ServerLink, failure error) {
	defer func() { failure = streamError(stream, failure) }()
	if err := validateServerOptions(opts); err != nil {
		return nil, err
	}
	conn, reader, cleanup, err := handshakeServerTLS(ctx, stream, opts)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	observability.Enter(ctx, observability.PhaseKeyMethodRead)
	request, err := readServerKeyRequestForCipher(ctx, reader, "", opts.Ciphers)
	if err != nil {
		return nil, ctxError(ctx, err)
	}
	defer request.clear()
	identity, authErr := authorizeServerRequest(ctx, conn, opts, request)
	cipher := request.cipher
	request.clear()
	if authErr != nil {
		return nil, denyServerAuth(ctx, conn, reader, stream, opts, cipher, authErr)
	}

	var assignment ServerAssignment
	var release func()
	committed := false
	defer func() {
		if !committed && release != nil {
			release()
		}
	}()
	if opts.Admit != nil {
		var admitErr error
		assignment, release, admitErr = opts.Admit(identity)
		if admitErr != nil {
			return nil, denyServerAuth(ctx, conn, reader, stream, opts, cipher, admitErr)
		}
	} else {
		assignment = staticServerAssignment(opts)
	}
	if err := validateServerAssignment(assignment, opts.TunnelMTU); err != nil {
		return nil, err
	}
	normalizedRoutes, changedRoutes, err := normalizeServerPushRoutes(
		assignment.Tunnel.Routes(), assignment.Tunnel.GatewayIPv6,
	)
	if err != nil {
		return nil, err
	}
	if changedRoutes {
		assignment.Tunnel = assignment.Tunnel.WithNetworkOptions(normalizedRoutes, assignment.Tunnel.DNS())
	}

	observability.Enter(ctx, observability.PhaseKeyMethodWrite)
	if err := writeServerKeyMethod(conn, opts, cipher); err != nil {
		return nil, ctxError(ctx, err)
	}
	observability.Enter(ctx, observability.PhasePush)
	pushReply, err := buildServerPushReplyForAssignment(assignment, opts, cipher)
	if err != nil {
		return nil, err
	}
	if err := readServerPushRequest(ctx, conn, reader, pushReply); err != nil {
		return nil, ctxError(ctx, err)
	}
	if err := stream.Drain(ctx); err != nil {
		return nil, ctxError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	mtu := effectiveServerMTU(opts.TunnelMTU, assignment.Tunnel.MTU)
	assignedTunnel := assignment.Tunnel
	assignedTunnel.MTU = uint16(mtu)
	info := Negotiation{
		Cipher:       cipher,
		PeerID:       assignment.PeerID,
		DataV1:       false,
		TLSVersion:   conn.ConnectionState().Version,
		Derivation:   crypt.TLSExporter,
		PingInterval: opts.PingInterval,
		PingTimeout:  opts.PingTimeout,
		Tunnel:       assignedTunnel,
		PacketMTU:    mtu,
	}
	committed = true
	return &ServerLink{
		Info: info, Identity: identity, stream: stream, reader: reader, conn: conn, pushReply: pushReply,
	}, nil
}

// EstablishServerRekey authenticates one server soft-reset generation over
// stream, reverifies certificate policy and credentials, enforces immutable
// account identity continuity against originalIdentity, and completes the
// key-method exchange without PUSH.
func EstablishServerRekey(ctx context.Context, stream *control.Stream, opts ServerOptions, previous Negotiation, originalIdentity ServerIdentity) (_ *ServerLink, failure error) {
	defer func() { failure = streamError(stream, failure) }()
	if err := validateServerAuthAndTLS(opts); err != nil {
		return nil, err
	}
	if previous.Cipher == "" || !validUserID(originalIdentity.UserID) {
		return nil, ErrConfig
	}
	conn, reader, cleanup, err := handshakeServerTLS(ctx, stream, opts)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	observability.Enter(ctx, observability.PhaseKeyMethodRead)
	request, err := readServerKeyRequestForCipher(ctx, reader, previous.Cipher, opts.Ciphers)
	if err != nil {
		return nil, ctxError(ctx, err)
	}
	defer request.clear()
	identity, authErr := authorizeServerRequest(ctx, conn, opts, request)
	request.clear()
	if authErr == nil && identity.UserID != originalIdentity.UserID {
		authErr = ErrAuth
	}
	if authErr == nil && opts.CheckSession != nil {
		policyErr := callServerSessionCheck(ctx, opts.CheckSession, identity.UserID)
		if policyErr != nil {
			if ctx.Err() != nil {
				authErr = context.Cause(ctx)
				if authErr == nil {
					authErr = ctx.Err()
				}
			} else {
				authErr = ErrAuth
			}
		}
	}
	if authErr != nil {
		return nil, denyServerAuth(ctx, conn, reader, stream, opts, previous.Cipher, authErr)
	}
	observability.Enter(ctx, observability.PhaseKeyMethodWrite)
	if err := writeServerKeyMethod(conn, opts, previous.Cipher); err != nil {
		return nil, ctxError(ctx, err)
	}
	observability.Enter(ctx, observability.PhaseRekeyDrain)
	if err := stream.Drain(ctx); err != nil {
		return nil, ctxError(ctx, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info := previous
	info.TLSVersion = conn.ConnectionState().Version
	return &ServerLink{
		Info: info, Identity: originalIdentity, stream: stream, reader: reader, conn: conn,
	}, nil
}

func callServerSessionCheck(ctx context.Context, check func(context.Context, string) error, userID string) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	func() {
		defer func() {
			if recover() != nil {
				err = ErrAuth
			}
		}()
		err = check(ctx, userID)
	}()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err != nil {
		return ErrAuth
	}
	return nil
}

func validateServerAuthAndTLS(opts ServerOptions) error {
	if opts.TLS == nil || len(opts.TLS.Certificates) == 0 {
		return ErrConfig
	}
	if opts.AuthMode > ServerPasswordOnly {
		return ErrConfig
	}
	switch opts.AuthMode {
	case ServerCertOnly, ServerCertAndPassword:
		if opts.TLS.ClientAuth != tls.RequireAndVerifyClientCert ||
			opts.TLS.ClientCAs == nil || len(opts.TLS.ClientCAs.Subjects()) == 0 {
			return ErrConfig
		}
	case ServerOptionalCertAndPassword:
		if opts.TLS.ClientAuth != tls.VerifyClientCertIfGiven ||
			opts.TLS.ClientCAs == nil || len(opts.TLS.ClientCAs.Subjects()) == 0 {
			return ErrConfig
		}
	case ServerPasswordOnly:
		if opts.TLS.ClientAuth != tls.NoClientCert || opts.TLS.ClientCAs != nil {
			return ErrConfig
		}
	}
	if opts.AuthMode != ServerCertOnly && opts.Authenticate == nil {
		return ErrConfig
	}
	if opts.Network != "udp" && opts.Network != "tcp" {
		return ErrConfig
	}
	mtu := opts.TunnelMTU
	if mtu == 0 {
		mtu = 1500
	}
	if mtu < 68 || mtu > 65535 {
		return ErrConfig
	}
	return nil
}

func validateServerOptions(opts ServerOptions) error {
	if err := validateServerAuthAndTLS(opts); err != nil {
		return err
	}
	if len(opts.Ciphers) != 0 {
		ciphers, err := crypt.DataCiphers(opts.Ciphers)
		if err != nil {
			return ErrConfig
		}
		if _, err := crypt.RuntimeDataCiphers(ciphers, true); err != nil {
			return ErrConfig
		}
	}
	if opts.PingInterval <= 0 || opts.PingTimeout <= 0 ||
		opts.PingInterval%time.Second != 0 || opts.PingTimeout%time.Second != 0 ||
		opts.PingInterval/time.Second > 65535 || opts.PingTimeout/time.Second > 65535 {
		return ErrConfig
	}
	if opts.Admit != nil {
		return nil
	}
	return validateServerAssignment(staticServerAssignment(opts), opts.TunnelMTU)
}

func staticServerAssignment(opts ServerOptions) ServerAssignment {
	if opts.Tunnel.IPv4.IsValid() || opts.Tunnel.IPv6.IsValid() {
		return ServerAssignment{PeerID: opts.PeerID, Tunnel: opts.Tunnel}
	}
	return ServerAssignment{
		PeerID: opts.PeerID,
		Tunnel: tunnel.Configuration{
			IPv4:        netip.PrefixFrom(opts.ClientIP, opts.Prefix.Bits()),
			GatewayIPv4: opts.Gateway,
			Topology:    tunnel.TopologySubnet,
			MTU:         uint16(opts.TunnelMTU),
		},
	}
}

func effectiveServerMTU(optMTU int, tunnelMTU uint16) int {
	if tunnelMTU != 0 {
		return int(tunnelMTU)
	}
	if optMTU != 0 {
		return optMTU
	}
	return 1500
}

func validateServerAssignment(assignment ServerAssignment, optMTU int) error {
	if assignment.PeerID >= 0xffffff {
		return ErrConfig
	}
	t := assignment.Tunnel
	if !t.IPv4.IsValid() && !t.IPv6.IsValid() {
		return ErrConfig
	}
	mtu := effectiveServerMTU(optMTU, t.MTU)
	if mtu < 68 || mtu > 65535 {
		return ErrConfig
	}
	if t.IPv4.IsValid() {
		top := t.Topology
		if top == "" {
			top = tunnel.TopologySubnet
		}
		clientIP := t.IPv4.Addr()
		if !vpnAddress(clientIP, true) || !vpnAddress(t.GatewayIPv4, true) || clientIP == t.GatewayIPv4 {
			return ErrConfig
		}
		switch top {
		case tunnel.TopologySubnet:
			bits := t.IPv4.Bits()
			if bits < 1 || bits > 30 {
				return ErrConfig
			}
			network := t.IPv4.Masked()
			if !network.Contains(t.GatewayIPv4) || !usableHost(t.GatewayIPv4, bits) || !usableHost(clientIP, bits) {
				return ErrConfig
			}
		case tunnel.TopologyNet30:
			if t.IPv4.Bits() != 30 || !vpnAddress(t.IPv4Peer, true) || clientIP == t.IPv4Peer ||
				!t.IPv4.Masked().Contains(t.IPv4Peer) || !usableHost(clientIP, 30) || !usableHost(t.IPv4Peer, 30) {
				return ErrConfig
			}
		case tunnel.TopologyP2P:
			if t.IPv4.Bits() != 32 || !vpnAddress(t.IPv4Peer, true) || clientIP == t.IPv4Peer {
				return ErrConfig
			}
		default:
			return ErrConfig
		}
	}
	if t.IPv6.IsValid() {
		if mtu < 1280 || t.IPv6.Bits() < 1 || t.IPv6.Bits() > 126 ||
			!vpnAddress(t.IPv6.Addr(), false) || !vpnAddress(t.IPv6Peer, false) ||
			!vpnAddress(t.GatewayIPv6, false) || t.IPv6.Addr() == t.IPv6Peer {
			return ErrConfig
		}
	}
	return nil
}

func usableHost(addr netip.Addr, bits int) bool {
	raw := addr.As4()
	mask := uint32(1)<<(32-bits) - 1
	host := binary.BigEndian.Uint32(raw[:]) & mask
	return host != 0 && host != mask
}

func classifyServerTLS(err error) error {
	if errors.Is(err, ErrCertificate) {
		return ErrCertificate
	}
	var verify *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var invalid x509.CertificateInvalidError
	var hostname x509.HostnameError
	if errors.As(err, &verify) || errors.As(err, &unknown) ||
		errors.As(err, &invalid) || errors.As(err, &hostname) ||
		strings.Contains(strings.ToLower(err.Error()), "certificate") {
		return ErrCertificate
	}
	return ErrNegotiation
}

func readServerKeyMethod(ctx context.Context, r *bufio.Reader) (string, error) {
	request, err := readServerKeyRequest(ctx, r)
	if err != nil {
		return "", err
	}
	defer request.clear()
	if request.username != "" || len(request.password) != 0 {
		return "", ErrNegotiation
	}
	return request.cipher, nil
}

type serverKeyRequest struct {
	cipher   string
	username string
	password []byte
}

func (r *serverKeyRequest) clear() {
	clear(r.password)
	r.password = nil
	r.username = ""
}

func readServerKeyRequest(ctx context.Context, r *bufio.Reader) (serverKeyRequest, error) {
	return readServerKeyRequestForCipher(ctx, r, "", nil)
}

func readServerKeyRequestForCipher(ctx context.Context, r *bufio.Reader, requiredCipher string, allowedCiphers []string) (serverKeyRequest, error) {
	var result serverKeyRequest
	var header [serverKeyHeaderSize]byte
	defer clear(header[:])
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return result, err
	}
	if !bytes.Equal(header[:5], []byte{0, 0, 0, 0, keyMethod}) {
		return result, ErrNegotiation
	}
	observability.Enter(ctx, observability.PhaseKeyMethodFields)
	var field [maxKeyString]byte
	defer clear(field[:])
	for i := range 4 {
		var length [2]byte
		if _, err := io.ReadFull(r, length[:]); err != nil {
			result.clear()
			return result, err
		}
		n := int(binary.BigEndian.Uint16(length[:]))
		if n > len(field) {
			result.clear()
			return result, ErrNegotiation
		}
		if n == 0 {
			if i == 0 || i == 3 {
				result.clear()
				return result, ErrNegotiation
			}
			observability.Step(ctx)
			continue
		}
		if _, err := io.ReadFull(r, field[:n]); err != nil {
			result.clear()
			return result, err
		}
		if field[n-1] != 0 || bytes.IndexByte(field[:n-1], 0) != -1 {
			result.clear()
			return result, ErrNegotiation
		}
		value := field[:n-1]
		switch i {
		case 0:
			if len(value) == 0 || !utf8.Valid(value) {
				result.clear()
				return result, ErrNegotiation
			}
		case 1:
			if len(value) != 0 && (len(value) >= maxKeyString || !utf8.Valid(value)) {
				result.clear()
				return result, ErrNegotiation
			}
			result.username = string(value)
		case 2:
			if len(value) != 0 && (len(value) >= maxKeyString || !utf8.Valid(value)) {
				result.clear()
				return result, ErrNegotiation
			}
			if len(value) != 0 {
				result.password = bytes.Clone(value)
			}
		case 3:
			if len(value) == 0 {
				result.clear()
				return result, ErrNegotiation
			}
			cipher, err := selectServerCipherFor(value, requiredCipher, allowedCiphers)
			if err != nil {
				result.clear()
				return result, err
			}
			result.cipher = cipher
		}
		observability.Step(ctx)
	}
	if result.cipher == "" {
		result.clear()
		return result, ErrNegotiation
	}
	return result, nil
}

func selectServerCipher(peerInfo []byte) (string, error) {
	return selectServerCipherFor(peerInfo, "", nil)
}

func selectServerCipherFor(peerInfo []byte, requiredCipher string, allowedCiphers []string) (string, error) {
	var haveProto, haveCiphers bool
	var flags uint64
	clientCiphers := make(map[string]bool)
	for _, line := range bytes.Split(peerInfo, []byte{'\n'}) {
		line = bytes.TrimSuffix(line, []byte{'\r'})
		if len(line) == 0 {
			continue
		}
		key, value, ok := bytes.Cut(line, []byte{'='})
		if !ok || len(key) == 0 || bytes.IndexByte(key, 0) != -1 || bytes.IndexByte(value, 0) != -1 {
			return "", ErrNegotiation
		}
		switch string(key) {
		case "IV_PROTO":
			if haveProto {
				return "", ErrNegotiation
			}
			parsed, err := strconv.ParseUint(string(value), 10, 32)
			if err != nil {
				return "", ErrNegotiation
			}
			haveProto, flags = true, parsed
		case "IV_CIPHERS":
			if haveCiphers || len(value) == 0 {
				return "", ErrNegotiation
			}
			haveCiphers = true
			for _, name := range bytes.Split(value, []byte{':'}) {
				if len(name) == 0 || len(name) > 64 {
					return "", ErrNegotiation
				}
				clientCiphers[string(name)] = true
			}
		}
	}
	const required = protoDataV2 | protoTLSExporter
	if !haveProto || !haveCiphers || flags&required != required {
		return "", ErrNegotiation
	}
	supported, err := crypt.DataCiphers(allowedCiphers)
	if err != nil {
		return "", ErrNegotiation
	}
	runtime, err := crypt.RuntimeDataCiphers(supported, len(allowedCiphers) != 0)
	if err != nil {
		return "", ErrNegotiation
	}
	if requiredCipher != "" {
		for _, name := range runtime {
			if name == requiredCipher && clientCiphers[name] {
				return name, nil
			}
		}
		return "", ErrNegotiation
	}
	for _, name := range runtime {
		if clientCiphers[name] {
			return name, nil
		}
	}
	return "", ErrNegotiation
}

func writeServerKeyMethod(w io.Writer, opts ServerOptions, cipher string) error {
	mtu := opts.TunnelMTU
	if mtu == 0 {
		mtu = 1500
	}
	message := make([]byte, serverReplyHeaderSize, serverReplyHeaderSize+4*maxKeyString)
	defer clear(message)
	message[4] = keyMethod
	if _, err := rand.Read(message[5:]); err != nil {
		return ErrNegotiation
	}
	proto := "UDPv4"
	if strings.HasPrefix(opts.Network, "tcp") {
		proto = "TCPv4_SERVER"
	}
	keyBits, ok := crypt.CipherKeyBits(cipher)
	if !ok {
		return ErrNegotiation
	}
	keySize := strconv.Itoa(keyBits)
	options := "V4,dev-type tun,link-mtu " + strconv.Itoa(mtu+55) +
		",tun-mtu " + strconv.Itoa(mtu) + ",proto " + proto +
		",cipher " + cipher + ",auth SHA1,keysize " + keySize +
		",key-method 2,tls-server"
	for i, field := range []string{options, "", "", ""} {
		if i != 0 && field == "" {
			message = binary.BigEndian.AppendUint16(message, 0)
			continue
		}
		message = binary.BigEndian.AppendUint16(message, uint16(len(field)+1))
		message = append(message, field...)
		message = append(message, 0)
	}
	n, err := w.Write(message)
	if err == nil && n != len(message) {
		return io.ErrShortWrite
	}
	return err
}

func buildServerPushReply(opts ServerOptions, cipher string) ([]byte, error) {
	return buildServerPushReplyForAssignment(staticServerAssignment(opts), opts, cipher)
}

func buildServerPushReplyForAssignment(assignment ServerAssignment, opts ServerOptions, cipher string) ([]byte, error) {
	directives, err := buildServerPushDirectives(assignment, opts, cipher)
	if err != nil {
		return nil, err
	}
	return encodeServerPushMessages(directives)
}

// writeServerPushReply writes each complete NUL-terminated command in its own
// TLS write. OpenVPN's control-channel plaintext buffer is bounded to 2048
// bytes per read, so coalescing several continuation commands into one larger
// TLS record can split a command at the buffer boundary.
func writeServerPushReply(conn net.Conn, reply []byte) error {
	for len(reply) > 0 {
		index := bytes.IndexByte(reply, 0)
		if index < 0 {
			return ErrNegotiation
		}
		if _, err := conn.Write(reply[:index+1]); err != nil {
			return err
		}
		reply = reply[index+1:]
	}
	return nil
}

func readServerPushRequest(ctx context.Context, conn net.Conn, reader *bufio.Reader, reply []byte) error {
	var commands commandReader
	defer func() { clear(commands.partial) }()
	budget := maxServerPushBytes
	for ctx.Err() == nil {
		message, err := commands.read(reader)
		if err != nil {
			return err
		}
		command, detail, _ := bytes.Cut(message, []byte{','})
		switch string(command) {
		case "PUSH_REQUEST":
			if len(detail) != 0 {
				clear(message)
				return ErrNegotiation
			}
			clear(message)
			if err := writeServerPushReply(conn, reply); err != nil {
				return err
			}
			return nil
		case "INFO", "INFO_PRE", "ECHO":
			budget -= len(message) + 1
			clear(message)
			if budget < 0 {
				return ErrNegotiation
			}
		default:
			err := unexpectedCommand(message)
			clear(message)
			return err
		}
	}
	return ctx.Err()
}

// DataKeys derives and orients this generation's keys once. The exporter
// output is client-oriented; Peer is applied exactly once for the server.
func (l *ServerLink) DataKeys() (crypt.DataKeys, error) {
	l.keyMu.Lock()
	defer l.keyMu.Unlock()
	if !l.derived {
		l.derived = true
		state := l.conn.ConnectionState()
		keys, err := crypt.ExportDataKeys(state.ExportKeyingMaterial, l.Info.Cipher)
		if err != nil {
			l.keyErr = err
		} else {
			l.keys = keys.Peer()
		}
	}
	return l.keys, l.keyErr
}

// ReadUntilClosed monitors authenticated client commands. It keeps the
// control stream alive for informational messages and bounded duplicate push
// requests, and fails closed on unsupported restart or rekey requests.
func (l *ServerLink) ReadUntilClosed() error {
	var commands commandReader
	defer func() { clear(commands.partial) }()
	budget := maxServerPushBytes
	duplicates := 0
	for {
		message, err := commands.read(l.reader)
		if err != nil {
			return streamError(l.stream, err)
		}
		command, _, _ := bytes.Cut(message, []byte{','})
		switch string(command) {
		case "INFO", "INFO_PRE", "ECHO":
			budget -= len(message) + 1
			if budget < 0 {
				clear(message)
				return ErrNegotiation
			}
			clear(message)
		case "PUSH_REQUEST":
			if !bytes.Equal(message, []byte("PUSH_REQUEST")) || duplicates >= maxServerPushRequests ||
				len(l.pushReply) == 0 {
				clear(message)
				return ErrNegotiation
			}
			duplicates++
			clear(message)
			if err := l.conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
				return streamError(l.stream, err)
			}
			if err := writeServerPushReply(l.conn, l.pushReply); err != nil {
				return streamError(l.stream, err)
			}
			if err := l.conn.SetWriteDeadline(time.Time{}); err != nil {
				return streamError(l.stream, err)
			}
		default:
			err := unexpectedCommand(message)
			clear(message)
			return err
		}
	}
}

func (l *ServerLink) Close() { l.stream.Close() }
