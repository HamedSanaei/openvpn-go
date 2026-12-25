package tlscontrol

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hamedsanaei/openvpn-go/internal/control"
)

// ServerAuthMode selects how an inbound certificate/password combination is
// authorized. ServerCertOnly is the zero-value A02 behavior.
type ServerAuthMode uint8

const (
	ServerCertOnly ServerAuthMode = iota
	ServerCertAndPassword
	ServerOptionalCertAndPassword
	ServerPasswordOnly
)

// ServerAuthRequest is the bounded authenticated handshake input passed to
// the server callback. Password is borrowed for the call only.
type ServerAuthRequest struct {
	Username               string
	Password               []byte
	HasCertificate         bool
	CertificateFingerprint [32]byte
}

// ServerAuthenticator authorizes one validated handshake candidate.
type ServerAuthenticator func(context.Context, ServerAuthRequest) (string, error)

// ServerIdentity is the immutable authorized identity installed after a
// successful handshake.
type ServerIdentity struct {
	UserID                 string
	HasCertificate         bool
	CertificateFingerprint [32]byte
}

// ServerTLSConfigParams snapshots certificate, client trust and optional
// client pin/CRL/purpose policy for an inbound TLS server.
type ServerTLSConfigParams struct {
	Certificate          tls.Certificate
	ClientCAs            *x509.CertPool
	ClientAuth           tls.ClientAuthType
	ClientFingerprints   []string
	ClientCRL            []byte
	RequireClientPurpose bool
}

// NewServerTLSConfig validates and snapshots inbound TLS identity and trust.
func NewServerTLSConfig(params ServerTLSConfigParams) (*tls.Config, error) {
	if params.ClientAuth != tls.RequireAndVerifyClientCert &&
		params.ClientAuth != tls.VerifyClientCertIfGiven &&
		params.ClientAuth != tls.NoClientCert {
		return nil, ErrConfig
	}
	certificate, err := snapshotServerCertificate(params.Certificate)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{certificate},
		ClientAuth:             params.ClientAuth,
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS13,
		SessionTicketsDisabled: true,
	}
	if params.ClientAuth == tls.NoClientCert {
		if params.ClientCAs != nil || len(params.ClientFingerprints) != 0 ||
			len(params.ClientCRL) != 0 || params.RequireClientPurpose {
			return nil, ErrConfig
		}
		return cfg, nil
	}
	if params.ClientCAs == nil || len(params.ClientCAs.Subjects()) == 0 {
		return nil, ErrConfig
	}
	if len(params.ClientFingerprints) > 32 || len(params.ClientCRL) > 1<<20 {
		return nil, ErrConfig
	}
	trust, err := ParseServerTrust(params.ClientFingerprints, bytes.Clone(params.ClientCRL))
	if err != nil {
		return nil, ErrConfig
	}
	cfg.ClientCAs = params.ClientCAs.Clone()
	requiresCertificate := len(trust.pins) != 0 || len(trust.crls) != 0 || params.RequireClientPurpose
	allowAbsent := params.ClientAuth == tls.VerifyClientCertIfGiven && !requiresCertificate
	requirePurpose := params.RequireClientPurpose
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			if allowAbsent {
				return nil
			}
			return ErrCertificate
		}
		if len(state.VerifiedChains) == 0 {
			return ErrCertificate
		}
		leaf := state.PeerCertificates[0]
		if !trust.verify(leaf, state.VerifiedChains, time.Now()) {
			return ErrCertificate
		}
		if !keyUsageAllowsSigning(leaf) {
			return ErrCertificate
		}
		if requirePurpose && !clientCertificatePurpose(leaf) {
			return ErrCertificate
		}
		return nil
	}
	return cfg, nil
}

var keyUsageExtensionOID = asn1.ObjectIdentifier{2, 5, 29, 15}

// keyUsageAllowsSigning rejects a present KeyUsage extension that excludes
// digitalSignature while preserving compatibility with certificates that omit
// the extension entirely.
func keyUsageAllowsSigning(leaf *x509.Certificate) bool {
	present := false
	for _, extension := range leaf.Extensions {
		if extension.Id.Equal(keyUsageExtensionOID) {
			present = true
			break
		}
	}
	if !present {
		return true
	}
	return leaf.KeyUsage&x509.KeyUsageDigitalSignature != 0
}

func clientCertificatePurpose(leaf *x509.Certificate) bool {
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return false
	}
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			return true
		}
	}
	return false
}

func authorizeServerRequest(ctx context.Context, conn *tls.Conn, opts ServerOptions, request serverKeyRequest) (ServerIdentity, error) {
	var identity ServerIdentity
	switch opts.AuthMode {
	case ServerCertOnly:
		if request.username != "" || len(request.password) != 0 {
			return identity, ErrNegotiation
		}
	case ServerCertAndPassword, ServerOptionalCertAndPassword, ServerPasswordOnly:
		if request.username == "" || len(request.password) == 0 {
			return identity, ErrAuth
		}
	default:
		return identity, ErrConfig
	}
	state := conn.ConnectionState()
	if opts.AuthMode != ServerPasswordOnly && len(state.PeerCertificates) != 0 {
		identity.HasCertificate = true
		identity.CertificateFingerprint = sha256.Sum256(state.PeerCertificates[0].Raw)
	}
	if opts.Authenticate != nil {
		userID, err := callServerAuthenticator(ctx, opts.Authenticate, ServerAuthRequest{
			Username: request.username, Password: request.password,
			HasCertificate: identity.HasCertificate, CertificateFingerprint: identity.CertificateFingerprint,
		})
		if err != nil {
			if ctx.Err() != nil {
				return ServerIdentity{}, ctx.Err()
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return ServerIdentity{}, err
			}
			return ServerIdentity{}, ErrAuth
		}
		if !validUserID(userID) {
			return ServerIdentity{}, ErrAuth
		}
		identity.UserID = userID
	} else {
		if opts.AuthMode != ServerCertOnly || !identity.HasCertificate {
			return ServerIdentity{}, ErrCertificate
		}
		identity.UserID = "cert:" + hex.EncodeToString(identity.CertificateFingerprint[:])
	}
	if err := ctx.Err(); err != nil {
		return ServerIdentity{}, err
	}
	return identity, nil
}

func callServerAuthenticator(ctx context.Context, fn ServerAuthenticator, request ServerAuthRequest) (id string, err error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	defer func() {
		if recover() != nil {
			id, err = "", ErrAuth
		}
	}()
	id, err = fn(ctx, request)
	if mapped := authCallbackError(ctx, err); mapped != nil {
		return "", mapped
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return id, nil
}

func validUserID(id string) bool {
	if len(id) == 0 || len(id) > 128 || !utf8.ValidString(id) || strings.TrimSpace(id) == "" {
		return false
	}
	for _, r := range id {
		if r == 0 || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

const maxServerRejectDiscard = 4096

func rejectServerAuth(ctx context.Context, conn *tls.Conn, reader *bufio.Reader, stream *control.Stream) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("AUTH_FAILED\x00")); err != nil {
		return ctxError(ctx, err)
	}
	flushCtx, cancel := context.WithTimeout(ctx, serverAlertFlushTimeout)
	drainErr := stream.Drain(flushCtx)
	if drainErr == nil && flushCtx.Err() == nil && reader != nil {
		// Reliable ACK confirms delivery to the peer's control layer, not
		// TLS/application consumption (for example, when a client writes
		// PUSH_REQUEST with piggybacked ACKs before reading AUTH_FAILED).
		// Hold the rejected stream open within the remaining 250 ms flush
		// budget while discarding bounded peer bytes until close or
		// deadline, without replying or deriving data keys.
		if deadline, ok := flushCtx.Deadline(); ok {
			_ = conn.SetReadDeadline(deadline)
		}
		stopDone := make(chan struct{})
		stop := context.AfterFunc(flushCtx, func() {
			defer close(stopDone)
			_ = conn.SetReadDeadline(time.Now())
		})
		var discard [512]byte
		remaining := maxServerRejectDiscard
		for remaining > 0 && flushCtx.Err() == nil {
			n, readErr := reader.Read(discard[:min(len(discard), remaining)])
			clear(discard[:n])
			remaining -= n
			if readErr != nil {
				break
			}
		}
		if !stop() {
			<-stopDone
		}
	}
	cancel()
	if err := ctx.Err(); err != nil && !errors.Is(context.Cause(ctx), control.ErrTransport) {
		return err
	}
	return ErrAuth
}
