package tlscontrol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"github.com/hamedsanaei/openvpn-go/internal/control"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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
	trust, err := ParseServerTrust(params.ClientFingerprints, bytes.Clone(params.ClientCRL))
	if err != nil {
		return nil, ErrConfig
	}
	cfg.ClientCAs = params.ClientCAs.Clone()
	requiresCertificate := len(trust.pins) != 0 || len(trust.crls) != 0 || params.RequireClientPurpose
	requirePurpose := params.RequireClientPurpose
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			if params.ClientAuth == tls.VerifyClientCertIfGiven && !requiresCertificate {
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
		if requirePurpose && !clientCertificatePurpose(leaf) {
			return ErrCertificate
		}
		return nil
	}
	return cfg, nil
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

func rejectServerAuth(ctx context.Context, conn *tls.Conn, stream *control.Stream) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := conn.Write([]byte("AUTH_FAILED\x00")); err == nil {
		flushCtx, cancel := context.WithTimeout(ctx, serverAlertFlushTimeout)
		_ = stream.Drain(flushCtx)
		cancel()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return ErrAuth
}
