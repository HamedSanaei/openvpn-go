package server

import (
	"context"
	"crypto/tls"
	"errors"

	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
)

// AuthMode selects how an inbound candidate is authorized. The zero value is
// certificate-only, preserving the original A02 contract.
type AuthMode uint8

const (
	CertificateOnly AuthMode = iota
	CertificateAndPassword
	OptionalCertificateAndPassword
	PasswordOnly
)

// DuplicatePolicy controls whether multiple concurrent sessions may share the
// same authenticated UserID. The zero value rejects duplicate sessions.
type DuplicatePolicy uint8

const (
	DuplicateReject DuplicatePolicy = iota
	DuplicateAllow
)

// ErrDuplicateIdentity reports that an authenticated candidate's UserID is
// already active under DuplicateReject. On the wire the peer receives only a
// generic AUTH_FAILED message.
var ErrDuplicateIdentity = errors.New("OpenVPN server duplicate authenticated identity")

// AuthRequest is the bounded handshake request passed to Authenticator.
// Password is borrowed only for the duration of the call and must not be
// retained or logged. CertificateFingerprint is the SHA-256 of the verified
// leaf DER and is zero when no certificate is present.
type AuthRequest struct {
	Username               string
	Password               []byte
	HasCertificate         bool
	CertificateFingerprint [32]byte
}

// Authenticator authorizes one validated inbound candidate and returns an
// opaque stable account ID. The caller owns account lookup, credential checks
// and disabled/expiry/quota policy. The callback may be invoked concurrently
// across independent initial and soft-reset rekey handshakes and must be
// concurrency-safe; it must honor context cancellation, must return promptly,
// and must not call Close or another blocking lifecycle method on the same
// Server from inside the callback. Arbitrary error text and panic payloads are
// redacted; the callback must not retain or log Password.
type Authenticator func(context.Context, AuthRequest) (userID string, err error)

func serverAuthConfig(cfg Config) (tlscontrol.ServerAuthMode, tls.ClientAuthType, tlscontrol.ServerAuthenticator, error) {
	if cfg.AuthMode > PasswordOnly || cfg.DuplicatePolicy > DuplicateAllow {
		return 0, 0, nil, ErrConfig
	}
	hasRoots := cfg.ClientCAs != nil && len(cfg.ClientCAs.Subjects()) != 0
	hasExtraPolicy := len(cfg.ClientFingerprints) != 0 || len(cfg.ClientCRL) != 0 || cfg.RequireClientPurpose
	var mode tlscontrol.ServerAuthMode
	var clientAuth tls.ClientAuthType
	switch cfg.AuthMode {
	case CertificateOnly:
		mode, clientAuth = tlscontrol.ServerCertOnly, tls.RequireAndVerifyClientCert
	case CertificateAndPassword:
		mode, clientAuth = tlscontrol.ServerCertAndPassword, tls.RequireAndVerifyClientCert
	case OptionalCertificateAndPassword:
		mode, clientAuth = tlscontrol.ServerOptionalCertAndPassword, tls.VerifyClientCertIfGiven
	case PasswordOnly:
		mode, clientAuth = tlscontrol.ServerPasswordOnly, tls.NoClientCert
		if cfg.Authenticate == nil || cfg.ClientCAs != nil || hasExtraPolicy {
			return 0, 0, nil, ErrConfig
		}
	}
	if cfg.AuthMode != PasswordOnly && !hasRoots {
		return 0, 0, nil, ErrConfig
	}
	if cfg.AuthMode != CertificateOnly && cfg.Authenticate == nil {
		return 0, 0, nil, ErrConfig
	}
	var authenticate tlscontrol.ServerAuthenticator
	if cfg.Authenticate != nil {
		callback := cfg.Authenticate
		authenticate = func(ctx context.Context, request tlscontrol.ServerAuthRequest) (string, error) {
			return callback(ctx, AuthRequest{
				Username: request.Username, Password: request.Password,
				HasCertificate: request.HasCertificate, CertificateFingerprint: request.CertificateFingerprint,
			})
		}
	}
	return mode, clientAuth, authenticate, nil
}
