// Package server implements one experimental, mutually authenticated or
// explicitly policy-authenticated, TLS-mode IPv4 subnet session per Server
// instance (A03).
//
// The slice accepts one client over a caller-supplied TCP listener or UDP
// socket, verifies TLS identity and any configured client policy, authorizes
// one bounded key-method-2 request, negotiates exporter keys and DATA_V2, and
// forwards fixed IPv4 packets through a borrowed tunnel.PacketConn. The caller
// owns account lookup and password verification through Authenticate. Partial
// single-session admission is deliberate: an authenticated session is never
// replaced by another candidate, and soft-reset/rekey terminates this slice.
// Plain outer control framing is used; this is not a production or
// multi-client VPN server. Unsupported tls-auth, tls-crypt, tls-crypt-v2,
// classic key method 2, DATA_V1, compression, epoch, IPv6 tunnel addresses
// and floating are rejected or closed safely. CRL/pin snapshots are checked
// at handshake time and are not hot-reloaded or continuous session revocation.
// See docs/adr/0011-server-boundaries.md.
package server

import (
	"crypto/tls"
	"crypto/x509"
	"net/netip"
)

// Config describes one IPv4 subnet-mode server session. The caller supplies
// an immutable certificate chain with its private key and, for certificate
// modes, an explicit client trust pool. Gateway is the server address with its
// subnet length; ClientIP is a distinct host in that subnet. Fixed ClientIP is
// an A02 constraint. AuthMode controls certificate/password policy; the zero
// value is certificate-only. PasswordOnly requires Authenticate and rejects
// ClientCAs/pins/CRL/purpose settings. In OptionalCertificateAndPassword,
// absence of a certificate is accepted only when no pin, CRL or explicit
// client-purpose policy is configured. Calls to Authenticate are synchronous
// on the admission path and require context cooperation; CRL/pin snapshots are
// checked at handshake time. Address assignment and multi-client policy will
// evolve later. Host network setup belongs to the caller.
type Config struct {
	Certificate  tls.Certificate
	ClientCAs    *x509.CertPool
	Gateway      netip.Prefix
	ClientIP     netip.Addr
	AuthMode     AuthMode
	Authenticate Authenticator
	// ClientFingerprints optionally pins verified client leaf SHA-256
	// fingerprints (colon-separated hex). Pins are additive to chain trust.
	ClientFingerprints []string
	// ClientCRL is an immutable construction-time snapshot of complete,
	// current, non-delta CRLs covering verified client chain non-roots.
	ClientCRL []byte
	// RequireClientPurpose requires explicit DigitalSignature KU and
	// ClientAuth EKU extensions on client certificates when set.
	RequireClientPurpose bool
}
