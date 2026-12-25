// Package server implements one experimental, mutually authenticated,
// TLS-mode IPv4 subnet session per Server instance (A02).
//
// The slice accepts one client over a caller-supplied TCP listener or UDP
// socket, verifies its certificate, negotiates key method 2 with TLS exporter
// keys and DATA_V2, and forwards fixed IPv4 packets through a borrowed
// tunnel.PacketConn. Plain outer control framing is used; this is not a
// production or multi-client VPN server. Unsupported tls-auth, tls-crypt,
// tls-crypt-v2, classic key method 2, DATA_V1, compression, epoch, password
// authentication, IPv6 tunnel addresses, floating and rekey are rejected or
// closed safely. See docs/adr/0011-server-boundaries.md.
package server

import (
	"crypto/tls"
	"crypto/x509"
	"net/netip"
)

// Config describes one mutually authenticated, IPv4 subnet-mode tunnel.
// The caller supplies an immutable certificate chain with its private key
// and an explicit trust pool for client certificates. Gateway is the server
// address with its subnet length. ClientIP is a distinct host in that subnet.
// Fixed ClientIP is an A02 constraint. Address assignment will evolve before
// the multi-client API stabilizes. Host network setup belongs to the caller.
type Config struct {
	Certificate tls.Certificate
	ClientCAs   *x509.CertPool
	Gateway     netip.Prefix
	ClientIP    netip.Addr
}
