// Package server defines the experimental A01/A02 configuration contract.
// Listener and session execution are tracked in issue #231.
// See docs/adr/0011-server-boundaries.md for lifecycle and ownership.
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
