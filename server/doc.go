// Package server implements an embeddable, bounded multi-client TLS-mode
// OpenVPN server over a caller-supplied TCP listener or UDP socket (A03–A09).
//
// The server enforces explicit authentication modes (certificate-only default,
// certificate+password, optional certificate+password, password-only) via a
// caller-owned context-aware Authenticator, verifies additive client pins,
// construction-time CRL snapshots and optional explicit client-purpose policy,
// enforces duplicate-identity rules and immutable identity continuity across
// soft-reset rekeys, allocates unique IPv4/IPv6 addresses from bounded
// in-memory pools (subnet, net30 or p2p), protects outer control traffic with
// plain, tls-auth, tls-crypt or tls-crypt-v2 framing and stateless UDP cookies,
// bounds pre-authentication concurrency and admission rates, and runs
// independent per-session keepalive, rekey and forwarding through a borrowed
// tunnel.PacketConn.
//
// Host TUN creation, routing, NAT, storage and panel policy remain with the
// embedding application. Start runs persistently until ctx is canceled, Close
// is called, or an unrecoverable transport or tunnel failure occurs (replacing
// the earlier A02 single-session return and 15-second global admission window
// with per-candidate timeouts and bounded persistent admission). The borrowed
// tunnel.PacketConn must honor context cancellation; a stalled shared host
// tunnel device is a shared bottleneck across sessions. Classic key method 2,
// DATA_V1, compression, epoch, UDP address migration (floating) and continuous
// CRL reloading remain outside this slice. See docs/adr/0011-server-boundaries.md.
//
// Authenticated client-to-server packets are decrypted and replay-checked
// before inner IP validation and exact assigned-source ownership checks; only
// packets that pass all checks are written to the borrowed tunnel. Server-to-
// client packets are routed by the currently registered destination address.
// Old sessions reject enqueues after shutdown marks them closed without
// mutating their final accounting; a packet whose selected owner has already
// closed is counted as a server-level route miss and is never redirected to a
// newer owner of the same address. Leases are released only after all session
// workers exit. This prevents delivery of packets attributed to an old session
// or retained in its internal queues. A
// plain IP packet newly supplied by the host adapter after an address has been
// reused has no previous-session identity; the library cannot distinguish
// externally delayed host traffic solely from its destination address. Host
// routing, connection tracking, NAT and firewall policy remain caller-owned.
//
// Authenticated PUSH_REPLY output is generated from typed tunnel routes, DNS
// settings and redirect flags with construction-time validation and bounded
// continuation. Sessions are exposed as detached snapshots with monotonic
// payload and explicit drop counters; targeted session/user disconnect,
// caller-owned admission policy and panic-safe final accounting callbacks are
// provided without an embedded database or per-packet callback overhead.
package server

import (
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"time"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// Config describes one inbound OpenVPN server instance.
//
// Certificate must contain an immutable certificate chain with its matching
// private key. Certificate-enabled AuthModes require an explicit ClientCAs
// pool. At least one of Gateway (IPv4) or GatewayIPv6 (IPv6) must be set.
// When ClientIP (or ClientIPv6) is set, the pool is fixed to that single host;
// when unset, unique client addresses are allocated dynamically from the
// configured gateway prefix(es) using Topology (default tunnel.TopologySubnet;
// also tunnel.TopologyNet30 and tunnel.TopologyP2P for IPv4).
//
// AuthMode defaults to CertificateOnly. PasswordOnly requires Authenticate and
// rejects ClientCAs, pins, CRL and RequireClientPurpose. In
// OptionalCertificateAndPassword, an absent certificate is permitted only when
// no pin, CRL or explicit client-purpose policy is configured. DuplicatePolicy
// defaults to DuplicateReject.
//
// Control selects optional outer control protection (plain, tls-auth,
// tls-crypt, or tls-crypt-v2). CookiePolicy defaults to CookieAuto (activating
// stateless UDP cookies automatically under pre-authentication load); set
// CookieForced to always require stateless UDP cookies before allocating
// pending handshake state.
//
// Zero-valued resource and timing limits use safe bounded defaults. Host
// network setup belongs to the caller.
type Config struct {
	Certificate  tls.Certificate
	ClientCAs    *x509.CertPool
	Gateway      netip.Prefix
	ClientIP     netip.Addr
	GatewayIPv6  netip.Prefix
	ClientIPv6   netip.Addr
	Topology     tunnel.Topology
	AuthMode     AuthMode
	Authenticate Authenticator
	// DuplicatePolicy controls whether multiple concurrent sessions may share
	// the same authenticated UserID. The zero value rejects duplicates.
	DuplicatePolicy DuplicatePolicy
	// Routes are authenticated typed routes pushed to clients after a
	// successful admission and reservation. Destinations must be canonical
	// prefixes for an enabled address family, gateways (optional) must match
	// the destination family, and duplicate destinations are rejected. An
	// unset gateway requests the default VPN gateway. Routes describe client
	// routing configuration and never expand authenticated source ownership.
	Routes []tunnel.Route
	// DNS configures authenticated DNS metadata pushed to clients. Plain DNS
	// and search-domain settings use legacy dhcp-option directives; structured
	// groups use the existing modern dns directives. Unsupported advanced
	// combinations are rejected instead of flattened or discarded.
	DNS tunnel.DNSConfig
	// RedirectIPv4 and RedirectIPv6 emit compatible redirect-gateway
	// directives for the selected families. Each requires a configured gateway
	// for that family. The Go client validates the directive; host routing and
	// default-route changes remain caller/OS-owned.
	RedirectIPv4 bool
	RedirectIPv6 bool
	// SessionPolicy optionally applies caller-owned account policy (disabled,
	// expired, quota exhausted, administrative revocation) after successful
	// authentication and reservation, before initial PUSH_REPLY/data
	// activation, and again after rekey authentication and identity
	// continuity verification. Nil preserves previous behavior. Returning an
	// error denies with the existing generic authenticated AUTH_FAILED path;
	// arbitrary error text is never exposed to the peer. A successful callback
	// return is accepted only while the supplied context remains live;
	// cancellation or expiry fails closed with its preserved cause, and a
	// rekey canceled before key promotion cannot install new keys. The callback
	// may be invoked concurrently and must honor context cancellation, return
	// promptly, and not call blocking Server lifecycle methods. Ongoing
	// expiry/quota changes between handshakes require the application to call
	// DisconnectUser.
	SessionPolicy SessionPolicy
	// OnSessionClosed optionally receives one detached final SessionSnapshot
	// for each session that successfully activated. It is invoked after all
	// forwarding/rekey/control workers exit and remaining queues are accounted,
	// before reservation release and lifecycle cleanup. A pending candidate
	// that never activated produces no callback. Callbacks may run
	// concurrently for different sessions, execute without internal locks,
	// must return promptly, must not call blocking/reentrant server shutdown
	// operations, and must not retain internal server references. A recovered
	// panic increments ServerStats.SessionCallbackFailures without skipping
	// resource cleanup. The snapshot is immutable; stale closed-owner route
	// rejections are server-level misses and never mutate session counters.
	// Persistence, idempotency and retries remain caller-owned.
	OnSessionClosed func(SessionSnapshot)
	// ClientFingerprints optionally pins verified client leaf SHA-256
	// fingerprints (colon-separated hex). Pins are additive to chain trust.
	ClientFingerprints []string
	// ClientCRL is an immutable construction-time snapshot of complete,
	// current, non-delta CRLs covering verified client chain non-roots.
	ClientCRL []byte
	// RequireClientPurpose requires explicit DigitalSignature KU and
	// ClientAuth EKU extensions on client certificates when set.
	RequireClientPurpose bool
	// Control configures optional outer control protection (tls-auth,
	// tls-crypt, or tls-crypt-v2). The zero value uses plain control framing.
	Control ControlProtection
	// CookiePolicy selects stateless UDP cookie enforcement during
	// pre-authentication admission. The zero value is CookieAuto.
	CookiePolicy CookiePolicy
	// MaxSessions bounds concurrent authenticated sessions. Zero selects a
	// safe bounded default (1 when fixed ClientIP/ClientIPv6 is set; otherwise
	// min(poolCapacity, 64)). Explicit values greater than the allocatable pool
	// capacity are rejected with ErrConfig.
	MaxSessions int
	// MaxPending bounds concurrent in-flight pre-authentication handshakes.
	MaxPending int
	// MaxAdmissionsPerSec bounds initial handshake attempts per second (and
	// pre-verification cryptographic work for protected UDP control packets).
	// Line-rate floods cannot guarantee new admission, while established peers
	// continue being dispatched and legitimate clients recover as tokens refill.
	MaxAdmissionsPerSec int
	// AdmissionBurst bounds short initial handshake bursts.
	AdmissionBurst int
	// HandshakeTimeout bounds each candidate initial handshake and rekey.
	// Zero uses 8 seconds.
	HandshakeTimeout time.Duration
	// TunnelMTU sets the pushed and enforced inner IP MTU. Zero uses 1500.
	// Must be at least 68 (1280 when IPv6 is enabled) and at most
	// transport.DefaultPacketSize - data.Overhead (16360).
	TunnelMTU int
	// PingInterval and PingTimeout configure keepalive and dead-peer timeouts
	// enforced independently per session. Zero uses 10s and 60s.
	PingInterval time.Duration
	PingTimeout  time.Duration
	// RekeyInterval sets the server-initiated soft-reset rekey interval per
	// session. Zero uses 1 hour; a negative duration disables timed server
	// rekeys (peer-initiated and key-usage rekeys remain active).
	RekeyInterval time.Duration
	// SessionQueueSize bounds per-session inbound/outbound packet queues.
	// Zero uses 32 packets (capped at 128).
	SessionQueueSize int
}
