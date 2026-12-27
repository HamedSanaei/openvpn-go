// Package server implements an embeddable, bounded multi-client TLS-mode
// OpenVPN server over a caller-supplied TCP listener or UDP socket (A03–A12).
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
// tunnel device is a shared bottleneck across sessions. Config.DataCiphers
// optionally selects an ordered explicit data-cipher allow-list; an empty list
// preserves AES-256-GCM, AES-128-GCM and CHACHA20-POLY1305, while AES-192-GCM
// is available only when explicitly listed. The list is validated and
// runtime-filtered with the client rules and detached before listener or
// socket ownership transfers. Server-side classic key method 2, DATA_V1,
// compression, server epoch framing and continuous CRL reloading remain
// outside this slice. Optional AllowUDPFloat migration for established
// authenticated UDP DATA_V2 sessions is disabled by default and bounded as
// described below. See docs/adr/0011-server-boundaries.md.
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
//
// AllowUDPFloat opts into authenticated UDP outer source-endpoint migration
// ("float") for established DATA_V2 AEAD sessions. It is disabled by default,
// preserves endpoint-pinned UDP behavior when false, and TCP construction
// rejects true before taking listener ownership. An unbound in-limit DATA_V2
// datagram is a migration candidate only when Float is enabled; it never enters
// initial handshake admission, and its Peer-ID is an O(1) registry hint, never
// authentication. Unknown Peer-IDs, malformed frames, invalid remotes and
// occupied endpoints are rejected by cheap checks first. Candidates pass an
// independent server-wide token bucket using the configured admission
// rate/burst, are copied into a one-slot private per-session candidate channel
// (plus at most one in-flight candidate in the existing inbound worker), and
// expire after one second.
//
// Actual verification work is bounded by token-bucket admitted candidates,
// finite candidate age, and at most one queued plus one in-flight candidate per
// eligible session; it is not an instantaneous global cryptographic cutoff
// claim. With the maximum 4096 sessions, worst-case retained candidate packet
// bytes are bounded by two 16 KiB transport-limit packets per active session
// (128 MiB excluding address, channel and allocator overhead); slots are not
// preallocated packet buffers. The existing session worker verifies each candidate with the existing
// data channel under dataPlane.mu and requires its actual current cryptographic
// generation (not only the 3-bit wire key ID), a strictly newer packet ID than
// the current authenticated high-water mark within the key packet limit, and
// either exact OpenVPN keepalive or assigned-source inner IP plaintext. Pending
// or retiring generations are rejected without early-rekey buffering; a valid
// current-generation packet may authorize migration while a rekey is pending.
// Authorizing IP plaintext migrates first, then forwards once through the
// existing finishInbound path and counts RX only after the tunnel write
// succeeds. Keepalive authorizes migration without RX/TX payload accounting;
// rejected candidates never refresh liveness or bill session counters. Closing
// or canceled sessions stop accepting candidates, and queued/in-flight
// candidates are drained and accounted before the final snapshot and callback.
//
// Endpoint commit is serialized under dataPlane.mu -> Server.sessionsMu ->
// udpDispatcher.mu, checks server and session contexts, active lifecycle
// registry/byPeerID identity, exact dispatcher ownership, stopped peers and
// collisions, preserves the same peer object, queue, mux, control state,
// session/UserID/PeerID, leases, keys, replay state, rekey lifecycle and
// accounting, and never redirects a stale selection or evicts another active,
// pending or closing owner (including same-UserID DuplicateAllow sessions).
// Outbound writes snapshot the synchronized destination after the write gate
// and before socket I/O; in-flight writes that selected the old endpoint may
// finish, while subsequent control, data and rekey writes use the new endpoint.
// No control-only migration protocol is provided.
//
// UDP source-port and source-address changes are supported where the caller's
// socket supports them (IPv4, IPv6 and dual-stack), without replacing inner
// leases. Security limitation: OpenVPN DATA_V2 authenticates the packet/header,
// not the outer UDP source address. A fresh valid unseen packet proves
// possession of the cryptographic session, not independent return-path
// reachability; there is no proprietary path challenge and no protection claim
// against every on-path relay or off-path attacker who obtains valid fresh
// packets. A later genuinely newer packet may legitimately migrate back to a
// previously used endpoint; no persistent migration history or endpoint
// blacklist is kept. Custom caller PacketConn remote addresses must be numeric
// *net.UDPAddr values with a valid port; non-UDP address types remain usable for
// pinned sessions but are not accepted for migration. Host networking remains
// caller-owned. Client-side server-endpoint migration, TCP migration, multipath
// or simultaneous endpoints, NAT/firewall control and persistent migration
// history remain unsupported and outside this slice.
//
// Optional adapter and embedding contract (A11-A12): the server core stays
// independent of host networking and panel/database code. The optional Linux
// Layer 3 TUN adapter is integrations/tun, which implements tunnel.PacketConn
// with fresh nonpersistent exclusive creation, bounded packet buffers,
// context-cancelable nonblocking I/O and race-safe Close. The adapter owns
// only the interface it creates; addresses, MTU, link state, routes, DNS,
// forwarding, NAT, firewall and privileges remain application-owned, and the
// SDK never configures global host networking. Start borrows the packet device
// and never closes it; the lifecycle owner stops admission, waits for Start,
// reconciles final callbacks/snapshots, closes the owned adapter and removes
// only that instance's host resources. Each server instance has a local
// session namespace: persist accounting by application instance identity plus
// SessionSnapshot.ID using an idempotent cumulative high-water delta operation.
// OnSessionClosed is exactly one invocation attempt per activated session,
// outside locks with immutable counters and held reservations, not durable
// external persistence. DisconnectSession/DisconnectUser are asynchronous
// requests; application policy changes between handshakes require caller-driven
// disconnect. Transparent live replacement, listener handoff and session
// restoration are not provided. See docs/INTEGRATIONS.md, examples/server and
// tests/interop for the qualification matrix and limitations.
package server

import (
	"crypto/tls"
	"crypto/x509"
	"net/netip"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// ReplayPolicy limits UDP data reordering. Packets accepts 1..64 and
// MaxAge accepts 1..15 whole seconds. Zero fields independently default to
// 64 packets and 15 seconds. One packet requires strictly increasing IDs.
type ReplayPolicy = data.ReplayPolicy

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
	// AllowUDPFloat opts into authenticated outer UDP endpoint migration for
	// established DATA_V2 AEAD sessions. The zero value preserves endpoint-
	// pinned UDP behavior. Enabling it is an explicit application choice; TCP
	// construction rejects this field. Float uses a bounded per-session
	// candidate slot, a server-wide admission bucket shared in rate/burst with
	// existing admission limits, and only commits an endpoint after a fresh
	// current-generation authenticated data packet and ownership/collision
	// checks. It is authenticated OpenVPN-style floating, not independent
	// path validation. See ServerStats UDPFloat counters and package
	// documentation for the security and resource bounds.
	AllowUDPFloat bool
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
	// DataCiphers optionally supplies an ordered explicit server cipher
	// allow-list. An empty list preserves the existing default offer
	// (AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305). AES-192-GCM is
	// available only when explicitly listed. Validation and runtime filtering
	// occur during construction before ownership of the listener or socket
	// transfers; the list is detached from the caller.
	DataCiphers []string
	// ReplayPolicy applies to UDP data on every session. TCP always
	// requires increasing IDs. Protected control replay is independent.
	ReplayPolicy ReplayPolicy
	// PingInterval and PingTimeout configure keepalive and dead-peer timeouts
	// enforced independently per session. Zero uses 10s and 60s.
	PingInterval time.Duration
	PingTimeout  time.Duration
	// RekeyInterval sets the server-initiated soft-reset rekey interval per
	// session. Zero uses 1 hour; a negative duration disables timed server
	// rekeys (peer-initiated and key-usage rekeys remain active).
	RekeyInterval time.Duration
	// RekeyBytes and RekeyPackets request an earlier rekey after this much
	// data-channel plaintext or this many data packets, summed across both
	// directions of one generation per session. Each zero disables only
	// that trigger. Mandatory key usage limits always apply.
	RekeyBytes   uint64
	RekeyPackets uint64
	// SessionQueueSize bounds per-session inbound/outbound packet queues.
	// Zero uses 32 packets (capped at 128).
	SessionQueueSize int
}
