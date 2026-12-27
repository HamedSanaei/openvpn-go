package client

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/hostname"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// MaxEndpoints limits the number of configured remote candidates.
const MaxEndpoints = 64

// StubFraming selects an uncompressed OpenVPN packet format. The zero
// value leaves IP packets and keepalives unchanged.
type StubFraming string

const (
	StubFramingV1 StubFraming = "stub"
	StubFramingV2 StubFraming = "stub-v2"
)

// ReplayPolicy limits UDP data reordering. Packets accepts 1..64 and
// MaxAge accepts 1..15 whole seconds. Zero fields independently default to
// 64 packets and 15 seconds. One packet requires strictly increasing IDs.
type ReplayPolicy = data.ReplayPolicy

// Endpoint identifies a remote and its expected server identity.
// Network defaults to udp and accepts tcp, udp4, udp6, tcp4 and tcp6.
// Port defaults to 1194. An empty ServerName uses the configured Host.
type Endpoint struct {
	Network    string
	Host       string
	Port       uint16
	ServerName string
	// VerifyX509Name is an optional exact certificate identity or an
	// additional common-name prefix check.
	VerifyX509Name X509Name
	// LocalAddress and LocalPort bind the built-in socket. Unset values
	// allow the OS to choose the source address and ephemeral port.
	LocalAddress netip.Addr
	LocalPort    uint16
	// ConnectTimeout, TunnelMTU and ExplicitExitNotify override or extend
	// client defaults for this remote. A zero timeout or MTU inherits.
	ConnectTimeout     time.Duration
	TunnelMTU          int
	ExplicitExitNotify bool
	// MSSFix optionally lowers TCP MSS in both directions for this endpoint.
	// UDP supports all modes. TCP supports only disabled or fixed limits.
	MSSFix tunnel.MSSFix
	// ServerPollTimeout bounds dialing and waiting for the first control
	// reset acknowledgement. Zero keeps the ordinary dial and TLS budgets.
	ServerPollTimeout time.Duration
	// FixedAEAD explicitly selects the fixed AES-GCM compatibility policy
	// for this endpoint. An empty string requires modern negotiation.
	FixedAEAD string
	// FixedAEADDataV1 explicitly selects the legacy AEAD DATA_V1 framing
	// for a fixed AES-GCM endpoint. Never inferred from a peer response.
	FixedAEADDataV1 bool
	// ClassicKM2 explicitly authorizes classic key-method-2 data-key
	// derivation for this endpoint while negotiating an allowed AES-GCM cipher
	// over verified TLS. The zero value preserves strict modern TLS exporter
	// negotiation and never retries or downgrades automatically.
	ClassicKM2 bool
	// DataCipherFallback is an optional explicit AES-GCM fallback used only
	// by an authorized ClassicKM2 endpoint when the authenticated peer does not
	// push a negotiated cipher. It must be included in the effective classic
	// offer and match the peer's authenticated key-method option hint.
	DataCipherFallback string
	// FragmentSize limits the OpenVPN UDP payload to 256..65507 bytes.
	// A nonzero value enables DATA_V2 fragmentation independently of any
	// uncompressed framing. Both peers must select fragmentation.
	FragmentSize int
	// StubFraming selects "compress stub" or "compress stub-v2" without
	// allowing compression. Cannot be combined with UncompressedLZO.
	StubFraming StubFraming
	// ExpressVPNFragmentSize enables legacy UDP fragmentation and uncompressed
	// LZO framing with the ExpressVPN identity and authentication policy.
	// Cannot be combined with FragmentSize or StubFraming.
	ExpressVPNFragmentSize int
	// UncompressedLZO selects "comp-lzo no" without enabling compression.
	// ExpressVPNFragmentSize already enables this framing.
	UncompressedLZO bool
}

// Validated returns an endpoint with defaults applied and its identity checked.
func (e Endpoint) Validated() (Endpoint, error) {
	if err := e.normalize(); err != nil {
		return Endpoint{}, err
	}
	return e, nil
}

func (e Endpoint) address() string {
	return net.JoinHostPort(e.Host, strconv.Itoa(int(e.Port)))
}

// Config configures a Client. New copies and validates the endpoint list.
// Endpoints retain their transport and identity settings through failover.
type Config struct {
	Endpoints []Endpoint
	Dialer    transport.Dialer
	Resolver  Resolver
	// ResolveRetry is the DNS retry budget within ConnectTimeout. Zero makes
	// one lookup. ResolveUntilDialDeadline uses the entire dial budget.
	// A resolver timeout or an expired DNS retry budget reports CodeTimeout.
	ResolveRetry time.Duration
	// RemoteRandom shuffles all endpoint candidates once during New.
	RemoteRandom bool
	// Retry controls endpoint failover and reconnect during Run.
	Retry RetryPolicy
	// HandshakeLimiter optionally shares admission across initial attempts,
	// reconnect and TLS rekeys. A full waiting queue returns CodeCapacity.
	HandshakeLimiter *HandshakeLimiter
	// PushPolicy selects how authenticated tunnel metadata is handled.
	PushPolicy tunnel.PushPolicy
	// AdvertiseDNS opts into the OpenVPN 2.6 and 2.7 DNS metadata capabilities with
	// PushAccept and RouteNoPull disabled. The application applies the metadata.
	AdvertiseDNS bool
	// PushUpdate enables live route and DNS changes over verified TLS.
	// Requires modern negotiation and a non-nil RunConfigured callback.
	PushUpdate bool

	// TLS supplies the trust anchors and client identity policy for Connect.
	TLS *TLSConfig
	// Credentials supplies username/password authentication when configured.
	Credentials *Credentials
	// Authentication delegates credential acquisition and optional interaction.
	Authentication Authentication
	// ExplicitExitNotify opts into bounded, authenticated shutdown on UDP.
	ExplicitExitNotify bool
	// TunnelMTU sets the explicit inner IP packet ceiling. Zero uses the
	// standard 1500-byte default only when the authenticated peer does not
	// push an MTU. An explicit value is preserved unless the frame budget or
	// a smaller pushed MTU requires a lower ceiling.
	TunnelMTU int
	// Control selects outer control-channel protection.
	Control ControlProtection
	// EndpointControls optionally supplies one control setting per endpoint,
	// in the same order as Endpoints. Each entry replaces Control in full.
	EndpointControls []ControlProtection
	// AuthDigest sets the advertised OpenVPN auth digest and the default
	// tls-auth digest. A tls-auth Control.Digest takes precedence.
	AuthDigest string
	// DataCiphers restricts negotiation to the listed supported AEAD ciphers.
	// An empty list uses the existing default offer
	// (AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305). AES-192-GCM is available
	// only when explicitly listed.
	DataCiphers []string
	// ReplayPolicy applies to UDP data on every endpoint. TCP always
	// requires increasing IDs. Protected control replay is independent.
	ReplayPolicy ReplayPolicy

	// ConnectTimeout limits socket establishment. Zero uses 10 seconds.
	ConnectTimeout time.Duration
	// HandshakeTimeout limits control setup. Zero uses 60 seconds.
	HandshakeTimeout time.Duration
	// RekeyInterval sets the interval for client-initiated data rekey.
	// Zero uses one hour. The peer may also initiate a rekey.
	// Timer-driven TCP rekeys wait for the preceding data-key handoff
	// within a bounded window.
	RekeyInterval time.Duration
	// SessionTimeout ends a connection even across rekeys. InactiveTimeout
	// requires at least InactiveBytes combined tunnel bytes per interval
	// (zero bytes means any packet). Whole seconds, zero disables the
	// corresponding local limit. Peer limits can only end a session earlier.
	SessionTimeout  time.Duration
	InactiveTimeout time.Duration
	InactiveBytes   uint64
	// RekeyBytes and RekeyPackets request an earlier rekey after this much
	// data-channel plaintext or this many data packets, summed across both
	// directions of one generation. Each zero disables only that trigger.
	// Mandatory key usage limits and rekey reserves always apply.
	RekeyBytes   uint64
	RekeyPackets uint64
	// DisableTimedRekey disables only timer-driven client rekeys. Peer
	// requests and data-channel key usage limits still require rekeying.
	DisableTimedRekey bool
	// MaxPacketSize caps a complete transport or tunnel packet. Zero uses
	// transport.DefaultPacketSize. A custom Dialer must enforce this limit
	// in its transport adapter.
	MaxPacketSize int
	// ReceiveQueueSize sets the capacity of each receive queue per
	// connection. Zero uses 32. Values from 1 to 128 are supported.
	ReceiveQueueSize int
}

func (cfg Config) validated() (Config, error) {
	for _, d := range []time.Duration{cfg.SessionTimeout, cfg.InactiveTimeout} {
		if d < 0 || d%time.Second != 0 || d/time.Second > 1<<32-1 {
			return Config{}, configError("session timeout")
		}
	}
	if cfg.InactiveTimeout == 0 && cfg.InactiveBytes != 0 {
		return Config{}, configError("inactive bytes")
	}
	if !data.ValidReplayPolicy(cfg.ReplayPolicy) {
		return Config{}, configError("data replay policy")
	}
	if cfg.HandshakeLimiter != nil && cfg.HandshakeLimiter.max == 0 {
		return Config{}, configError("handshake admission limits")
	}
	if cfg.ReceiveQueueSize < 0 || cfg.ReceiveQueueSize > control.MaxDataQueueSize {
		return Config{}, configError("receive queue size")
	}
	policy := cfg.PushPolicy
	if policy.Addresses > tunnel.PushReject || policy.Routes > tunnel.PushReject ||
		policy.DNS > tunnel.PushReject || policy.MTU > tunnel.PushReject {
		return Config{}, configError("push policy")
	}
	if len(cfg.Endpoints) == 0 || len(cfg.Endpoints) > MaxEndpoints {
		return Config{}, configError("endpoints")
	}
	if len(cfg.EndpointControls) != 0 && len(cfg.EndpointControls) != len(cfg.Endpoints) {
		return Config{}, configError("endpoint control settings")
	}
	cfg.Endpoints = slices.Clone(cfg.Endpoints)
	for i := range cfg.Endpoints {
		if err := cfg.Endpoints[i].normalize(); err != nil {
			return Config{}, err
		}
		if cfg.Dialer != nil && cfg.Endpoints[i].hasLocalBind() {
			return Config{}, configError("local bind with custom dialer")
		}
	}
	if cfg.ResolveRetry < ResolveUntilDialDeadline || cfg.ResolveRetry > 2*time.Minute {
		return Config{}, configError("resolution retry")
	}

	if cfg.ConnectTimeout < 0 || cfg.ConnectTimeout > 2*time.Minute {
		return Config{}, configError("connect timeout")
	}
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = 10 * time.Second
	}
	if cfg.HandshakeTimeout < 0 || cfg.HandshakeTimeout > 5*time.Minute {
		return Config{}, configError("handshake timeout")
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = time.Minute
	}
	if !cfg.Retry.normalize(len(cfg.Endpoints)) {
		return Config{}, configError("retry policy")
	}
	if cfg.DisableTimedRekey && cfg.RekeyInterval != 0 {
		return Config{}, configError("rekey interval")
	}
	if cfg.RekeyInterval == 0 && !cfg.DisableTimedRekey {
		cfg.RekeyInterval = time.Hour
	} else if !cfg.DisableTimedRekey && (cfg.RekeyInterval < time.Second || cfg.RekeyInterval > 7*24*time.Hour) {
		return Config{}, configError("rekey interval")
	}
	if cfg.MaxPacketSize < 0 || cfg.MaxPacketSize > transport.MaxPacketSize {
		return Config{}, configError("packet size")
	}
	if cfg.MaxPacketSize == 0 {
		cfg.MaxPacketSize = transport.DefaultPacketSize
	}
	if !tunnel.ValidMTU(cfg.TunnelMTU) {
		return Config{}, configError("tunnel MTU")
	}
	if cfg.Dialer == nil {
		cfg.Dialer = transport.SocketDialer{MaxPacketSize: cfg.MaxPacketSize}
	}
	return cfg, nil
}

func (e *Endpoint) normalize() error {
	if err := e.VerifyX509Name.Validate(); err != nil {
		return err
	}
	if e.FixedAEADDataV1 && e.FixedAEAD == "" || e.FixedAEAD != "" && e.FixedAEAD != crypt.AES128GCM && e.FixedAEAD != crypt.AES256GCM {
		return configError("fixed AEAD policy")
	}
	if e.ClassicKM2 && (e.FixedAEAD != "" || e.FixedAEADDataV1) ||
		e.DataCipherFallback != "" && !e.ClassicKM2 {
		return configError("classic KM2 policy")
	}
	if e.DataCipherFallback != "" {
		if fallback, err := crypt.ClassicDataCiphers([]string{e.DataCipherFallback}); err != nil || len(fallback) != 1 {
			return configError("classic KM2 policy")
		}
	}
	if e.Network == "" {
		e.Network = "udp"
	}
	if e.ConnectTimeout < 0 || e.ConnectTimeout > 2*time.Minute ||
		e.ServerPollTimeout < 0 || e.ServerPollTimeout > 5*time.Minute || !tunnel.ValidMTU(e.TunnelMTU) {
		return configError("endpoint timeout or MTU")
	}
	switch e.Network {
	case "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6":
	default:
		return configError("endpoint network")
	}
	if !e.validMSSFix() {
		return configError("endpoint MSS limit")
	}
	if e.StubFraming != "" && (e.StubFraming != StubFramingV1 && e.StubFraming != StubFramingV2 || e.UncompressedLZO) ||
		e.ExpressVPNFragmentSize != 0 && (e.FragmentSize != 0 || e.StubFraming != "") ||
		e.hasFraming() && (e.FixedAEAD != "" || e.ClassicKM2) {
		return configError("data framing policy")
	}
	if size := e.fragmentSize(); size != 0 &&
		(!strings.HasPrefix(e.Network, "udp") || size < 256 || size > 65507) {
		return configError("UDP fragment size")
	}
	e.LocalAddress = e.LocalAddress.Unmap()
	if e.LocalAddress.IsValid() && (e.LocalAddress.IsMulticast() ||
		strings.HasSuffix(e.Network, "4") && !e.LocalAddress.Is4() ||
		strings.HasSuffix(e.Network, "6") && !e.LocalAddress.Is6()) {
		return configError("local bind address")
	}
	if e.Port == 0 {
		e.Port = 1194
	}

	if addr, err := netip.ParseAddr(e.Host); err == nil {
		if !validRemoteIP(addr, e.addressFamily()) {
			return configError("endpoint address or family")
		}
		if e.ServerName == "" {
			e.ServerName = addr.WithZone("").Unmap().String()
		}
	} else if !hostname.Valid(e.Host) {
		return configError("endpoint host")
	}

	if e.ServerName == "" {
		e.ServerName = strings.TrimSuffix(e.Host, ".")
	}
	if addr, err := netip.ParseAddr(e.ServerName); err == nil {
		if addr.Zone() != "" {
			return configError("server name")
		}
	} else if !hostname.Valid(e.ServerName) {
		return configError("server name")
	}
	return nil
}

func (e Endpoint) fragmentSize() int {
	if e.ExpressVPNFragmentSize != 0 {
		return e.ExpressVPNFragmentSize
	}
	return e.FragmentSize
}

func (e Endpoint) hasFraming() bool {
	return e.fragmentSize() != 0 || e.UncompressedLZO || e.StubFraming != ""
}
