package tunnel

import (
	"errors"
	"net/netip"
	"slices"
)

// ErrMTUExceeded reports an IP packet larger than the active tunnel MTU.
var ErrMTUExceeded = errors.New("IP packet exceeds the OpenVPN tunnel MTU")

// ErrInvalidPacket identifies malformed IP supplied by the local adapter.
var ErrInvalidPacket = errors.New("invalid local IP packet")

// IsMTUExceeded recognizes the core error and the adapter MTU error contract.
func IsMTUExceeded(err error) bool {
	var limit interface{ MTUExceeded() bool }
	return errors.Is(err, ErrMTUExceeded) || errors.As(err, &limit) && limit.MTUExceeded()
}

// ValidMTU reports whether mtu is unset or within the supported IP range.
func ValidMTU(mtu int) bool { return mtu == 0 || mtu >= 68 && mtu <= 65535 }

// PushAction controls an authenticated class of optional push directives.
type PushAction uint8

const (
	PushAccept PushAction = iota
	PushIgnore
	PushReject
)

// PushPolicy controls metadata returned to the embedding application.
// The default validates and accepts supported options in each class.
// Add ordered prefix rules with WithPullFilter.
type PushPolicy struct {
	Addresses PushAction
	Routes    PushAction
	DNS       PushAction
	MTU       PushAction

	// RouteNoPull suppresses route and DNS metadata, including gateways.
	// It preserves address assignment, MTU and explicit rejections.
	RouteNoPull bool
	filters     *[]pullFilter
}

type Topology string

const (
	TopologySubnet Topology = "subnet"
	TopologyNet30  Topology = "net30"
	TopologyP2P    Topology = "p2p"
)

// Route describes a canonical destination. An unset gateway requests the
// default VPN gateway for the family. Metric is present only when HasMetric.
type Route struct {
	Destination netip.Prefix
	Gateway     netip.Addr
	Metric      uint32
	HasMetric   bool
}

// ExcludedRoute requests the gateway in use before the VPN came up.
// An adapter must resolve that gateway locally. It must never substitute
// the default VPN gateway used by Route.
type ExcludedRoute struct {
	Destination netip.Prefix
	Metric      uint32
	HasMetric   bool
}

// RedirectMode identifies the peer's requested routing operation.
// The zero value means no request.
type RedirectMode string

const (
	RedirectGateway RedirectMode = "redirect-gateway"
	RedirectPrivate RedirectMode = "redirect-private"
)

// Redirect preserves the flags of one routing request. Only RedirectGateway
// requests default traffic redirection (IPv4 unless NoIPv4, IPv6 if IPv6).
// RedirectPrivate leaves the default gateway in place. All host routing
// decisions belong to the adapter.
type Redirect struct {
	Mode       RedirectMode
	Local      bool
	AutoLocal  bool
	Def1       bool
	BypassDHCP bool
	BypassDNS  bool
	BlockLocal bool
	IPv6       bool
	NoIPv4     bool
}

type DNSTransport string
type DNSSECMode string

const (
	DNSPlain DNSTransport = "plain"
	DNSDoT   DNSTransport = "DoT"
	DNSDoH   DNSTransport = "DoH"

	DNSSECRequired DNSSECMode = "yes"
	DNSSECOptional DNSSECMode = "optional"
	DNSSECDisabled DNSSECMode = "no"
)

// DNSServer is an ordered server group. Empty ResolveDomains means all
// domains. An unset transport represents plain DNS. DNSSEC and server-name
// settings are metadata for the application resolver.
type DNSServer struct {
	Index          uint8
	Addresses      []netip.AddrPort
	ResolveDomains []string
	Transport      DNSTransport
	DNSSEC         DNSSECMode
	ServerName     string
}

type DNSConfig struct {
	Servers       []DNSServer
	Domain        string
	SearchDomains []string
}

// Configuration is a snapshot of the authenticated tunnel metadata.
// Address prefixes keep the assigned host address. An unset MTU or address
// means the peer supplied none or the configured push policy ignored it.
type Configuration struct {
	IPv4, IPv6               netip.Prefix
	IPv4Peer, IPv6Peer       netip.Addr
	GatewayIPv4, GatewayIPv6 netip.Addr
	Topology                 Topology
	MTU                      uint16
	// BlockIPv6 rejects IPv6 packets in the tunnel. The embedding application
	// must also enforce its host routing/leak policy outside the tunnel.
	BlockIPv6 bool
	// BlockOutsideDNS asks the adapter to prevent TCP and UDP port 53
	// traffic outside the tunnel. The core cannot enforce host DNS policy.
	BlockOutsideDNS bool
	Redirect        Redirect

	options  *networkOptions
	excluded *[]ExcludedRoute
}

type networkOptions struct {
	routes []Route
	dns    DNSConfig
}

// WithNetworkOptions returns a copy with its own routes and DNS options.
func (c Configuration) WithNetworkOptions(routes []Route, dns DNSConfig) Configuration {
	c.options = &networkOptions{routes: slices.Clone(routes), dns: dns.Clone()}
	return c
}

// Addresses returns detached assigned host prefixes in IPv4, IPv6 order.
// Each family appears at most once. An absent assignment contributes no entry.
func (c Configuration) Addresses() []netip.Prefix {
	var addresses []netip.Prefix
	for _, prefix := range [...]netip.Prefix{c.IPv4, c.IPv6} {
		if prefix.IsValid() {
			addresses = append(addresses, prefix)
		}
	}
	return addresses
}

// Routes returns a detached copy of the VPN routes. It never includes
// excluded routes or synthesizes routes from a redirect.
func (c Configuration) Routes() []Route {
	if c.options == nil {
		return nil
	}
	return slices.Clone(c.options.routes)
}

// WithExcludedRoutes returns a copy with its own pre-VPN gateway exclusions.
func (c Configuration) WithExcludedRoutes(routes []ExcludedRoute) Configuration {
	c.excluded = nil
	if len(routes) != 0 {
		excluded := slices.Clone(routes)
		c.excluded = &excluded
	}
	return c
}

// ExcludedRoutes returns a detached copy of the pre-VPN gateway exclusions.
func (c Configuration) ExcludedRoutes() []ExcludedRoute {
	if c.excluded == nil {
		return nil
	}
	return slices.Clone(*c.excluded)
}

func (c Configuration) DNS() DNSConfig {
	if c.options == nil {
		return DNSConfig{}
	}
	return c.options.dns.Clone()
}

// Clone returns a detached copy of all server groups and domains.
func (d DNSConfig) Clone() DNSConfig {
	d.SearchDomains = slices.Clone(d.SearchDomains)
	d.Servers = slices.Clone(d.Servers)
	for i := range d.Servers {
		d.Servers[i].Addresses = slices.Clone(d.Servers[i].Addresses)
		d.Servers[i].ResolveDomains = slices.Clone(d.Servers[i].ResolveDomains)
	}
	return d
}
