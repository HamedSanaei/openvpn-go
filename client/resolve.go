package client

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/hamedsanaei/openvpn-go/transport"
)

// Resolver supplies ordered IPv4 and/or IPv6 candidates for every new dial.
// LookupNetIP must honor ctx and uses net.Resolver's network arguments.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// ResolveUntilDialDeadline retries DNS failures until the socket deadline.
const ResolveUntilDialDeadline time.Duration = -1

var errResolution = errors.New("OpenVPN endpoint resolution failed")

func (c *Client) resolve(ctx context.Context, endpoint Endpoint) ([]string, error) {
	resolver, retry := c.config.Resolver, c.config.ResolveRetry
	if resolver == nil && retry == 0 && !endpoint.LocalAddress.IsValid() {
		return []string{endpoint.Host}, nil
	}
	if ip, err := netip.ParseAddr(endpoint.Host); err == nil {
		return []string{ip.Unmap().String()}, nil
	}
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	family := endpoint.addressFamily()
	lookupCtx := ctx
	if retry > 0 {
		var cancel context.CancelFunc
		lookupCtx, cancel = context.WithTimeout(ctx, retry)
		defer cancel()
	}
	for {
		addresses, err := resolver.LookupNetIP(lookupCtx, family, endpoint.Host)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if lookupCtx.Err() != nil {
			return nil, lookupCtx.Err()
		}
		if err == nil {
			if candidates := resolvedHosts(addresses, family); len(candidates) != 0 {
				return candidates, nil
			}
		}
		if retry == 0 {
			if contextCode(err, "") == CodeTimeout {
				return nil, context.DeadlineExceeded
			}
			return nil, errResolution
		}
		timer := time.NewTimer(time.Second)
		select {
		case <-lookupCtx.Done():
			timer.Stop()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, lookupCtx.Err()
		case <-timer.C:
		}
	}
}

// lookupNative resolves a direct hostname for a retry after the previous
// native socket succeeded. The client-local resolver is a test seam; the
// production path looks up with net.DefaultResolver at call time.
func (c *Client) lookupNative(ctx context.Context, endpoint Endpoint) ([]string, error) {
	resolver := c.nativeResolver
	if resolver == nil {
		resolver = net.DefaultResolver
	}
	addresses, err := resolver.LookupNetIP(ctx, endpoint.addressFamily(), endpoint.Host)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if err != nil {
		return nil, errors.Join(errResolution, err)
	}
	if candidates := resolvedHosts(addresses, endpoint.addressFamily()); len(candidates) != 0 {
		return candidates, nil
	}
	return nil, errResolution
}

func resolvedHosts(addresses []netip.Addr, family string) []string {
	const limit = 16
	var result []string
	seen := make(map[netip.Addr]bool, limit)
	for _, address := range addresses {
		addr := address.Unmap()
		if !validRemoteIP(addr, family) || seen[addr] {
			continue
		}
		seen[addr] = true
		result = append(result, addr.String())
		if len(result) == limit {
			break
		}
	}
	return result
}

func validRemoteIP(addr netip.Addr, family string) bool {
	addr = addr.Unmap()
	return addr.IsValid() && !addr.IsUnspecified() && !addr.IsMulticast() &&
		addr != netip.AddrFrom4([4]byte{255, 255, 255, 255}) &&
		(family != "ip4" || addr.Is4()) && (family != "ip6" || addr.Is6())
}

func (e Endpoint) addressFamily() string {
	switch {
	case strings.HasSuffix(e.Network, "4"), e.LocalAddress.Is4():
		return "ip4"
	case strings.HasSuffix(e.Network, "6"), e.LocalAddress.Is6():
		return "ip6"
	default:
		return "ip"
	}
}

func (e Endpoint) socketDialer(limit int) transport.Dialer {
	var local net.Addr
	ip := net.IP(e.LocalAddress.AsSlice())
	if strings.HasPrefix(e.Network, "udp") {
		local = &net.UDPAddr{IP: ip, Port: int(e.LocalPort), Zone: e.LocalAddress.Zone()}
	} else {
		local = &net.TCPAddr{IP: ip, Port: int(e.LocalPort), Zone: e.LocalAddress.Zone()}
	}
	return (transport.SocketDialer{MaxPacketSize: limit}).WithLocalAddr(local)
}

func (e Endpoint) hasLocalBind() bool { return e.LocalAddress.IsValid() || e.LocalPort != 0 }

type candidateCursor struct {
	host     string
	position int
	// peer is the numeric destination of the last successful dial, used by
	// retry, challenge pinning and candidate rotation.
	peer netip.Addr
	// socketPeer is the actual remote IP of the active transport socket when
	// reported by PeerIP(). It is invalid for opaque custom dialers that do
	// not expose their underlying socket peer, even for literal IP endpoints.
	socketPeer netip.Addr
	repeat     bool
}

// repeatNext retries the same numeric destination on the next dial. It is
// used for server hints that explicitly require retrying the same address.
func (c *candidateCursor) repeatNext() { c.repeat = true }

// nativeTCPDelegated reports whether this endpoint uses the default direct
// TCP dialer with delegated hostname resolution.
func (c *Client) nativeTCPDelegated(endpoint Endpoint) bool {
	if !c.defaultDialer || c.config.Resolver != nil || c.config.ResolveRetry != 0 ||
		endpoint.hasLocalBind() || !strings.HasPrefix(endpoint.Network, "tcp") {
		return false
	}
	_, err := netip.ParseAddr(endpoint.Host)
	return err != nil
}

// attemptCleanupFailure preserves the dial cause for internal classification.
// The raw error never leaves the connection attempt.
type attemptCleanupFailure struct{ error }

func (e attemptCleanupFailure) Unwrap() error { return e.error }

func (c *Client) connectSocket(ctx context.Context, endpoint Endpoint, cursor *candidateCursor) (transport.PacketConn, string, error) {
	dialer := c.config.Dialer
	if endpoint.hasLocalBind() {
		dialer = endpoint.socketDialer(c.config.MaxPacketSize)
	}
	native := c.nativeTCPDelegated(endpoint)
	nativeRetry := native && cursor.peer.IsValid()
	var hosts []string
	var err error
	// A challenge or advance-no retry belongs to the exact previous peer.
	// Never fall through to a different candidate or delegate a new lookup.
	repeat := cursor.repeat
	cursor.repeat = false
	switch {
	case repeat:
		if !cursor.peer.IsValid() {
			return nil, "", errResolution
		}
		hosts = []string{cursor.peer.String()}
	case nativeRetry:
		hosts, err = c.lookupNative(ctx, endpoint)
	default:
		hosts, err = c.resolve(ctx, endpoint)
	}
	if err != nil {
		return nil, "", errors.Join(errResolution, err)
	}
	start := 0
	if nativeRetry {
		if previous := slices.Index(hosts, cursor.peer.String()); previous >= 0 {
			start = (previous + 1) % len(hosts)
		}
	} else if cursor.host != "" {
		if previous := slices.Index(hosts, cursor.host); previous >= 0 {
			start = (previous + 1) % len(hosts)
		} else {
			start = min(cursor.position, len(hosts)-1)
		}
	}
	var lastErr error
	for i := range hosts {
		position := (start + i) % len(hosts)
		host := hosts[position]
		candidate := endpoint
		candidate.Host = host
		dialCtx := ctx
		cancel := func() {}
		if nativeRetry && i < len(hosts)-1 {
			// Give each numeric candidate a bounded share of the remaining
			// deadline so one black-holed address cannot consume it all.
			if deadline, ok := ctx.Deadline(); ok {
				if remaining := time.Until(deadline); remaining > 0 {
					dialCtx, cancel = context.WithTimeout(ctx, remaining/time.Duration(len(hosts)-i))
				}
			}
		}
		conn, err := dialer.DialPacket(dialCtx, candidate.Network, candidate.address())
		cancel()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err == nil && conn != nil {
			tlsNetwork := endpoint.Network
			var socketPeer netip.Addr
			if peer, ok := conn.(interface{ PeerIP() netip.Addr }); ok {
				if p := peer.PeerIP().Unmap(); p.IsValid() && !p.Is4In6() && !p.IsUnspecified() {
					socketPeer = p
				}
			}
			addr, _ := netip.ParseAddr(host)
			if !addr.IsValid() {
				addr = socketPeer
			}
			if addr.Unmap().Is6() && (tlsNetwork == "tcp" || tlsNetwork == "udp") {
				tlsNetwork += "6"
			}
			if native {
				cursor.peer, cursor.socketPeer, cursor.host, cursor.position = addr, socketPeer, "", 0
			} else {
				*cursor = candidateCursor{host: host, position: position, peer: addr, socketPeer: socketPeer}
			}
			return conn, tlsNetwork, nil
		}
		if conn != nil && failedCleanup(conn.Close()) {
			return nil, "", attemptCleanupFailure{err}
		}
		if err == nil || errors.Is(err, transport.ErrInvalidPacketLimit) ||
			errors.Is(err, transport.ErrUnsupportedNetwork) || errors.Is(err, transport.ErrInvalidConnection) ||
			errors.Is(err, transport.ErrPeerCertificate) || errors.Is(err, transport.ErrProxyAuthentication) ||
			errors.Is(err, transport.ErrProxyTarget) {
			if err == nil {
				err = transport.ErrInvalidConnection
			}
			return nil, "", err
		}
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		lastErr = err
	}
	if ctx.Err() != nil {
		return nil, "", ctx.Err()
	}
	return nil, "", lastErr
}
