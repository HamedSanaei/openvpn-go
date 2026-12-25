package server

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"

	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	defaultMaxSessions = 64
	maxServerSessions  = 4096
	maxPeerID          = 0xfffffe
	// maxServerTunnelMTU is the largest inner IP MTU whose sealed DATA_V2 frame
	// fits within the fixed transport packet budget.
	maxServerTunnelMTU = transport.DefaultPacketSize - data.Overhead
)

// ErrPoolExhausted reports that no unique tunnel address or peer ID is
// available for a new authenticated session.
var ErrPoolExhausted = errors.New("OpenVPN server address pool exhausted")

// addressLease represents the unique tunnel addresses allocated to one
// authenticated session. Pool ownership stays independent of wire encoding.
type addressLease struct {
	IPv4        netip.Prefix
	IPv4Peer    netip.Addr
	GatewayIPv4 netip.Addr
	IPv6        netip.Prefix
	IPv6Peer    netip.Addr
	GatewayIPv6 netip.Addr
	Topology    tunnel.Topology
}

func (l addressLease) tunnelConfig(mtu uint16) tunnel.Configuration {
	return tunnel.Configuration{
		IPv4:        l.IPv4,
		IPv4Peer:    l.IPv4Peer,
		GatewayIPv4: l.GatewayIPv4,
		IPv6:        l.IPv6,
		IPv6Peer:    l.IPv6Peer,
		GatewayIPv6: l.GatewayIPv6,
		Topology:    l.Topology,
		MTU:         mtu,
	}
}

type addressPool struct {
	mu       sync.Mutex
	topology tunnel.Topology
	v4       *ipv4Pool
	v6       *ipv6Pool
	capacity int
}

type ipv4Pool struct {
	topology tunnel.Topology
	gateway  netip.Addr
	network  uint32
	bits     int
	fixed    netip.Addr
	fixedSet bool
	total    uint64 // total usable client slots in the configured prefix
	limit    int    // hard in-memory cap on concurrent allocations
	cursor   uint64
	active   map[netip.Addr]struct{}
	free     []netip.Addr
}

type ipv6Pool struct {
	gateway  netip.Addr
	baseHi   uint64
	baseLo   uint64
	bits     int
	fixed    netip.Addr
	fixedSet bool
	total    uint64 // capped usable host slots (excluding all-zero and gateway)
	limit    int
	cursor   uint64
	active   map[netip.Addr]struct{}
	free     []netip.Addr
}

func newAddressPool(cfg Config, maxSessions int) (*addressPool, int, error) {
	topology := cfg.Topology
	if topology == "" {
		topology = tunnel.TopologySubnet
	}
	switch topology {
	case tunnel.TopologySubnet, tunnel.TopologyNet30, tunnel.TopologyP2P:
	default:
		return nil, 0, ErrConfig
	}
	hasV4 := cfg.Gateway.IsValid()
	hasV6 := cfg.GatewayIPv6.IsValid()
	if !hasV4 && !hasV6 {
		return nil, 0, ErrConfig
	}
	if !hasV4 && (cfg.ClientIP.IsValid() || topology != tunnel.TopologySubnet) {
		return nil, 0, ErrConfig
	}
	if !hasV6 && cfg.ClientIPv6.IsValid() {
		return nil, 0, ErrConfig
	}
	if cfg.TunnelMTU != 0 && (cfg.TunnelMTU < 68 || cfg.TunnelMTU > maxServerTunnelMTU) {
		return nil, 0, ErrConfig
	}
	if hasV6 && cfg.TunnelMTU != 0 && cfg.TunnelMTU < 1280 {
		return nil, 0, ErrConfig
	}
	if maxSessions < 0 || maxSessions > maxServerSessions {
		return nil, 0, ErrConfig
	}

	var v4 *ipv4Pool
	var v6 *ipv6Pool
	capacity := maxServerSessions
	if hasV4 {
		var err error
		v4, err = newIPv4Pool(cfg.Gateway, cfg.ClientIP, topology)
		if err != nil {
			return nil, 0, err
		}
		capacity = min(capacity, int(min(v4.total, uint64(maxServerSessions))))
	}
	if hasV6 {
		var err error
		v6, err = newIPv6Pool(cfg.GatewayIPv6, cfg.ClientIPv6)
		if err != nil {
			return nil, 0, err
		}
		capacity = min(capacity, int(min(v6.total, uint64(maxServerSessions))))
	}
	if capacity < 1 {
		return nil, 0, ErrConfig
	}

	// Reject explicit MaxSessions exceeding the allocatable pool capacity so
	// admission, peer IDs and pool slots always share one effective bound.
	if maxSessions > capacity {
		return nil, 0, ErrConfig
	}
	poolCap := maxSessions
	if poolCap == 0 {
		poolCap = min(capacity, defaultMaxSessions)
	}
	if v4 != nil {
		v4.limit = poolCap
		v4.active = make(map[netip.Addr]struct{}, min(poolCap, 16))
	}
	if v6 != nil {
		v6.limit = poolCap
		v6.active = make(map[netip.Addr]struct{}, min(poolCap, 16))
	}
	return &addressPool{
		topology: topology,
		v4:       v4,
		v6:       v6,
		capacity: poolCap,
	}, poolCap, nil
}

func validVPNAddr(addr netip.Addr, ipv4 bool) bool {
	return addr.IsValid() && addr.Is4() == ipv4 && !addr.Is4In6() && addr.Zone() == "" &&
		(addr.IsGlobalUnicast() || addr.IsLinkLocalUnicast())
}

func newIPv4Pool(prefix netip.Prefix, fixed netip.Addr, topology tunnel.Topology) (*ipv4Pool, error) {
	if !prefix.IsValid() || !validVPNAddr(prefix.Addr(), true) {
		return nil, ErrConfig
	}
	bits := prefix.Bits()
	if bits < 1 || bits > 30 {
		return nil, ErrConfig
	}
	gateway := prefix.Addr()
	if !usableHost(gateway, bits) {
		return nil, ErrConfig
	}
	masked := prefix.Masked()
	netBytes := masked.Addr().As4()
	network := binary.BigEndian.Uint32(netBytes[:])

	if fixed.IsValid() {
		if !validVPNAddr(fixed, true) || fixed == gateway || !masked.Contains(fixed) || !usableHost(fixed, bits) {
			return nil, ErrConfig
		}
		if topology == tunnel.TopologyNet30 {
			// In net30, a fixed client address must share the same /30 block
			// with its peer gateway address and both must be usable hosts.
			fixedPrefix := netip.PrefixFrom(fixed, 30)
			if !fixedPrefix.Contains(gateway) || !usableHost(fixed, 30) || !usableHost(gateway, 30) {
				return nil, ErrConfig
			}
		}
		return &ipv4Pool{
			topology: topology,
			gateway:  gateway,
			network:  network,
			bits:     bits,
			fixed:    fixed,
			fixedSet: true,
			total:    1,
		}, nil
	}

	if topology == tunnel.TopologyNet30 {
		if bits > 29 {
			return nil, ErrConfig
		}
		blocks := uint64(1) << (30 - bits)
		if blocks < 2 {
			return nil, ErrConfig
		}
		// One /30 block contains Gateway and is reserved for the server.
		return &ipv4Pool{
			topology: topology,
			gateway:  gateway,
			network:  network,
			bits:     bits,
			total:    blocks - 1,
		}, nil
	}

	// Subnet and P2P reserve network, broadcast and Gateway.
	total := (uint64(1) << (32 - bits)) - 3
	if total < 1 {
		return nil, ErrConfig
	}
	return &ipv4Pool{
		topology: topology,
		gateway:  gateway,
		network:  network,
		bits:     bits,
		total:    total,
	}, nil
}

func newIPv6Pool(prefix netip.Prefix, fixed netip.Addr) (*ipv6Pool, error) {
	if !prefix.IsValid() || !validVPNAddr(prefix.Addr(), false) {
		return nil, ErrConfig
	}
	bits := prefix.Bits()
	if bits < 1 || bits > 126 {
		return nil, ErrConfig
	}
	gateway := prefix.Addr()
	masked := prefix.Masked()
	// Reserve the subnet-router anycast (all-zero host bits) address.
	if gateway == masked.Addr() {
		return nil, ErrConfig
	}
	raw := masked.Addr().As16()
	baseHi := binary.BigEndian.Uint64(raw[:8])
	baseLo := binary.BigEndian.Uint64(raw[8:])

	if fixed.IsValid() {
		if !validVPNAddr(fixed, false) || fixed == gateway || fixed == masked.Addr() || !masked.Contains(fixed) {
			return nil, ErrConfig
		}
		return &ipv6Pool{
			gateway:  gateway,
			baseHi:   baseHi,
			baseLo:   baseLo,
			bits:     bits,
			fixed:    fixed,
			fixedSet: true,
			total:    1,
		}, nil
	}

	hostBits := 128 - bits
	var total uint64
	if hostBits >= 64 {
		total = maxServerSessions
	} else {
		// Exclude all-zero subnet-router anycast and Gateway.
		space := uint64(1) << hostBits
		if space < 3 {
			return nil, ErrConfig
		}
		total = space - 2
	}
	return &ipv6Pool{
		gateway: gateway,
		baseHi:  baseHi,
		baseLo:  baseLo,
		bits:    bits,
		total:   total,
	}, nil
}

func (p *addressPool) Capacity() int { return p.capacity }

func (p *addressPool) InUse() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.v4 != nil {
		return len(p.v4.active)
	}
	if p.v6 != nil {
		return len(p.v6.active)
	}
	return 0
}

func (p *addressPool) Allocate() (addressLease, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	lease := addressLease{Topology: p.topology}
	if p.v4 != nil {
		prefix, peer, gw, err := p.v4.allocateLocked()
		if err != nil {
			return addressLease{}, err
		}
		lease.IPv4 = prefix
		lease.IPv4Peer = peer
		lease.GatewayIPv4 = gw
	}
	if p.v6 != nil {
		prefix, peer, gw, err := p.v6.allocateLocked()
		if err != nil {
			if p.v4 != nil {
				p.v4.releaseLocked(lease.IPv4.Addr())
			}
			return addressLease{}, err
		}
		lease.IPv6 = prefix
		lease.IPv6Peer = peer
		lease.GatewayIPv6 = gw
	}
	return lease, nil
}

func (p *addressPool) Release(lease addressLease) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.v4 != nil && lease.IPv4.IsValid() {
		p.v4.releaseLocked(lease.IPv4.Addr())
	}
	if p.v6 != nil && lease.IPv6.IsValid() {
		p.v6.releaseLocked(lease.IPv6.Addr())
	}
}

func (p *ipv4Pool) allocateLocked() (netip.Prefix, netip.Addr, netip.Addr, error) {
	if len(p.active) >= p.limit {
		return netip.Prefix{}, netip.Addr{}, netip.Addr{}, ErrPoolExhausted
	}
	if n := len(p.free); n > 0 {
		addr := p.free[n-1]
		p.free = p.free[:n-1]
		p.active[addr] = struct{}{}
		return p.formatLease(addr)
	}
	if p.fixedSet {
		if _, used := p.active[p.fixed]; used {
			return netip.Prefix{}, netip.Addr{}, netip.Addr{}, ErrPoolExhausted
		}
		p.active[p.fixed] = struct{}{}
		return p.formatLease(p.fixed)
	}
	if p.topology == tunnel.TopologyNet30 {
		blocks := uint64(1) << (30 - p.bits)
		gwRaw := p.gateway.As4()
		gwBlock := (binary.BigEndian.Uint32(gwRaw[:]) - p.network) >> 2
		maxSteps := min(blocks, uint64(p.limit)+4)
		for range maxSteps {
			idx := p.cursor % blocks
			p.cursor++
			if uint32(idx) == gwBlock {
				continue
			}
			base := p.network + uint32(idx<<2)
			peerIP := addrFromUint32(base + 1)
			clientIP := addrFromUint32(base + 2)
			if !validVPNAddr(peerIP, true) || !validVPNAddr(clientIP, true) {
				continue
			}
			if _, used := p.active[clientIP]; used {
				continue
			}
			p.active[clientIP] = struct{}{}
			return p.formatLease(clientIP)
		}
		return netip.Prefix{}, netip.Addr{}, netip.Addr{}, ErrPoolExhausted
	}

	hostCount := (uint64(1) << (32 - p.bits)) - 2 // host offsets 1..hostCount
	maxSteps := min(hostCount, uint64(p.limit)+4)
	for range maxSteps {
		offset := (p.cursor % hostCount) + 1
		p.cursor++
		candidate := addrFromUint32(p.network + uint32(offset))
		if candidate == p.gateway || !validVPNAddr(candidate, true) {
			continue
		}
		if _, used := p.active[candidate]; used {
			continue
		}
		p.active[candidate] = struct{}{}
		return p.formatLease(candidate)
	}
	return netip.Prefix{}, netip.Addr{}, netip.Addr{}, ErrPoolExhausted
}

func (p *ipv4Pool) formatLease(client netip.Addr) (netip.Prefix, netip.Addr, netip.Addr, error) {
	switch p.topology {
	case tunnel.TopologySubnet:
		return netip.PrefixFrom(client, p.bits), netip.Addr{}, p.gateway, nil
	case tunnel.TopologyNet30:
		if p.fixedSet {
			return netip.PrefixFrom(client, 30), p.gateway, p.gateway, nil
		}
		raw := client.As4()
		base := binary.BigEndian.Uint32(raw[:]) &^ 3
		peer := addrFromUint32(base + 1)
		return netip.PrefixFrom(client, 30), peer, peer, nil
	case tunnel.TopologyP2P:
		return netip.PrefixFrom(client, 32), p.gateway, p.gateway, nil
	default:
		return netip.Prefix{}, netip.Addr{}, netip.Addr{}, ErrConfig
	}
}

func (p *ipv4Pool) releaseLocked(addr netip.Addr) {
	if _, ok := p.active[addr]; !ok {
		return
	}
	delete(p.active, addr)
	if len(p.free) < p.limit {
		p.free = append(p.free, addr)
	}
}

func (p *ipv6Pool) allocateLocked() (netip.Prefix, netip.Addr, netip.Addr, error) {
	if len(p.active) >= p.limit {
		return netip.Prefix{}, netip.Addr{}, netip.Addr{}, ErrPoolExhausted
	}
	if n := len(p.free); n > 0 {
		addr := p.free[n-1]
		p.free = p.free[:n-1]
		p.active[addr] = struct{}{}
		return netip.PrefixFrom(addr, p.bits), p.gateway, p.gateway, nil
	}
	if p.fixedSet {
		if _, used := p.active[p.fixed]; used {
			return netip.Prefix{}, netip.Addr{}, netip.Addr{}, ErrPoolExhausted
		}
		p.active[p.fixed] = struct{}{}
		return netip.PrefixFrom(p.fixed, p.bits), p.gateway, p.gateway, nil
	}

	hostBits := 128 - p.bits
	var hostSpan uint64
	if hostBits >= 64 {
		hostSpan = ^uint64(0)
	} else {
		hostSpan = (uint64(1) << hostBits) - 1 // offsets 1..hostSpan
	}
	maxSteps := min(hostSpan, uint64(p.limit)+4)
	for range maxSteps {
		offset := (p.cursor % hostSpan) + 1
		p.cursor++
		candidate := ipv6WithOffset(p.baseHi, p.baseLo, offset)
		if candidate == p.gateway || !validVPNAddr(candidate, false) {
			continue
		}
		if _, used := p.active[candidate]; used {
			continue
		}
		p.active[candidate] = struct{}{}
		return netip.PrefixFrom(candidate, p.bits), p.gateway, p.gateway, nil
	}
	return netip.Prefix{}, netip.Addr{}, netip.Addr{}, ErrPoolExhausted
}

func (p *ipv6Pool) releaseLocked(addr netip.Addr) {
	if _, ok := p.active[addr]; !ok {
		return
	}
	delete(p.active, addr)
	if len(p.free) < p.limit {
		p.free = append(p.free, addr)
	}
}

func addrFromUint32(v uint32) netip.Addr {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], v)
	return netip.AddrFrom4(raw)
}

func ipv6WithOffset(baseHi, baseLo, offset uint64) netip.Addr {
	lo := baseLo + offset
	hi := baseHi
	if lo < baseLo {
		hi++
	}
	var raw [16]byte
	binary.BigEndian.PutUint64(raw[:8], hi)
	binary.BigEndian.PutUint64(raw[8:], lo)
	return netip.AddrFrom16(raw)
}

// peerIDPool allocates unique 24-bit OpenVPN peer IDs with strictly bounded
// in-memory state.
type peerIDPool struct {
	mu     sync.Mutex
	limit  int
	next   uint32
	active map[uint32]struct{}
	free   []uint32
}

func newPeerIDPool(limit int) *peerIDPool {
	return &peerIDPool{
		limit:  limit,
		active: make(map[uint32]struct{}, min(limit, 16)),
	}
}

func (p *peerIDPool) Allocate() (uint32, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.active) >= p.limit {
		return 0, ErrPoolExhausted
	}
	if n := len(p.free); n > 0 {
		id := p.free[n-1]
		p.free = p.free[:n-1]
		p.active[id] = struct{}{}
		return id, nil
	}
	for range p.limit + 2 {
		id := p.next
		p.next++
		if p.next > maxPeerID {
			p.next = 0
		}
		if _, used := p.active[id]; !used {
			p.active[id] = struct{}{}
			return id, nil
		}
	}
	return 0, ErrPoolExhausted
}

func (p *peerIDPool) Release(id uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.active[id]; !ok {
		return
	}
	delete(p.active, id)
	if len(p.free) < p.limit {
		p.free = append(p.free, id)
	}
}

func (p *peerIDPool) InUse() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.active)
}
