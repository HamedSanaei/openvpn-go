package server

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
)

const maxUDPFloatCandidateAge = time.Second

// udpFloatCandidate carries one unbound DATA_V2 packet and its detached UDP
// source endpoint to the existing inbound session worker. It is allocated at
// most one queued slot per Float-enabled session plus one in-flight candidate
// in the session's readNetwork worker.
type udpFloatCandidate struct {
	packet     []byte
	remote     net.Addr
	remoteKey  string
	receivedAt time.Time
}

// isUDPFloatPacket identifies DATA_V2-framed unbound datagrams when Float is
// enabled. Malformed DATA_V2 candidates are handled and rejected by the Float
// path instead of entering initial handshake admission.
func isUDPFloatPacket(packet []byte) bool {
	header, err := wire.ParseHeader(packet)
	return err == nil && header.Opcode == wire.DataV2
}

// validateUDPFloatRemote requires a detached numeric *net.UDPAddr with a valid
// port and unicast address. IPv6 zone text is preserved. DNS names and custom
// non-UDP net.Addr implementations are not resolved or accepted for migration.
func validateUDPFloatRemote(remote net.Addr) (*net.UDPAddr, bool) {
	udp, ok := remote.(*net.UDPAddr)
	if !ok || udp == nil || udp.Port <= 0 || udp.Port > 65535 || len(udp.IP) == 0 {
		return nil, false
	}
	addr, ok := netip.AddrFromSlice(udp.IP)
	if !ok {
		return nil, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return nil, false
	}
	if addr.Is4() {
		if udp.Zone != "" {
			return nil, false
		}
		if addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
			return nil, false
		}
	}
	return &net.UDPAddr{
		IP:   append(net.IP(nil), addr.AsSlice()...),
		Port: udp.Port,
		Zone: udp.Zone,
	}, true
}

// handleUDPFloatCandidate applies cheap eligibility and bounded admission
// checks in the UDP read path, charges the server-wide float verification
// bucket once, and nonblockingly hands a detached candidate to the selected
// session's existing inbound worker. It performs no authentication, tunnel
// I/O, callback, session-registry scan or goroutine creation.
func (s *Server) handleUDPFloatCandidate(packet []byte, remote net.Addr) {
	peerID, _, _, ok := data.ParseDataV2Header(packet)
	if !ok {
		s.udpFloatDrops.Add(1)
		return
	}
	s.sessionsMu.RLock()
	session := s.byPeerID[peerID]
	if session == nil || s.sessions[session.id] != session || session.state != sessionActive ||
		session.ctx == nil || contextCancellationCause(session.ctx) != nil ||
		!session.udp || session.channel == nil || session.floatCandidates == nil ||
		len(session.floatCandidates) >= cap(session.floatCandidates) {
		s.sessionsMu.RUnlock()
		s.udpFloatDrops.Add(1)
		return
	}
	peer, ok := session.raw.(*udpPeer)
	if !ok || peer == nil || peer.dispatcher == nil {
		s.sessionsMu.RUnlock()
		s.udpFloatDrops.Add(1)
		return
	}
	s.sessionsMu.RUnlock()

	target, ok := validateUDPFloatRemote(remote)
	if !ok {
		s.udpFloatDrops.Add(1)
		return
	}
	targetKey := addrKey(target)
	s.sessionsMu.RLock()
	if session.ctx == nil || contextCancellationCause(session.ctx) != nil ||
		s.sessions[session.id] != session || s.byPeerID[peerID] != session ||
		session.state != sessionActive || !session.udp || session.channel == nil ||
		session.floatCandidates == nil || len(session.floatCandidates) >= cap(session.floatCandidates) ||
		session.raw != peer || !peer.dispatcher.floatEndpointAvailableKey(peer, targetKey) {
		s.sessionsMu.RUnlock()
		s.udpFloatDrops.Add(1)
		return
	}
	s.sessionsMu.RUnlock()

	now := time.Now()
	if !s.admission.allowUDPFloat(now) {
		s.udpFloatDrops.Add(1)
		return
	}
	candidate := udpFloatCandidate{
		packet:     bytes.Clone(packet),
		remote:     target,
		remoteKey:  targetKey,
		receivedAt: now,
	}
	// Recheck the selected lifecycle record and endpoint ownership while
	// holding sessionsMu -> dispatcher.mu, then enqueue nonblockingly. This
	// prevents a stale unbound selection from enqueueing after an endpoint
	// became owned or after the session started closing. The previously
	// selected session pointer is never replaced by a Peer-ID reuse lookup.
	s.sessionsMu.RLock()
	if session.ctx == nil || contextCancellationCause(session.ctx) != nil ||
		s.sessions[session.id] != session || s.byPeerID[peerID] != session ||
		session.state != sessionActive || session.channel == nil ||
		session.floatCandidates == nil || session.raw != peer ||
		!peer.dispatcher.tryEnqueueFloatCandidateLocked(session, peer, targetKey, candidate) {
		s.sessionsMu.RUnlock()
		clear(candidate.packet)
		s.udpFloatDrops.Add(1)
		return
	}
	s.sessionsMu.RUnlock()
}

// udpFloatTarget performs cheap pre-authentication ownership and collision
// checks. The caller holds dataPlane.mu; lock order is
// dataPlane.mu -> Server.sessionsMu -> udpDispatcher.mu.
func (s *Server) udpFloatTarget(session *serverSession, key string) (*udpPeer, bool) {
	s.sessionsMu.RLock()
	defer s.sessionsMu.RUnlock()
	if s.sessions[session.id] != session || s.byPeerID[session.peerID] != session ||
		session.state != sessionActive || session.ctx == nil ||
		contextCancellationCause(session.ctx) != nil || !session.udp || session.channel == nil {
		return nil, false
	}
	peer, ok := session.raw.(*udpPeer)
	if !ok || peer == nil || peer.dispatcher == nil || !peer.dispatcher.floatEndpointAllowedKey(peer, key) {
		return nil, false
	}
	return peer, true
}

// commitUDPFloatTarget rechecks exact lifecycle ownership, cancellation and
// endpoint collision under existing locks and atomically moves the same peer's
// dispatcher mapping. The caller holds dataPlane.mu; sessionsMu is held across
// the dispatcher commit to preserve the documented lock order.
func (s *Server) commitUDPFloatTarget(session *serverSession, peer *udpPeer, remote net.Addr) (bool, bool) {
	target, ok := validateUDPFloatRemote(remote)
	if !ok {
		return false, false
	}
	return s.commitUDPFloatTargetKey(session, peer, target, addrKey(target))
}

func (s *Server) commitUDPFloatTargetKey(session *serverSession, peer *udpPeer, remote net.Addr, key string) (bool, bool) {
	s.sessionsMu.RLock()
	defer s.sessionsMu.RUnlock()
	if s.sessions[session.id] != session || s.byPeerID[session.peerID] != session ||
		session.state != sessionActive || session.ctx == nil ||
		contextCancellationCause(session.ctx) != nil || session.raw != peer ||
		peer == nil || peer.dispatcher == nil {
		return false, false
	}
	return peer.dispatcher.migratePeerKey(peer, remote, key, session.ctx)
}

// processUDPFloatCandidateLocked authenticates and validates one queued
// candidate while holding dataPlane.mu, then commits endpoint ownership before
// returning the already-opened plaintext for the single existing finishInbound
// path. It never mutates session-local drop counters and rejects before
// authentication when session, collision, age or strict current-generation
// freshness checks fail. The caller clears candidate.packet after this returns.
func (d *dataPlane) processUDPFloatCandidateLocked(ctx context.Context, session *serverSession, candidate udpFloatCandidate) (inboundOpenResult, bool) {
	drop := func() (inboundOpenResult, bool) {
		d.server.udpFloatDrops.Add(1)
		return inboundOpenResult{}, false
	}
	if ctx.Err() != nil || candidate.packet == nil || candidate.remote == nil || candidate.receivedAt.IsZero() {
		return drop()
	}
	now := time.Now()
	if now.Sub(candidate.receivedAt) >= maxUDPFloatCandidateAge {
		return drop()
	}
	remote, key := candidate.remote, candidate.remoteKey
	if key == "" {
		target, ok := validateUDPFloatRemote(remote)
		if !ok {
			return drop()
		}
		remote, key = target, addrKey(target)
	}
	peer, ok := d.server.udpFloatTarget(session, key)
	if !ok {
		return drop()
	}
	peerID, keyID, packetID, ok := data.ParseDataV2Header(candidate.packet)
	if !ok || peerID != session.peerID {
		return drop()
	}
	usage := d.channel.KeyUsage()
	if keyID != d.channel.KeyID() || packetID == 0 || packetID <= usage.Received || packetID > usage.Limit {
		return drop()
	}

	d.server.udpFloatChecks.Add(1)
	plain, epoch, err := d.channel.OpenOwned(candidate.packet, now)
	if err != nil || epoch != usage.Epoch {
		return drop()
	}
	// An authenticated open consumes key usage even if payload validation
	// or endpoint commitment subsequently rejects this migration.
	if d.channel.RekeyDue() {
		session.requestRekey()
	}
	keepalive := data.IsKeepalive(plain)
	if !keepalive && classifyServerInbound(plain, d.mtu, d.lease) != inboundValid {
		return drop()
	}
	changed, committed := d.server.commitUDPFloatTargetKey(session, peer, remote, key)
	if !committed {
		return drop()
	}
	if changed {
		d.server.udpFloatMigrations.Add(1)
	}
	d.lastRecv = now
	if keepalive {
		return inboundOpenResult{keepalive: true}, true
	}
	return inboundOpenResult{plain: plain, deliver: true}, true
}

func drainUDPFloatCandidates(ch <-chan udpFloatCandidate) int {
	dropped := 0
	for {
		select {
		case candidate := <-ch:
			if candidate.packet != nil {
				clear(candidate.packet)
			}
			dropped++
		default:
			return dropped
		}
	}
}
