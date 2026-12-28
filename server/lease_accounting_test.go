package server

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func TestSessionDualStackAccountingAcrossLeaseReuse(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.ClientIP = netip.Addr{}
	cfg.GatewayIPv6 = netip.MustParsePrefix("fd00:49::1/64")
	cfg.MaxSessions, cfg.DuplicatePolicy = 3, DuplicateAllow
	cfg.RekeyInterval = -1
	cfg.AuthMode = CertificateAndPassword
	cfg.Authenticate = func(_ context.Context, req AuthRequest) (string, error) {
		return "acct:" + req.Username, nil
	}
	finals := make(chan SessionSnapshot, 8)
	cfg.OnSessionClosed = func(s SessionSnapshot) { finals <- s }
	srv, port, device, app := startTestServer(t, "udp", cfg)
	rekeys := make(chan uint64, 4)
	srv.rekeyDone = func(id uint64, _ uint8) { rekeys <- id }
	running := startAuthTestServer(t, srv, device)

	// Keep each expected snapshot independent of the observed counters. The
	// complete record must match after each exchange and at final delivery.
	type peer struct {
		*rawClient
		want SessionSnapshot
	}
	connect := func(user string) *peer {
		t.Helper()
		c := dialRawClient(t, "udp", port, pki)
		t.Cleanup(c.close)
		c.sendKeyMethodAndPushWithCredentials(t, "udp", user, "pw")
		s := sessionSnapshotByPeer(t, srv, c.peerID)
		s = waitSessionSnapshot(t, srv, s.ID, "active lease", func(s SessionSnapshot) bool { return s.Online })
		want := SessionSnapshot{
			ID: s.ID, UserID: "acct:" + user, PeerID: c.peerID, Network: "udp",
			Online: true, ConnectedAt: s.ConnectedAt,
			IPv4: netip.MustParseAddr(c.clientIP), IPv6: netip.MustParseAddr(c.clientIPv6),
		}
		if s.ID == 0 || s.ConnectedAt.IsZero() || s != want {
			t.Fatalf("new lease: got=%+v want=%+v", s, want)
		}
		return &peer{c, want}
	}
	check := func(peers ...*peer) {
		t.Helper()
		for _, p := range peers {
			if got := sessionSnapshotByID(t, srv, p.want.ID); got != p.want {
				t.Fatalf("session accounting: got=%+v want=%+v", got, p.want)
			}
		}
	}
	exchange := func(p *peer, label string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		for _, pair := range [][2][]byte{
			{ipv4Packet(p.clientIP, p.gatewayIP, []byte(label)), ipv4Packet(p.gatewayIP, p.clientIP, []byte("reply:"+label))},
			{ipv6Packet(p.clientIPv6, p.gatewayIPv6, []byte(label)), ipv6Packet(p.gatewayIPv6, p.clientIPv6, []byte("reply:"+label))},
		} {
			up, down := pair[0], pair[1]
			p.sendPacket(t, up)
			buf := make([]byte, 2048)
			if n, err := app.ReadPacket(ctx, buf); err != nil || !bytes.Equal(buf[:n], up) {
				t.Fatalf("%s: unexpected tunnel packet, n=%d err=%v", label, n, err)
			}
			if err := app.WritePacket(ctx, down); err != nil {
				t.Fatal(err)
			}
			select {
			case frame := <-p.mux.Data():
				got, err := p.channel.Open(frame, time.Now())
				if err != nil || !bytes.Equal(got, down) {
					t.Fatalf("%s: unexpected downlink, n=%d err=%v", label, len(got), err)
				}
			case <-ctx.Done():
				t.Fatalf("%s: missing downlink", label)
			}
			p.want.RXPackets++
			p.want.RXBytes += uint64(len(up))
			p.want.TXPackets++
			p.want.TXBytes += uint64(len(down))
		}
		waitSessionSnapshot(t, srv, p.want.ID, label, func(s SessionSnapshot) bool {
			return s.RXPackets >= p.want.RXPackets && s.TXPackets >= p.want.TXPackets &&
				s.RXBytes >= p.want.RXBytes && s.TXBytes >= p.want.TXBytes
		})
		check(p)
	}
	disconnect := func(p *peer) {
		t.Helper()
		if !srv.DisconnectSession(p.want.ID) || srv.DisconnectSession(p.want.ID) {
			t.Fatal("expected exactly one accepted disconnect")
		}
		select {
		case final := <-finals:
			want := p.want
			want.Online, want.EndedAt, want.TerminalReason = false, final.EndedAt, "disconnected"
			if final.EndedAt.IsZero() || final != want {
				t.Fatalf("final accounting: got=%+v want=%+v", final, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("missing final snapshot")
		}
		waitForTestCondition(t, 3*time.Second, "lease release", func() bool {
			for _, s := range srv.Sessions() {
				if s.ID == p.want.ID {
					return false
				}
			}
			return true
		})
	}

	a, sibling, bob := connect("alice"), connect("alice"), connect("bob")
	if _, err := srv.pool.Allocate(); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("fourth dual-stack lease: %v", err)
	}
	if _, err := srv.peerIDs.Allocate(); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("fourth peer ID: %v", err)
	}
	// Source ownership is per session even when the user identities match.
	for _, other := range []*peer{sibling, bob} {
		a.sendPacket(t, ipv4Packet(other.clientIP, a.gatewayIP, []byte("unowned")))
		a.sendPacket(t, ipv6Packet(other.clientIPv6, a.gatewayIPv6, []byte("unowned")))
		a.want.SourceOwnershipDrops += 2
	}
	exchange(a, "before-rekey")
	check(sibling, bob)
	// Save a never-delivered packet from key zero. The next lease owner
	// will use the same peer ID, source address and key ID.
	stale, err := a.channel.Seal(ipv6Packet(a.clientIPv6, a.gatewayIPv6, []byte("old-lease")))
	if err != nil {
		t.Fatal(err)
	}
	stream, conn, reader := a.startRekey(t, "udp")
	t.Cleanup(stream.Close)
	writeRawKeyMethodRequest(t, conn, "udp", "alice", "pw")
	readRawKeyMethodReply(t, reader)
	select {
	case id := <-rekeys:
		if id != a.want.ID {
			t.Fatalf("unexpected rekey for session %d", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing rekey promotion")
	}
	if err := a.channel.Promote(1, a.nextGenerationKeys(t, conn), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	a.want.Rekeys++
	check(a, sibling, bob)
	exchange(a, "after-rekey")
	disconnect(a)
	check(sibling, bob)

	for _, missed := range [][]byte{
		ipv4Packet(a.gatewayIP, a.clientIP, []byte("released")),
		ipv6Packet(a.gatewayIPv6, a.clientIPv6, []byte("released")),
	} {
		if err := app.WritePacket(t.Context(), missed); err != nil {
			t.Fatal(err)
		}
	}
	waitForTestCondition(t, 3*time.Second, "two unassigned destinations", func() bool {
		return srv.Stats().RouteMissDrops == 2
	})
	exchange(sibling, "sibling-after-cutoff")
	exchange(bob, "bob-after-cutoff")
	next := connect("carol")
	if next.want.ID == a.want.ID || next.peerID != a.peerID ||
		next.want.IPv4 != a.want.IPv4 || next.want.IPv6 != a.want.IPv6 || srv.DisconnectSession(a.want.ID) {
		t.Fatalf("reuse: previous=%+v current=%+v", a.want, next.want)
	}
	if err := next.raw.WritePacket(t.Context(), stale); err != nil {
		t.Fatal(err)
	}
	next.want.AuthenticationDrops++
	exchange(next, "fresh-owner")
	check(sibling, bob)
	disconnect(next)
	disconnect(sibling)
	exchange(bob, "bob-alone")
	disconnect(bob)
	running.stop(t, context.Canceled)
	if !serverSessionStateEmpty(srv) || len(finals) != 0 || srv.Stats() != (ServerStats{RouteMissDrops: 2}) {
		t.Fatalf("cleanup: sessions=%+v extra finals=%d stats=%+v", srv.Sessions(), len(finals), srv.Stats())
	}
}
