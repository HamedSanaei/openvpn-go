package server

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
)

// Drop one response to the stateless challenge. Capture the first continuation
// actually delivered to the dispatcher for a second-endpoint binding check.
type cookieLossSocket struct {
	*multiplexPacketConn
	drop, continuation wire.Opcode
	dropped            atomic.Bool
	delivered          chan []byte
}

func (s *cookieLossSocket) ReadFrom(buf []byte) (int, net.Addr, error) {
	for {
		n, remote, err := s.multiplexPacketConn.ReadFrom(buf)
		if err != nil {
			return n, remote, err
		}
		h, _ := wire.ParseHeader(buf[:n])
		if h.Opcode == s.drop && s.dropped.CompareAndSwap(false, true) {
			continue
		}
		if h.Opcode == s.continuation {
			select {
			case s.delivered <- bytes.Clone(buf[:n]):
			default:
			}
		}
		return n, remote, nil
	}
}

func TestUDPCookieContinuationAfterLoss(t *testing.T) {
	pki := testPKI(t)
	serverKey, clientKey, err := control.GenerateTLSCryptV2Keys(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name               string
		drop, continuation wire.Opcode
	}{
		{"first_control_after_lost_ack", wire.ACK, wire.Control},
		{"wrapped_key_resend", wire.WrappedKey, wire.WrappedKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			socket := &cookieLossSocket{
				multiplexPacketConn: newMultiplexPacketConn(udp),
				drop:                tc.drop, continuation: tc.continuation, delivered: make(chan []byte, 1),
			}
			t.Cleanup(func() { _ = socket.Close() })
			cfg := testServerConfig(t, pki)
			cfg.CookiePolicy, cfg.MaxPending = CookieForced, 1
			cfg.ClientIP, cfg.MaxSessions = netip.Addr{}, 2
			clientCfg := testClientConfig(pki, "udp", uint16(udp.LocalAddr().(*net.UDPAddr).Port))
			clientCfg.HandshakeTimeout = 12 * time.Second
			if tc.drop == wire.WrappedKey {
				cfg.Control = ControlProtection{Mode: ControlTLSCryptV2, Key: serverKey}
				clientCfg.Control = client.ControlProtection{Mode: client.ControlTLSCryptV2, Key: clientKey}
			}
			srv, err := NewUDP(cfg, socket)
			if err != nil {
				t.Fatal(err)
			}
			device, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
			t.Cleanup(func() { _ = device.Close() })
			running := startAuthTestServer(t, srv, device)
			peer := startRunningClient(t, clientCfg)
			checkBidirectional(t, peer, app, "cookie-recovered")
			if !socket.dropped.Load() || srv.statelessCookiesSent.Load() != 1 || srv.preAuthOpens.Load() != 2 {
				t.Fatalf("lost=%v challenges=%d opens=%d, want true/1/2",
					socket.dropped.Load(), srv.statelessCookiesSent.Load(), srv.preAuthOpens.Load())
			}
			var frame []byte
			select {
			case frame = <-socket.delivered:
			default:
				t.Fatal("expected continuation did not arrive")
			}
			p, _, _, _, err := srv.controlProt.OpenInitial(frame)
			if err != nil || p.Opcode != tc.continuation || p.ID != 1 || p.ACKCount != 1 || p.ACKs[0] != 0 {
				t.Fatalf("first continuation did not acknowledge reset zero: %v", err)
			}
			before := sessionSnapshotByPeer(t, srv, peer.info.PeerID)
			before = waitSessionSnapshot(t, srv, before.ID, "initial cookie traffic", func(s SessionSnapshot) bool {
				return s.Online && s.RXPackets == 1 && s.TXPackets == 1 &&
					s.RXBytes == uint64(20+len("up:cookie-recovered")) && s.TXBytes == uint64(20+len("down:cookie-recovered"))
			})
			_, owner := floatSessionPeer(t, srv, before.PeerID)
			bound := floatPeerRemote(t, owner)
			other := syntheticAdmissionRemote(1)
			check := func(name string, packet []byte, remote net.Addr, opens, challenges uint64) {
				t.Helper()
				ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
				defer cancel()
				if err := socket.injectPacket(ctx, packet, remote); err != nil {
					t.Fatal(err)
				}
				if err := socket.waitInjectedHandled(ctx); err != nil {
					t.Fatal(err)
				}
				pending, peak, tracked, limited, full := srv.admission.stats()
				if pending != 0 || peak != 1 || tracked > 2 || limited != 0 || full != 0 ||
					srv.preAuthOpens.Load() != opens || srv.statelessCookiesSent.Load() != challenges ||
					owner.dispatcher.peerCount() != 1 || len(srv.Sessions()) != 1 ||
					sessionSnapshotByID(t, srv, before.ID) != before || floatPeerDestination(t, owner) != bound.String() {
					t.Fatalf("%s: pending=%d peak=%d tracked=%d limited=%d full=%d opens=%d challenges=%d sessions=%+v",
						name, pending, peak, tracked, limited, full, srv.preAuthOpens.Load(), srv.statelessCookiesSent.Load(), srv.Sessions())
				}
			}
			check("duplicate from bound endpoint", frame, bound, 2, 1)
			check("wrong endpoint", frame, other, 3, 1)
			if tc.drop == wire.WrappedKey {
				tampered := tamperProtectedInitial(frame)
				if _, _, _, _, err := srv.controlProt.OpenInitial(tampered); err == nil {
					t.Fatal("tampered wrapped key accepted before address binding")
				}
				check("invalid wrapped key", tampered, other, 4, 1)
			} else {
				check("zero session", plainClientResetFrame(t, wire.SessionID{}), other, 4, 1)
				reset := plainClientResetFrame(t, p.Sender)
				check("new reset", reset, other, 5, 2)
				check("repeated reset", reset, other, 6, 3)
				// Isolate ACK membership and expiration from endpoint binding.
				p.ACKTarget, _ = srv.cookies.generate(other, p.Sender, time.Now())
				p.ACKs[0] = 1
				check("wrong ACK", plainCookiePacket(t, p), other, 7, 3)
				p.ACKs[0] = 0
				p.ACKTarget, _ = srv.cookies.generate(other, p.Sender, time.Now().Add(-time.Minute))
				check("expired cookie", plainCookiePacket(t, p), other, 8, 3)
			}
			checkBidirectional(t, peer, app, "after-cookie-rejections")
			peer.stop()
			running.stop(t, context.Canceled)
			if !serverSessionStateEmpty(srv) || owner.dispatcher.peerCount() != 0 {
				t.Fatal("cookie exchange retained session or endpoint reservations after shutdown")
			}
		})
	}
}

func plainCookiePacket(t *testing.T, p wire.ControlPacket) []byte {
	t.Helper()
	prefix, err := p.AppendPrefix(nil)
	if err != nil {
		t.Fatal(err)
	}
	packet, err := p.AppendBody(prefix)
	if err != nil {
		t.Fatal(err)
	}
	return packet
}
