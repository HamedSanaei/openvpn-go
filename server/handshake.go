package server

import (
	"context"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
)

// handshake owns raw through completion or failure. On success the returned
// session owns it along with its reserved PeerID, addressLease and UserID; on
// failure every control/stream resource is joined, reservations are rolled
// back and raw is closed exactly once.
func (s *Server) handshake(ctx context.Context, sessionCtx context.Context, cancelSession context.CancelCauseFunc, raw transport.PacketConn, network string, remote string, udp bool, prebound *control.ServerPrebound, udpErr <-chan error) (*serverSession, error) {
	mux, err := control.NewServerMuxWithProtection(raw, s.controlProt, transport.DefaultPacketSize, udp, s.sessionQueue, prebound)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	var stream *control.Stream
	var session *serverSession
	var releaseReservation func()
	opened := false
	defer func() {
		if !opened {
			if stream != nil {
				stream.Close()
			}
			mux.Close()
			_ = raw.Close()
			if releaseReservation != nil {
				releaseReservation()
			}
		}
	}()
	stream, err = mux.AcceptInitial(ctx)
	if err != nil {
		return nil, err
	}
	admit := func(identity tlscontrol.ServerIdentity) (tlscontrol.ServerAssignment, func(), error) {
		var floatCandidates chan udpFloatCandidate
		if udp && s.allowUDPFloat {
			floatCandidates = make(chan udpFloatCandidate, 1)
		}
		session = &serverSession{
			network:         network,
			remote:          remote,
			udp:             udp,
			identity:        identity,
			mtu:             s.mtu,
			outbound:        make(chan []byte, s.sessionQueue),
			rotate:          make(chan struct{}, 1),
			floatCandidates: floatCandidates,
			udpErr:          udpErr,
			writeDeadline:   s.writeDeadline,
			ctx:             sessionCtx,
			cancel:          cancelSession,
		}
		assignment, admitErr := s.reserveSession(identity, session)
		if admitErr != nil {
			session = nil
			return tlscontrol.ServerAssignment{}, nil, admitErr
		}
		reserved := session
		releaseReservation = func() { s.releaseSession(reserved) }
		session.releaseReservation = releaseReservation
		if policyErr := s.checkSessionPolicy(ctx, identity.UserID); policyErr != nil {
			if cause := contextCancellationCause(sessionCtx); cause != nil {
				return tlscontrol.ServerAssignment{}, nil, cause
			}
			if cause := contextCancellationCause(ctx); cause != nil {
				return tlscontrol.ServerAssignment{}, nil, cause
			}
			return tlscontrol.ServerAssignment{}, nil, policyErr
		}
		if cause := contextCancellationCause(sessionCtx); cause != nil {
			return tlscontrol.ServerAssignment{}, nil, cause
		}
		if cause := contextCancellationCause(ctx); cause != nil {
			return tlscontrol.ServerAssignment{}, nil, cause
		}
		s.sessionsMu.RLock()
		pending := s.sessions[session.id] == session && session.state == sessionPending
		s.sessionsMu.RUnlock()
		if !pending {
			return tlscontrol.ServerAssignment{}, nil, ErrSessionDisconnected
		}
		// handshake closes stream, mux and raw before releasing the reservation
		// on any failure after Admit.
		return assignment, nil, nil
	}
	link, err := tlscontrol.EstablishServer(ctx, stream, s.serverOptions(network, admit))
	if err != nil {
		return nil, err
	}
	keys, err := link.DataKeys()
	if err != nil {
		return nil, err
	}
	channel, err := data.NewChannelWithReplay(link.Info.PeerID, udp, keys, false, s.replayPolicy)
	if err != nil {
		return nil, err
	}
	channel.SetRekeyThresholds(s.rekeyBytes, s.rekeyPackets)
	mux.Expect(stream, data.NextKeyID(channel.KeyID()))
	if err := s.activateSession(ctx, session, raw, mux, link, channel, link.Info); err != nil {
		return nil, err
	}
	opened = true
	if s.identityDone != nil {
		s.identityDone(link.Identity)
	}
	return session, nil
}
