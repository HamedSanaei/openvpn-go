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
func (s *Server) handshake(ctx context.Context, raw transport.PacketConn, network string, remote string, udp bool, prebound *control.ServerPrebound, udpErr <-chan error) (*serverSession, error) {
	mux, err := control.NewServerMuxWithProtection(raw, s.controlProt, transport.DefaultPacketSize, udp, s.sessionQueue, prebound)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	var stream *control.Stream
	var lease addressLease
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
		assignment, leased, release, admitErr := s.admitReservation(identity)
		if admitErr != nil {
			return tlscontrol.ServerAssignment{}, nil, admitErr
		}
		lease = leased
		releaseReservation = release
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
	channel, err := data.NewChannel(link.Info.PeerID, udp, keys)
	if err != nil {
		return nil, err
	}
	mux.Expect(stream, data.NextKeyID(channel.KeyID()))
	sess := &serverSession{
		peerID:             link.Info.PeerID,
		network:            network,
		remote:             remote,
		udp:                udp,
		raw:                raw,
		mux:                mux,
		link:               link,
		channel:            channel,
		info:               link.Info,
		identity:           link.Identity,
		lease:              lease,
		mtu:                s.mtu,
		outbound:           make(chan []byte, s.sessionQueue),
		rotate:             make(chan struct{}, 1),
		udpErr:             udpErr,
		writeDeadline:      s.writeDeadline,
		releaseReservation: releaseReservation,
	}
	s.registerSession(sess)
	if s.identityDone != nil {
		s.identityDone(link.Identity)
	}
	opened = true
	return sess, nil
}
