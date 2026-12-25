package server

import (
	"context"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
)

// handshake owns raw through completion or failure. On success the returned
// session owns it; on failure every control/stream resource is joined and raw
// is closed exactly once.
func (s *Server) handshake(ctx context.Context, raw transport.PacketConn, network string, udp bool, udpErr <-chan error) (*serverSession, error) {
	mux, err := control.NewServerMux(raw, transport.DefaultPacketSize, udp, 0)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	var stream *control.Stream
	opened := false
	defer func() {
		if !opened {
			if stream != nil {
				stream.Close()
			}
			mux.Close()
			_ = raw.Close()
		}
	}()
	stream, err = mux.AcceptInitial(ctx)
	if err != nil {
		return nil, err
	}
	link, err := tlscontrol.EstablishServer(ctx, stream, s.serverOptions(network))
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
	if s.identityDone != nil {
		s.identityDone(link.Identity)
	}
	opened = true
	return &serverSession{
		raw: raw, mux: mux, link: link, channel: channel,
		info: link.Info, identity: link.Identity, mtu: tunnelMTU, udpErr: udpErr, writeDeadline: s.writeDeadline,
	}, nil
}
