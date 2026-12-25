package server

import (
	"context"
	"net"
	"time"

	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	initialAcceptBackoff = 5 * time.Millisecond
	maxAcceptBackoff     = 100 * time.Millisecond
)

func (s *Server) serveTCP(runCtx context.Context, packets tunnel.PacketConn) error {
	var backoff time.Duration
	for {
		if runCtx.Err() != nil {
			return nil
		}
		conn, err := s.listener.Accept()
		if err != nil {
			if runCtx.Err() != nil {
				if conn != nil {
					_ = conn.Close()
				}
				return nil
			}
			if conn != nil {
				_ = conn.Close()
			}
			if isTransientNetError(err) {
				if backoff == 0 {
					backoff = initialAcceptBackoff
				} else {
					backoff = min(backoff*2, maxAcceptBackoff)
				}
				timer := time.NewTimer(backoff)
				select {
				case <-runCtx.Done():
					timer.Stop()
					return nil
				case <-timer.C:
				}
				continue
			}
			return err
		}
		backoff = 0
		if !s.admission.allowRate(conn.RemoteAddr(), time.Now()) ||
			!s.hasSessionCapacity() ||
			!s.admission.tryAcquirePending() {
			_ = conn.Close()
			continue
		}
		s.sessionWG.Go(func() {
			s.handleTCPCandidate(runCtx, packets, conn)
		})
	}
}

func (s *Server) handleTCPCandidate(runCtx context.Context, packets tunnel.PacketConn, conn net.Conn) {
	candidateCtx, cancelCandidate := s.candidateContext(runCtx)
	session, err := s.handshakeTCP(candidateCtx, conn)
	cancelCandidate()
	s.admission.releasePending()
	if err != nil {
		s.candidateFailed(err)
		return
	}
	s.runSession(runCtx, packets, session)
}

func (s *Server) handshakeTCP(ctx context.Context, conn net.Conn) (*serverSession, error) {
	remote := ""
	if addr := conn.RemoteAddr(); addr != nil {
		remote = addr.String()
	}
	raw, err := transport.NewStreamPacketConn(conn, transport.DefaultPacketSize)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return s.handshake(ctx, raw, "tcp", remote, false, nil, nil)
}
