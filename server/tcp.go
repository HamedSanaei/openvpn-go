package server

import (
	"context"
	"errors"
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
	sessionCtx, cancelSession := context.WithCancelCause(runCtx)
	candidateCtx, cancelCandidate := s.candidateContext(sessionCtx)
	session, err := s.handshakeTCPWithContext(candidateCtx, sessionCtx, cancelSession, conn)
	cancelCandidate()
	s.admission.releasePending()
	if err != nil {
		if errors.Is(context.Cause(sessionCtx), ErrSessionDisconnected) {
			err = ErrSessionDisconnected
		}
		cancelSession(err)
		s.candidateFailed(err)
		return
	}
	s.runSession(runCtx, packets, session)
}

func (s *Server) handshakeTCP(ctx context.Context, conn net.Conn) (*serverSession, error) {
	sessionCtx, cancelSession := context.WithCancelCause(ctx)
	session, err := s.handshakeTCPWithContext(ctx, sessionCtx, cancelSession, conn)
	if err != nil {
		cancelSession(err)
		return nil, err
	}
	return session, nil
}

func (s *Server) handshakeTCPWithContext(ctx, sessionCtx context.Context, cancelSession context.CancelCauseFunc, conn net.Conn) (*serverSession, error) {
	remote := ""
	if addr := conn.RemoteAddr(); addr != nil {
		remote = addr.String()
	}
	raw, err := transport.NewStreamPacketConn(conn, transport.DefaultPacketSize)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return s.handshake(ctx, sessionCtx, cancelSession, raw, "tcp", remote, false, nil, nil)
}
