package server

import (
	"context"
	"net"
	"time"

	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type acceptResult struct {
	conn net.Conn
	err  error
}

func (s *Server) serveTCP(runCtx, parentCtx, admissionCtx context.Context, packets tunnel.PacketConn) error {
	for {
		if err := admissionResult(parentCtx, runCtx, admissionCtx); err != nil {
			return err
		}
		conn, err := s.acceptOne(runCtx, admissionCtx)
		if err != nil {
			if result := admissionResult(parentCtx, runCtx, admissionCtx); result != nil {
				return result
			}
			return err
		}
		candidateCtx, cancelCandidate := s.candidateContext(admissionCtx)
		session, err := s.handshakeTCP(candidateCtx, conn)
		cancelCandidate()
		if err == nil {
			_ = s.closeOwnedTransport()
			return runServerSession(runCtx, packets, session)
		}
		s.candidateFailed(err)
		if result := admissionResult(parentCtx, runCtx, admissionCtx); result != nil {
			return result
		}
	}
}

func (s *Server) acceptOne(runCtx, admissionCtx context.Context) (net.Conn, error) {
	result := make(chan acceptResult, 1)
	listener := s.listener
	go func() {
		conn, err := listener.Accept()
		result <- acceptResult{conn: conn, err: err}
	}()
	timer := time.NewTimer(time.Until(deadlineOf(admissionCtx)))
	defer timer.Stop()
	select {
	case res := <-result:
		if res.err != nil && res.conn != nil {
			_ = res.conn.Close()
			res.conn = nil
		}
		return res.conn, res.err
	case <-runCtx.Done():
		_ = s.closeOwnedTransport()
		res := <-result
		if res.conn != nil {
			_ = res.conn.Close()
		}
		if err := admissionResult(nil, runCtx, admissionCtx); err != nil {
			return nil, err
		}
		return nil, context.Cause(runCtx)
	case <-timer.C:
		_ = s.closeOwnedTransport()
		res := <-result
		if res.conn != nil {
			_ = res.conn.Close()
		}
		return nil, ErrAdmissionTimeout
	}
}

func deadlineOf(ctx context.Context) time.Time {
	deadline, _ := ctx.Deadline()
	return deadline
}

func (s *Server) handshakeTCP(ctx context.Context, conn net.Conn) (*serverSession, error) {
	raw, err := transport.NewStreamPacketConn(conn, transport.DefaultPacketSize)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return s.handshake(ctx, raw, "tcp", false, nil)
}
