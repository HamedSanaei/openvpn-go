package server

import (
	"bytes"
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type udpDispatcher struct {
	ctx        context.Context
	socket     net.PacketConn
	limit      int
	mu         sync.Mutex
	peer       *udpPeer
	writeGate  chan struct{}
	candidates chan *udpPeer
	errs       chan error
	done       chan struct{}
}

type udpPeer struct {
	dispatcher *udpDispatcher
	remote     net.Addr
	queue      chan []byte
	closed     chan struct{}
	once       sync.Once
}

func newUDPDispatcher(ctx context.Context, socket net.PacketConn, limit int) *udpDispatcher {
	return &udpDispatcher{
		ctx: ctx, socket: socket, limit: limit, writeGate: make(chan struct{}, 1),
		candidates: make(chan *udpPeer), errs: make(chan error, 1), done: make(chan struct{}),
	}
}

func (d *udpDispatcher) start() { go d.readLoop() }

func (d *udpDispatcher) readLoop() {
	defer close(d.done)
	buffer := make([]byte, d.limit+1)
	for d.ctx.Err() == nil {
		n, remote, err := d.socket.ReadFrom(buffer)
		if err != nil {
			if d.ctx.Err() != nil {
				return
			}
			select {
			case d.errs <- err:
			default:
			}
			return
		}
		if n <= 0 || n > d.limit || remote == nil {
			continue // empty, oversized or truncated datagram
		}
		d.mu.Lock()
		peer := d.peer
		d.mu.Unlock()
		if peer != nil {
			if sameAddr(peer.remote, remote) {
				peer.enqueue(buffer[:n])
			}
			continue
		}
		if !validInitialDatagram(buffer[:n]) {
			continue
		}
		candidate := newUDPPeer(d, cloneAddr(remote))
		d.mu.Lock()
		if d.peer != nil {
			d.mu.Unlock()
			continue
		}
		d.peer = candidate
		d.mu.Unlock()
		candidate.enqueue(buffer[:n])
		select {
		case d.candidates <- candidate:
		case <-d.ctx.Done():
			candidate.Close()
			return
		}
	}
}

func (d *udpDispatcher) release(peer *udpPeer) {
	d.mu.Lock()
	if d.peer == peer {
		d.peer = nil
	}
	d.mu.Unlock()
}

func newUDPPeer(dispatcher *udpDispatcher, remote net.Addr) *udpPeer {
	return &udpPeer{
		dispatcher: dispatcher, remote: remote,
		queue: make(chan []byte, control.DefaultDataQueueSize), closed: make(chan struct{}),
	}
}

func (p *udpPeer) enqueue(packet []byte) {
	select {
	case <-p.closed:
		return
	default:
	}
	if len(p.queue) == cap(p.queue) {
		return // bounded nonblocking enqueue
	}
	owned := bytes.Clone(packet)
	select {
	case p.queue <- owned:
	case <-p.closed:
		clear(owned)
	default:
		clear(owned)
	}
}

func (p *udpPeer) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if err := p.ready(ctx); err != nil {
		return 0, err
	}
	select {
	case <-p.closed:
		return 0, net.ErrClosed
	case <-p.dispatcher.ctx.Done():
		return 0, p.dispatcher.ctx.Err()
	case <-ctx.Done():
		return 0, ctx.Err()
	case packet := <-p.queue:
		if len(packet) > len(dst) {
			clear(packet)
			return 0, io.ErrShortBuffer
		}
		n := copy(dst, packet)
		clear(packet)
		return n, nil
	}
}

func (p *udpPeer) WritePacket(ctx context.Context, packet []byte) error {
	if len(packet) == 0 {
		return transport.ErrEmptyPacket
	}
	if len(packet) > p.dispatcher.limit {
		return transport.ErrPacketTooLarge
	}
	if err := p.ready(ctx); err != nil {
		return err
	}
	select {
	case p.dispatcher.writeGate <- struct{}{}:
	case <-p.closed:
		return net.ErrClosed
	case <-p.dispatcher.ctx.Done():
		return p.dispatcher.ctx.Err()
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-p.dispatcher.writeGate }()
	if err := p.ready(ctx); err != nil {
		return err
	}
	var reset func() error
	var stop func() bool
	var done chan struct{}
	if deadlineConn, ok := p.dispatcher.socket.(interface{ SetWriteDeadline(time.Time) error }); ok {
		if deadline, has := ctx.Deadline(); has {
			if err := deadlineConn.SetWriteDeadline(deadline); err != nil {
				return err
			}
		} else if err := deadlineConn.SetWriteDeadline(time.Time{}); err != nil {
			return err
		}
		done = make(chan struct{})
		stop = context.AfterFunc(ctx, func() {
			defer close(done)
			_ = deadlineConn.SetWriteDeadline(time.Now())
		})
		reset = func() error { return deadlineConn.SetWriteDeadline(time.Time{}) }
	}
	_, err := p.dispatcher.socket.WriteTo(packet, p.remote)
	if stop != nil {
		if !stop() {
			<-done
		}
		if resetErr := reset(); err == nil && resetErr != nil {
			err = resetErr
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if p.dispatcher.ctx.Err() != nil {
			return p.dispatcher.ctx.Err()
		}
		return err
	}
	return nil
}

func (p *udpPeer) ready(ctx context.Context) error {
	select {
	case <-p.closed:
		return net.ErrClosed
	default:
	}
	if err := p.dispatcher.ctx.Err(); err != nil {
		return err
	}
	return ctx.Err()
}

func (p *udpPeer) Close() error {
	p.once.Do(func() {
		close(p.closed)
		p.dispatcher.release(p)
		for {
			select {
			case packet := <-p.queue:
				clear(packet)
			default:
				return
			}
		}
	})
	return nil
}

func sameAddr(a, b net.Addr) bool {
	return a != nil && b != nil && a.Network() == b.Network() && a.String() == b.String()
}

func cloneAddr(addr net.Addr) net.Addr {
	switch value := addr.(type) {
	case *net.UDPAddr:
		clone := *value
		clone.IP = append(net.IP(nil), value.IP...)
		return &clone
	case *net.TCPAddr:
		clone := *value
		clone.IP = append(net.IP(nil), value.IP...)
		return &clone
	default:
		return addr
	}
}

func validInitialDatagram(packet []byte) bool {
	if len(packet) < wire.PrefixSize+1 {
		return false
	}
	header, err := wire.ParseHeader(packet)
	if err != nil || header.KeyID != 0 || header.Opcode != wire.ClientReset {
		return false
	}
	controlPacket, err := wire.ParseControl(packet[:wire.PrefixSize], packet[wire.PrefixSize:])
	if err != nil {
		return false
	}
	return controlPacket.Opcode == wire.ClientReset && controlPacket.KeyID == 0 &&
		controlPacket.Sender != (wire.SessionID{}) && controlPacket.ID == 0 &&
		controlPacket.ACKCount == 0 && len(controlPacket.Payload) == 0
}

func (s *Server) serveUDP(runCtx, parentCtx, admissionCtx context.Context, packets tunnel.PacketConn) error {
	dispatcherCtx, cancelDispatcher := context.WithCancel(runCtx)
	dispatcher := newUDPDispatcher(dispatcherCtx, s.socket, maxPacketSize)
	dispatcher.start()
	defer func() {
		cancelDispatcher()
		_ = s.closeOwnedTransport()
		<-dispatcher.done
	}()
	for {
		if err := admissionResult(parentCtx, runCtx, admissionCtx); err != nil {
			return err
		}
		select {
		case <-admissionCtx.Done():
			if err := admissionResult(parentCtx, runCtx, admissionCtx); err != nil {
				return err
			}
			return ErrAdmissionTimeout
		case err := <-dispatcher.errs:
			if result := admissionResult(parentCtx, runCtx, admissionCtx); result != nil {
				return result
			}
			return err
		case peer := <-dispatcher.candidates:
			session, err := s.handshakeUDP(admissionCtx, peer)
			if err == nil {
				return runServerSession(runCtx, packets, session)
			}
			if result := admissionResult(parentCtx, runCtx, admissionCtx); result != nil {
				return result
			}
		}
	}
}

func (s *Server) handshakeUDP(ctx context.Context, peer *udpPeer) (*serverSession, error) {
	mux, err := control.NewServerMux(peer, maxPacketSize, true, 0)
	if err != nil {
		_ = peer.Close()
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
			_ = peer.Close()
		}
	}()
	stream, err = mux.AcceptInitial(ctx)
	if err != nil {
		return nil, err
	}
	link, err := tlscontrol.EstablishServer(ctx, stream, s.serverOptions("udp"))
	if err != nil {
		return nil, err
	}
	keys, err := link.DataKeys()
	if err != nil {
		return nil, err
	}
	channel, err := data.NewChannel(link.Info.PeerID, true, keys)
	if err != nil {
		return nil, err
	}
	mux.Expect(stream, data.NextKeyID(channel.KeyID()))
	opened = true
	return &serverSession{
		raw: peer, mux: mux, stream: stream, link: link, channel: channel,
		info: link.Info, mtu: tunnelMTU, udp: true, udpErr: peer.dispatcher.errs,
	}, nil
}
