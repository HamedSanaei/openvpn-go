package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"
)

// SocketDialer dials connected UDP datagram sockets and framed TCP streams.
// Its zero value uses DefaultPacketSize. Set MaxPacketSize to change the
// per-packet limit in both directions.
type SocketDialer struct {
	MaxPacketSize int
}

// DialPacket opens a socket for one endpoint.
func (d SocketDialer) DialPacket(ctx context.Context, network, address string) (PacketConn, error) {
	return socketDialer{SocketDialer: d}.DialPacket(ctx, network, address)
}

// WithDialContext uses dial to open an already connected socket or proxy
// stream for the selected remote. A nil function uses net.Dialer. TCP
// requires stream semantics and UDP requires datagram semantics. The dial
// must honor context cancellation, and the connection must support deadlines.
func (d SocketDialer) WithDialContext(dial func(context.Context, string, string) (net.Conn, error)) Dialer {
	return socketDialer{SocketDialer: d, dial: dial}
}

type socketDialer struct {
	SocketDialer
	dial      func(context.Context, string, string) (net.Conn, error)
	localAddr net.Addr
}

// WithLocalAddr uses a native socket bound to the supplied source address.
func (d SocketDialer) WithLocalAddr(addr net.Addr) Dialer {
	return socketDialer{SocketDialer: d, localAddr: addr}
}

func (d socketDialer) DialPacket(ctx context.Context, network, address string) (PacketConn, error) {
	limit := d.MaxPacketSize
	if limit < 0 || limit > MaxPacketSize {
		return nil, ErrInvalidPacketLimit
	}
	if limit == 0 {
		limit = DefaultPacketSize
	}

	switch network {
	case "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6":
	default:
		return nil, ErrUnsupportedNetwork
	}

	dial := d.dial
	if dial == nil {
		dial = (&net.Dialer{LocalAddr: d.localAddr}).DialContext
	}
	conn, err := dial(ctx, network, address)
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	if conn == nil {
		return nil, ErrInvalidConnection
	}

	udp := network == "udp" || network == "udp4" || network == "udp6"
	_, nativeDatagram := conn.(*net.UDPConn)
	var peerIP netip.Addr
	if d.dial == nil || udp && nativeDatagram {
		switch addr := conn.RemoteAddr().(type) {
		case *net.TCPAddr:
			peerIP = addr.AddrPort().Addr().Unmap()
		case *net.UDPAddr:
			peerIP = addr.AddrPort().Addr().Unmap()
		}
	}
	if udp && (d.dial == nil || nativeDatagram) {
		// IPv4's total length includes its header. IPv6's payload length
		// only includes the UDP header in the absence of extension headers.
		maxPayload := 65507
		if peerIP.Is6() {
			maxPayload = 65527
		}
		limit = min(limit, maxPayload)
	}
	socket := newSocket(conn, limit)
	socket.peerIP = peerIP
	if udp {
		return &udpConn{socket: socket}, nil
	}
	return &tcpConn{socket: socket}, nil
}

type socket struct {
	conn      net.Conn
	limit     int
	read      socketDirection
	write     socketDirection
	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error
	peerIP    netip.Addr
}

// PeerIP reports the VPN peer for native sockets. It is unset for custom streams.
func (s *socket) PeerIP() netip.Addr { return s.peerIP }

// PacketSizeLimit reports the adapter's absolute frame ceiling before path MTU limits.
func (s *socket) PacketSizeLimit() int { return s.limit }

func newSocket(conn net.Conn, limit int) *socket {
	return &socket{
		conn:   conn,
		limit:  limit,
		read:   newSocketDirection(conn.SetReadDeadline),
		write:  newSocketDirection(conn.SetWriteDeadline),
		closed: make(chan struct{}),
	}
}

func (s *socket) Close() error {
	err, _ := s.closeOwned()
	return err
}

func (s *socket) closeOwned() (error, bool) {
	owned := false
	s.closeOnce.Do(func() {
		owned = true
		close(s.closed)
		s.closeErr = s.conn.Close()
		s.read.clearIdleWatch()
		s.write.clearIdleWatch()
	})
	return s.closeErr, owned
}

func (s *socket) isClosed() bool {
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

type socketDirection struct {
	gate        chan struct{}
	interrupted chan bool
	setDeadline func(time.Time) error

	mu           sync.Mutex
	watchChan    <-chan struct{}
	watchStop    func() bool
	watchGen     uint64
	active       bool
	interrupting bool
}

func newSocketDirection(setDeadline func(time.Time) error) socketDirection {
	return socketDirection{
		gate: make(chan struct{}, 1), interrupted: make(chan bool, 1), setDeadline: setDeadline,
	}
}

func (d *socketDirection) clearWatch() {
	d.mu.Lock()
	oldStop := d.watchStop
	d.watchStop = nil
	d.watchChan = nil
	d.watchGen++
	d.mu.Unlock()
	if oldStop != nil {
		oldStop()
	}
}

func (d *socketDirection) clearIdleWatch() {
	d.mu.Lock()
	if d.active || d.watchStop == nil {
		d.mu.Unlock()
		return
	}
	oldStop := d.watchStop
	d.watchStop = nil
	d.watchChan = nil
	d.watchGen++
	d.mu.Unlock()
	oldStop()
}

type socketOperation struct {
	socket   *socket
	side     *socketDirection
	watching bool
	forced   bool
}

func (s *socket) start(ctx context.Context, side *socketDirection) (socketOperation, error) {
	select {
	case side.gate <- struct{}{}:
	case <-s.closed:
		return socketOperation{}, net.ErrClosed
	case <-ctx.Done():
		return socketOperation{}, ctx.Err()
	}

	if err := s.stateError(ctx); err != nil {
		<-side.gate
		return socketOperation{}, err
	}
	op := socketOperation{socket: s, side: side}
	doneCh := ctx.Done()
	if doneCh == nil {
		side.clearWatch()
		return op, nil
	}
	side.mu.Lock()
	if side.watchChan == doneCh {
		side.active = true
		side.interrupting = false
		side.mu.Unlock()
		op.watching = true
		return op, nil
	}
	oldStop := side.watchStop
	side.watchStop = nil
	side.watchChan = doneCh
	side.watchGen++
	gen := side.watchGen
	side.active = true
	side.interrupting = false
	side.mu.Unlock()

	if oldStop != nil {
		oldStop()
	}
	stop := context.AfterFunc(ctx, func() {
		side.mu.Lock()
		if side.watchGen != gen {
			side.mu.Unlock()
			return
		}
		side.watchChan = nil
		side.watchStop = nil
		if !side.active {
			side.mu.Unlock()
			return
		}
		side.interrupting = true
		side.mu.Unlock()

		forced := false
		if err := side.setDeadline(time.Now()); err != nil {
			_, forced = s.closeOwned()
		}
		side.interrupted <- forced
	})
	side.mu.Lock()
	if side.watchGen == gen && side.watchChan == doneCh {
		side.watchStop = stop
	}
	side.mu.Unlock()
	op.watching = true
	return op, nil
}

func (op *socketOperation) stopInterrupt() {
	if !op.watching {
		return
	}
	op.watching = false
	side := op.side
	var oldStop func() bool
	side.mu.Lock()
	side.active = false
	interrupting := side.interrupting
	side.interrupting = false
	if op.socket.isClosed() && side.watchStop != nil {
		oldStop = side.watchStop
		side.watchStop = nil
		side.watchChan = nil
		side.watchGen++
	}
	side.mu.Unlock()
	if oldStop != nil {
		oldStop()
	}
	if interrupting {
		// The direction remains owned until its own callback completes and
		// its deadline is reset, so the ticket cannot reach the next call.
		op.forced = <-side.interrupted
		if err := side.setDeadline(time.Time{}); err != nil {
			op.socket.Close()
		}
	}
}

func (op *socketOperation) finish() {
	op.stopInterrupt()
	<-op.side.gate
}

func (op *socketOperation) ioError(ctx context.Context, err error) error {
	op.stopInterrupt()
	if op.forced && (errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe)) {
		return ctx.Err()
	}
	return op.socket.ioError(ctx, err)
}

func (s *socket) stateError(ctx context.Context) error {
	select {
	case <-s.closed:
		return net.ErrClosed
	default:
		return ctx.Err()
	}
}

func (s *socket) ioError(ctx context.Context, err error) error {
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() && ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(err, io.ErrClosedPipe) {
		select {
		case <-s.closed:
			return net.ErrClosed
		default:
		}
	}
	return err
}

func (s *socket) checkSize(size int) error {
	switch {
	case size == 0:
		return ErrEmptyPacket
	case size > s.limit:
		return ErrPacketTooLarge
	default:
		return nil
	}
}
