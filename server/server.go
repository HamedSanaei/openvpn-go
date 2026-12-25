package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	defaultTunnelMTU     = 1500
	defaultPingInterval  = 10 * time.Second
	defaultPingTimeout   = 60 * time.Second
	defaultWriteDeadline = 5 * time.Second
	// candidateHandshakeLimit allows the initial reliable retry points
	// (2 s, then 6 s cumulative) before releasing one abandoned candidate.
	candidateHandshakeLimit = 8 * time.Second
	serverRekeyOverlap      = 30 * time.Second
	timedTCPTransmitHandoff = 4 * time.Second
)

var (
	// ErrConfig reports invalid configuration, addresses or borrowed I/O.
	ErrConfig = errors.New("invalid OpenVPN server configuration")
	// ErrClosed reports an operation on a permanently closed server.
	ErrClosed = errors.New("OpenVPN server is closed")
	// ErrStarted reports a second Start call.
	ErrStarted = errors.New("OpenVPN server already started")
	// ErrPeerTimeout reports that authenticated peer traffic stopped within
	// the bounded dead-peer interval.
	ErrPeerTimeout = errors.New("OpenVPN server peer timed out")
)

type state uint8

const (
	stateIdle state = iota
	stateRunning
	stateClosed
)

type sessionExit struct {
	ID     uint64
	PeerID uint32
	UserID string
	Err    error
}

// Server owns one listener or UDP socket after successful construction and
// manages bounded concurrent authenticated sessions.
type Server struct {
	mu           sync.Mutex
	state        state
	done         chan struct{}
	cancel       context.CancelCauseFunc
	terminal     error
	closeErr     error
	tlsConfig    *tls.Config
	authMode     tlscontrol.ServerAuthMode
	authenticate tlscontrol.ServerAuthenticator
	dupPolicy    DuplicatePolicy
	controlProt  control.ServerProtection
	cookies      *cookieEngine
	admission    *admissionLimiter
	pool         *addressPool
	peerIDs      *peerIDPool
	routes       []tunnel.Route
	dns          tunnel.DNSConfig
	redirectIPv4 bool
	redirectIPv6 bool
	maxSessions  int
	network      string
	mtu          int
	sessionQueue int
	listener     net.Listener
	socket       net.PacketConn
	closeOnce    sync.Once
	transportErr error

	sessionsMu    sync.RWMutex
	nextSessionID uint64
	reservedCount int
	sessions      map[uint64]*serverSession
	byPeerID      map[uint32]*serverSession
	byIP          map[netip.Addr]*serverSession
	activeUsers   map[string]int

	tunnelWriteGate chan struct{}
	sessionWG       sync.WaitGroup

	statelessCookiesSent atomic.Uint64
	preAuthOpens         atomic.Uint64

	// Timing parameters; package tests may override them without expanding
	// the public API.
	pingInterval     time.Duration
	pingTimeout      time.Duration
	writeDeadline    time.Duration
	candidateTimeout time.Duration
	rekeyInterval    time.Duration

	// Optional package-private test synchronization hooks.
	candidateDone func(error)
	identityDone  func(tlscontrol.ServerIdentity)
	sessionDone   func(sessionExit)
	rekeyDone     func(sessionID uint64, keyID uint8)
}

// NewTCP validates cfg and takes ownership of listener on success.
func NewTCP(cfg Config, listener net.Listener) (*Server, error) {
	if err := validateListener(listener); err != nil {
		return nil, err
	}
	s, err := newServer(cfg, "tcp")
	if err != nil {
		return nil, err
	}
	s.listener = listener
	return s, nil
}

// NewUDP validates cfg and takes ownership of socket on success.
func NewUDP(cfg Config, socket net.PacketConn) (*Server, error) {
	if err := validateSocket(socket); err != nil {
		return nil, err
	}
	s, err := newServer(cfg, "udp")
	if err != nil {
		return nil, err
	}
	s.socket = socket
	return s, nil
}

func newServer(cfg Config, network string) (*Server, error) {
	hasIPv4 := cfg.Gateway.IsValid()
	hasIPv6 := cfg.GatewayIPv6.IsValid()
	if cfg.RedirectIPv4 && !hasIPv4 || cfg.RedirectIPv6 && !hasIPv6 {
		return nil, ErrConfig
	}
	routes, dns, err := tlscontrol.ValidateServerPushOptions(cfg.Routes, cfg.DNS, hasIPv4, hasIPv6)
	if err != nil {
		return nil, ErrConfig
	}
	pool, maxSessions, err := newAddressPool(cfg, cfg.MaxSessions)
	if err != nil {
		return nil, err
	}
	authMode, clientAuth, authenticate, err := serverAuthConfig(cfg)
	if err != nil {
		return nil, err
	}
	controlProt, err := serverControlConfig(cfg)
	if err != nil {
		return nil, err
	}
	admission, err := newAdmissionLimiter(cfg, maxSessions)
	if err != nil {
		controlProt.Clear()
		return nil, err
	}
	mtu := cfg.TunnelMTU
	if mtu == 0 {
		mtu = defaultTunnelMTU
	}
	pingInterval := cfg.PingInterval
	if pingInterval == 0 {
		pingInterval = defaultPingInterval
	}
	pingTimeout := cfg.PingTimeout
	if pingTimeout == 0 {
		pingTimeout = defaultPingTimeout
	}
	if pingInterval < time.Second || pingTimeout < time.Second ||
		pingInterval%time.Second != 0 || pingTimeout%time.Second != 0 ||
		pingInterval/time.Second > 65535 || pingTimeout/time.Second > 65535 {
		controlProt.Clear()
		return nil, ErrConfig
	}
	sessionQueue := cfg.SessionQueueSize
	if sessionQueue < 0 || sessionQueue > control.MaxDataQueueSize {
		controlProt.Clear()
		return nil, ErrConfig
	}
	if sessionQueue == 0 {
		sessionQueue = control.DefaultDataQueueSize
	}
	handshakeTimeout := cfg.HandshakeTimeout
	if handshakeTimeout == 0 {
		handshakeTimeout = candidateHandshakeLimit
	}
	rekeyInterval := cfg.RekeyInterval
	if rekeyInterval == 0 {
		rekeyInterval = defaultRekeyInterval
	} else if rekeyInterval < 0 {
		rekeyInterval = 0
	}
	if err := tlscontrol.ValidateServerPushBudget(routes, dns, hasIPv4, hasIPv6,
		cfg.RedirectIPv4, cfg.RedirectIPv6, pingInterval, pingTimeout, mtu); err != nil {
		controlProt.Clear()
		return nil, ErrConfig
	}

	tlsConfig, err := tlscontrol.NewServerTLSConfig(tlscontrol.ServerTLSConfigParams{
		Certificate: cfg.Certificate, ClientCAs: cfg.ClientCAs, ClientAuth: clientAuth,
		ClientFingerprints: cfg.ClientFingerprints, ClientCRL: cfg.ClientCRL,
		RequireClientPurpose: cfg.RequireClientPurpose,
	})
	if err != nil {
		controlProt.Clear()
		return nil, ErrConfig
	}
	cookies, err := newCookieEngine()
	if err != nil {
		controlProt.Clear()
		return nil, ErrConfig
	}

	return &Server{
		state:            stateIdle,
		done:             make(chan struct{}),
		tlsConfig:        tlsConfig,
		authMode:         authMode,
		authenticate:     authenticate,
		dupPolicy:        cfg.DuplicatePolicy,
		controlProt:      controlProt,
		cookies:          cookies,
		admission:        admission,
		pool:             pool,
		peerIDs:          newPeerIDPool(maxSessions),
		routes:           routes,
		dns:              dns,
		redirectIPv4:     cfg.RedirectIPv4,
		redirectIPv6:     cfg.RedirectIPv6,
		maxSessions:      maxSessions,
		network:          network,
		mtu:              mtu,
		sessionQueue:     sessionQueue,
		sessions:         make(map[uint64]*serverSession, min(maxSessions, 16)),
		byPeerID:         make(map[uint32]*serverSession, min(maxSessions, 16)),
		byIP:             make(map[netip.Addr]*serverSession, min(maxSessions*2, 16)),
		activeUsers:      make(map[string]int, min(maxSessions, 16)),
		tunnelWriteGate:  make(chan struct{}, 1),
		pingInterval:     pingInterval,
		pingTimeout:      pingTimeout,
		writeDeadline:    defaultWriteDeadline,
		candidateTimeout: handshakeTimeout,
		rekeyInterval:    rekeyInterval,
	}, nil
}

func usableHost(addr netip.Addr, bits int) bool {
	raw := addr.As4()
	mask := uint32(1)<<(32-bits) - 1
	host := binary.BigEndian.Uint32(raw[:]) & mask
	return host != 0 && host != mask
}

func validateListener(listener net.Listener) error {
	if isNil(listener) {
		return ErrConfig
	}
	addr := listener.Addr()
	if addr == nil {
		return ErrConfig
	}
	switch addr.Network() {
	case "tcp", "tcp4", "tcp6":
		return nil
	default:
		return ErrConfig
	}
}

func validateSocket(socket net.PacketConn) error {
	if isNil(socket) {
		return ErrConfig
	}
	addr := socket.LocalAddr()
	if addr == nil {
		return ErrConfig
	}
	switch addr.Network() {
	case "udp", "udp4", "udp6":
		return nil
	default:
		return ErrConfig
	}
}

func validateTunnel(packets tunnel.PacketConn) error {
	if isNil(packets) {
		return ErrConfig
	}
	return nil
}

func isNil(value any) bool {
	if value == nil {
		return true
	}
	v := reflect.ValueOf(value)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// Start accepts and serves authenticated sessions until ctx is canceled,
// Close is called, or an unrecoverable transport or tunnel failure occurs.
// It borrows packets and never closes it. Start may be called once; after it
// returns the server is closed and every worker goroutine has exited.
func (s *Server) Start(ctx context.Context, packets tunnel.PacketConn) error {
	if err := validateTunnel(packets); err != nil {
		return err
	}
	if ctx == nil {
		return ErrConfig
	}
	s.mu.Lock()
	switch s.state {
	case stateClosed:
		s.mu.Unlock()
		return ErrClosed
	case stateRunning:
		s.mu.Unlock()
		return ErrStarted
	}
	s.state = stateRunning
	runCtx, cancel := context.WithCancelCause(ctx)
	s.cancel = cancel
	s.mu.Unlock()

	watchDone := make(chan struct{})
	stopWatch := context.AfterFunc(runCtx, func() {
		_ = s.closeOwnedTransport()
		close(watchDone)
	})
	err := s.serve(runCtx, ctx, cancel, packets)
	cancel(err)
	if !stopWatch() {
		<-watchDone
	}
	closeErr := s.closeOwnedTransport()

	s.mu.Lock()
	if err == nil {
		err = ErrClosed
	}
	s.terminal = err
	s.closeErr = closeErr
	s.clearConfigLocked()
	s.state = stateClosed
	close(s.done)
	s.mu.Unlock()
	return err
}

func (s *Server) clearConfigLocked() {
	s.controlProt.Clear()
	if s.cookies != nil {
		s.cookies.clear()
	}
	s.tlsConfig = nil
	s.authenticate = nil
	s.listener = nil
	s.socket = nil
	s.cancel = nil
}

func (s *Server) closeOwnedTransport() error {
	s.closeOnce.Do(func() {
		var err error
		if s.listener != nil {
			err = s.listener.Close()
		}
		if s.socket != nil {
			err = errors.Join(err, s.socket.Close())
		}
		s.transportErr = err
	})
	return s.transportErr
}

// Close cancels admission and all active sessions, closes the owned listener
// or socket exactly once, and waits for the same cleanup result. It is
// idempotent and safe before Start and concurrently with Start.
func (s *Server) Close() error {
	s.mu.Lock()
	switch s.state {
	case stateIdle:
		s.state = stateClosed
		s.mu.Unlock()
		err := s.closeOwnedTransport()
		s.mu.Lock()
		s.closeErr = err
		s.terminal = ErrClosed
		s.clearConfigLocked()
		close(s.done)
		s.mu.Unlock()
		return err
	case stateRunning:
		cancel, done := s.cancel, s.done
		s.mu.Unlock()
		cancel(ErrClosed)
		<-done
	case stateClosed:
		done := s.done
		s.mu.Unlock()
		<-done
	}
	s.mu.Lock()
	err := s.closeErr
	s.mu.Unlock()
	return err
}

func (s *Server) candidateLimit() time.Duration {
	if s.candidateTimeout > 0 {
		return s.candidateTimeout
	}
	return candidateHandshakeLimit
}

func (s *Server) candidateContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, s.candidateLimit())
}

func (s *Server) candidateFailed(err error) {
	if s.candidateDone != nil {
		s.candidateDone(err)
	}
}

func (s *Server) serve(runCtx, parentCtx context.Context, cancel context.CancelCauseFunc, packets tunnel.PacketConn) error {
	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		s.readTunnelLoop(runCtx, cancel, packets)
	}()

	var serveErr error
	if s.network == "tcp" {
		serveErr = s.serveTCP(runCtx, packets)
	} else {
		serveErr = s.serveUDP(runCtx, packets)
	}
	if serveErr != nil {
		cancel(serveErr)
	} else {
		cancel(ErrClosed)
	}
	_ = s.closeOwnedTransport()
	s.sessionWG.Wait()
	<-tunnelDone

	if parentCtx != nil && parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	if cause := context.Cause(runCtx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	if serveErr != nil {
		return serveErr
	}
	if err := runCtx.Err(); err != nil {
		return err
	}
	return ErrClosed
}

func (s *Server) readTunnelLoop(ctx context.Context, cancel context.CancelCauseFunc, packets tunnel.PacketConn) {
	buffer := make([]byte, s.mtu)
	for {
		n, err := packets.ReadPacket(ctx, buffer)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, io.ErrShortBuffer) {
				continue
			}
			cancel(err)
			return
		}
		if n <= 0 || n > s.mtu {
			continue
		}
		s.routeFromTunnel(buffer[:n])
	}
}

func (s *Server) routeFromTunnel(packet []byte) {
	dst, ok := packetDestination(packet, s.mtu)
	if !ok {
		return
	}
	s.sessionsMu.RLock()
	sess := s.byIP[dst]
	s.sessionsMu.RUnlock()
	if sess == nil {
		return
	}
	sess.enqueueOutbound(packet)
}

func (s *Server) writeToTunnel(ctx context.Context, packets tunnel.PacketConn, plain []byte) error {
	select {
	case s.tunnelWriteGate <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.tunnelWriteGate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	return packets.WritePacket(ctx, plain)
}

func (s *Server) hasSessionCapacity() bool {
	s.sessionsMu.RLock()
	ok := s.reservedCount < s.maxSessions
	s.sessionsMu.RUnlock()
	return ok
}

func (s *Server) activeSessionCount() int {
	s.sessionsMu.RLock()
	n := len(s.sessions)
	s.sessionsMu.RUnlock()
	return n
}

func (s *Server) admitReservation(identity tlscontrol.ServerIdentity) (tlscontrol.ServerAssignment, addressLease, func(), error) {
	s.sessionsMu.Lock()
	if s.reservedCount >= s.maxSessions {
		s.sessionsMu.Unlock()
		return tlscontrol.ServerAssignment{}, addressLease{}, nil, errors.Join(tlscontrol.ErrAuth, ErrPoolExhausted)
	}
	if s.dupPolicy == DuplicateReject && s.activeUsers[identity.UserID] > 0 {
		s.sessionsMu.Unlock()
		return tlscontrol.ServerAssignment{}, addressLease{}, nil, errors.Join(tlscontrol.ErrAuth, ErrDuplicateIdentity)
	}
	peerID, err := s.peerIDs.Allocate()
	if err != nil {
		s.sessionsMu.Unlock()
		return tlscontrol.ServerAssignment{}, addressLease{}, nil, errors.Join(tlscontrol.ErrAuth, ErrPoolExhausted)
	}
	lease, err := s.pool.Allocate()
	if err != nil {
		s.peerIDs.Release(peerID)
		s.sessionsMu.Unlock()
		return tlscontrol.ServerAssignment{}, addressLease{}, nil, errors.Join(tlscontrol.ErrAuth, ErrPoolExhausted)
	}
	s.reservedCount++
	s.activeUsers[identity.UserID]++
	s.sessionsMu.Unlock()

	var releaseOnce sync.Once
	release := func() {
		releaseOnce.Do(func() {
			// Follow the same lock order as allocation (sessionsMu -> pool/peerIDs)
			// so capacity, activeUsers, peer IDs and IP leases release atomically.
			s.sessionsMu.Lock()
			s.pool.Release(lease)
			s.peerIDs.Release(peerID)
			if s.reservedCount > 0 {
				s.reservedCount--
			}
			if count := s.activeUsers[identity.UserID]; count <= 1 {
				delete(s.activeUsers, identity.UserID)
			} else {
				s.activeUsers[identity.UserID] = count - 1
			}
			s.sessionsMu.Unlock()
		})
	}
	assignment := tlscontrol.ServerAssignment{
		PeerID:       peerID,
		Tunnel:       lease.tunnelConfig(uint16(s.mtu)).WithNetworkOptions(s.routes, s.dns),
		RedirectIPv4: s.redirectIPv4,
		RedirectIPv6: s.redirectIPv6,
	}
	return assignment, lease, release, nil
}

func (s *Server) registerSession(sess *serverSession) {
	s.sessionsMu.Lock()
	s.nextSessionID++
	sess.id = s.nextSessionID
	s.sessions[sess.id] = sess
	s.byPeerID[sess.peerID] = sess
	if sess.lease.IPv4.IsValid() {
		s.byIP[sess.lease.IPv4.Addr()] = sess
	}
	if sess.lease.IPv6.IsValid() {
		s.byIP[sess.lease.IPv6.Addr()] = sess
	}
	s.sessionsMu.Unlock()
}

// unrouteSession immediately stops tunnel routing and outbound enqueueing for
// sess while retaining reservedCount, activeUsers, peerID and address leases
// until all session workers have exited.
func (s *Server) unrouteSession(sess *serverSession) {
	sess.markOutboundClosed()
	s.sessionsMu.Lock()
	if s.sessions[sess.id] == sess {
		delete(s.sessions, sess.id)
	}
	if s.byPeerID[sess.peerID] == sess {
		delete(s.byPeerID, sess.peerID)
	}
	if sess.lease.IPv4.IsValid() && s.byIP[sess.lease.IPv4.Addr()] == sess {
		delete(s.byIP, sess.lease.IPv4.Addr())
	}
	if sess.lease.IPv6.IsValid() && s.byIP[sess.lease.IPv6.Addr()] == sess {
		delete(s.byIP, sess.lease.IPv6.Addr())
	}
	s.sessionsMu.Unlock()
}

func (s *Server) serverOptions(network string, admit func(tlscontrol.ServerIdentity) (tlscontrol.ServerAssignment, func(), error)) tlscontrol.ServerOptions {
	return tlscontrol.ServerOptions{
		TLS:          s.tlsConfig,
		Network:      network,
		TunnelMTU:    s.mtu,
		PingInterval: s.pingInterval,
		PingTimeout:  s.pingTimeout,
		AuthMode:     s.authMode,
		Authenticate: s.authenticate,
		Admit:        admit,
	}
}

func (s *Server) serverRekeyOptions(network string) tlscontrol.ServerOptions {
	return tlscontrol.ServerOptions{
		TLS:          s.tlsConfig,
		Network:      network,
		TunnelMTU:    s.mtu,
		PingInterval: s.pingInterval,
		PingTimeout:  s.pingTimeout,
		AuthMode:     s.authMode,
		Authenticate: s.authenticate,
	}
}

func packetDestination(packet []byte, mtu int) (netip.Addr, bool) {
	if len(packet) < 20 || len(packet) > mtu || !data.IsIP(packet) {
		return netip.Addr{}, false
	}
	switch packet[0] >> 4 {
	case 4:
		var dst [4]byte
		copy(dst[:], packet[16:20])
		return netip.AddrFrom4(dst), true
	case 6:
		if len(packet) < 40 {
			return netip.Addr{}, false
		}
		var dst [16]byte
		copy(dst[:], packet[24:40])
		return netip.AddrFrom16(dst), true
	default:
		return netip.Addr{}, false
	}
}

func isTransientNetError(err error) bool {
	if err == nil || errors.Is(err, net.ErrClosed) {
		return false
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var temp interface{ Temporary() bool }
	return errors.As(err, &temp) && temp.Temporary()
}
