package server

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"sync"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	tunnelMTU            = 1500
	defaultPingInterval  = 10 * time.Second
	defaultPingTimeout   = 60 * time.Second
	defaultWriteDeadline = 5 * time.Second
	admissionTime        = 15 * time.Second
	// candidateHandshakeLimit allows the initial reliable retry points
	// (2 s, then 6 s cumulative) before releasing one abandoned candidate,
	// leaving time in the bounded 15 s admission window for a fresh peer.
	candidateHandshakeLimit = 8 * time.Second
)

var (
	// ErrConfig reports invalid configuration, addresses or borrowed I/O.
	ErrConfig = errors.New("invalid OpenVPN server configuration")
	// ErrClosed reports an operation on a permanently closed server.
	ErrClosed = errors.New("OpenVPN server is closed")
	// ErrStarted reports a second Start call.
	ErrStarted = errors.New("OpenVPN server already started")
	// ErrAdmissionTimeout reports that no session completed within the
	// bounded admission window. The server is fully closed when it returns.
	ErrAdmissionTimeout = errors.New("OpenVPN server admission deadline exceeded")
	// ErrPeerTimeout reports that authenticated peer traffic stopped within
	// the bounded dead-peer interval.
	ErrPeerTimeout = errors.New("OpenVPN server peer timed out")
	// ErrRekeyUnsupported reports a soft-reset/rekey request whose session ID
	// matched in A02. Plain outer control does not cryptographically
	// authenticate that reset; this experimental slice closes on it.
	ErrRekeyUnsupported = errors.New("OpenVPN server rekey is not supported")
)

type state uint8

const (
	stateIdle state = iota
	stateRunning
	stateClosed
)

// Server owns one listener or UDP socket after successful construction.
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
	network      string
	gateway      netip.Addr
	clientIP     netip.Addr
	prefix       netip.Prefix
	listener     net.Listener
	socket       net.PacketConn
	closeOnce    sync.Once
	transportErr error

	// Fixed A02 timing defaults; package tests may shorten them without
	// exposing tunable timeout configuration in the public contract.
	pingInterval     time.Duration
	pingTimeout      time.Duration
	writeDeadline    time.Duration
	candidateTimeout time.Duration
	// candidateDone is an optional package-private test synchronization point
	// invoked after a failed candidate releases its reservation.
	candidateDone func(error)
	// identityDone is an optional package-private test synchronization point
	// invoked after a candidate completes authentication and negotiation.
	identityDone func(tlscontrol.ServerIdentity)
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
	gateway, clientIP, prefix, err := validateAddresses(cfg)
	if err != nil {
		return nil, err
	}
	authMode, clientAuth, authenticate, err := serverAuthConfig(cfg)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := tlscontrol.NewServerTLSConfig(tlscontrol.ServerTLSConfigParams{
		Certificate: cfg.Certificate, ClientCAs: cloneCA(cfg.ClientCAs), ClientAuth: clientAuth,
		ClientFingerprints: cfg.ClientFingerprints, ClientCRL: cfg.ClientCRL,
		RequireClientPurpose: cfg.RequireClientPurpose,
	})
	if err != nil {
		return nil, ErrConfig
	}
	return &Server{
		state: stateIdle, done: make(chan struct{}), tlsConfig: tlsConfig,
		authMode: authMode, authenticate: authenticate,
		network: network, gateway: gateway, clientIP: clientIP, prefix: prefix,
		pingInterval: defaultPingInterval, pingTimeout: defaultPingTimeout,
		writeDeadline: defaultWriteDeadline, candidateTimeout: candidateHandshakeLimit,
	}, nil
}

func validateAddresses(cfg Config) (netip.Addr, netip.Addr, netip.Prefix, error) {
	gateway, clientIP, prefix := cfg.Gateway.Addr(), cfg.ClientIP, cfg.Gateway
	if !prefix.IsValid() || !prefix.Addr().Is4() || prefix.Addr().Is4In6() ||
		prefix.Addr().Zone() != "" || prefix.Bits() < 1 || prefix.Bits() > 30 {
		return netip.Addr{}, netip.Addr{}, netip.Prefix{}, ErrConfig
	}
	if !gateway.Is4() || gateway.Is4In6() || gateway.Zone() != "" ||
		!clientIP.Is4() || clientIP.Is4In6() || clientIP.Zone() != "" ||
		gateway == clientIP {
		return netip.Addr{}, netip.Addr{}, netip.Prefix{}, ErrConfig
	}
	network := prefix.Masked()
	if !network.Contains(gateway) || !network.Contains(clientIP) ||
		!usableHost(gateway, prefix.Bits()) || !usableHost(clientIP, prefix.Bits()) {
		return netip.Addr{}, netip.Addr{}, netip.Prefix{}, ErrConfig
	}
	return gateway, clientIP, prefix, nil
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

// Start admits and serves one session until it ends, the context is
// canceled, or Close is called. It borrows packets and never closes it.
// Start may be called once; after it returns the server is closed.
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
	err := s.serve(runCtx, ctx, packets)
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

// Close cancels admission or forwarding, closes the owned listener or socket
// exactly once, and waits for the same cleanup result. It is idempotent and
// safe before Start and concurrently with Start.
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

func (s *Server) candidateContext(admissionCtx context.Context) (context.Context, context.CancelFunc) {
	limit := s.candidateTimeout
	if limit <= 0 {
		limit = candidateHandshakeLimit
	}
	return context.WithTimeout(admissionCtx, limit)
}

func (s *Server) candidateFailed(err error) {
	if s.candidateDone != nil {
		s.candidateDone(err)
	}
}

func (s *Server) serve(runCtx, parentCtx context.Context, packets tunnel.PacketConn) error {
	admissionCtx, cancelAdmission := context.WithTimeout(runCtx, admissionTime)
	defer cancelAdmission()
	if s.network == "tcp" {
		return s.serveTCP(runCtx, parentCtx, admissionCtx, packets)
	}
	return s.serveUDP(runCtx, parentCtx, admissionCtx, packets)
}

func (s *Server) serverOptions(network string) tlscontrol.ServerOptions {
	return tlscontrol.ServerOptions{
		TLS: s.tlsConfig, Network: network, Gateway: s.gateway, ClientIP: s.clientIP,
		Prefix: s.prefix, PeerID: 0, TunnelMTU: tunnelMTU,
		PingInterval: s.pingInterval, PingTimeout: s.pingTimeout,
		AuthMode: s.authMode, Authenticate: s.authenticate,
	}
}

func admissionResult(parentCtx, runCtx, admissionCtx context.Context) error {
	if parentCtx != nil && parentCtx.Err() != nil {
		return parentCtx.Err()
	}
	if cause := context.Cause(runCtx); cause != nil && !errors.Is(cause, context.Canceled) {
		return cause
	}
	if admissionCtx != nil && errors.Is(context.Cause(admissionCtx), context.DeadlineExceeded) {
		return ErrAdmissionTimeout
	}
	if err := runCtx.Err(); err != nil {
		return err
	}
	return nil
}
