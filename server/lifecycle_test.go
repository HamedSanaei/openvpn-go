package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestConstructorValidationAndOwnership(t *testing.T) {
	pki := testPKI(t)
	valid := testServerConfig(t, pki)

	t.Run("address matrix", func(t *testing.T) {
		for _, edit := range []func(*Config){
			func(c *Config) { c.Gateway = netip.Prefix{} },
			func(c *Config) { c.Gateway = netip.MustParsePrefix("fd00::1/64") },
			func(c *Config) { c.Gateway = netip.MustParsePrefix("::ffff:10.49.0.1/120") },
			func(c *Config) { c.ClientIP = netip.MustParseAddr("::ffff:10.49.0.2") },
			func(c *Config) { c.Gateway = netip.MustParsePrefix("10.49.0.0/24") },
			func(c *Config) { c.ClientIP = netip.MustParseAddr("10.49.0.255") },
			func(c *Config) { c.Gateway = netip.MustParsePrefix("10.49.0.1/32") },
			func(c *Config) { c.Gateway = netip.MustParsePrefix("10.49.0.1/31") },
			func(c *Config) { c.ClientIP = netip.MustParseAddr("10.50.0.2") },
			func(c *Config) { c.ClientIP = netip.MustParseAddr("10.49.0.1") },
			func(c *Config) { c.Gateway = netip.PrefixFrom(netip.MustParseAddr("10.49.0.1"), 0) },
		} {
			cfg := valid
			edit(&cfg)
			listener := newCountedListener(t)
			if _, err := NewTCP(cfg, listener); !errors.Is(err, ErrConfig) {
				t.Fatalf("NewTCP error = %v", err)
			}
			if listener.closes.Load() != 0 {
				t.Fatal("constructor failure closed the caller's listener")
			}
		}
	})

	t.Run("trust and identity", func(t *testing.T) {
		other := testPKI(t)
		emptyPool := x509.NewCertPool()
		goodPool := valid.ClientCAs
		otherCert, err := tls.X509KeyPair(pki.Server.Certificate, other.Server.PrivateKey)
		if err != nil {
			// Different keys do not form a pair; build the mismatched material directly.
			block, _ := pem.Decode(pki.Server.Certificate)
			otherBlock, _ := pem.Decode(other.Server.PrivateKey)
			if block == nil || otherBlock == nil {
				t.Fatal("test PKI PEM")
			}
			key, err := x509.ParsePKCS8PrivateKey(otherBlock.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			otherCert = tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}
		}
		for _, cfg := range []Config{
			func() Config { c := valid; c.ClientCAs = nil; return c }(),
			func() Config { c := valid; c.ClientCAs = emptyPool; return c }(),
			func() Config { c := valid; c.Certificate = tls.Certificate{}; return c }(),
			func() Config { c := valid; c.Certificate = otherCert; return c }(),
			func() Config {
				c := valid
				c.Certificate = valid.Certificate
				c.Certificate.Certificate = append([][]byte{{1, 2, 3}}, c.Certificate.Certificate...)
				return c
			}(),
		} {
			if _, err := NewTCP(cfg, newCountedListener(t)); !errors.Is(err, ErrConfig) {
				t.Fatalf("NewTCP error = %v", err)
			}
		}
		cfg := valid
		cfg.ClientCAs = goodPool
		if _, err := NewTCP(cfg, newCountedListener(t)); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("socket contracts", func(t *testing.T) {
		var nilTCP *net.TCPListener
		if _, err := NewTCP(valid, nilTCP); !errors.Is(err, ErrConfig) {
			t.Fatal(err)
		}
		var nilUDP *net.UDPConn
		if _, err := NewUDP(valid, nilUDP); !errors.Is(err, ErrConfig) {
			t.Fatal(err)
		}
		unix, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close()
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer udp.Close()
		// Wrong transport families are rejected without closing the socket.
		if _, err := NewUDP(valid, &listenerPacketConn{listener: unix}); !errors.Is(err, ErrConfig) {
			t.Fatal("TCP listener accepted as UDP socket")
		}
		if _, err := NewTCP(valid, &packetListener{conn: udp}); !errors.Is(err, ErrConfig) {
			t.Fatal("UDP socket accepted as TCP listener")
		}
	})

	t.Run("close before start and idempotence", func(t *testing.T) {
		listener := newCountedListener(t)
		server, err := NewTCP(valid, listener)
		if err != nil {
			t.Fatal(err)
		}
		device := &countedTunnel{PacketConn: testkitPacketPipeDevice(t)}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		if listener.closes.Load() != 1 {
			t.Fatalf("listener closes = %d", listener.closes.Load())
		}
		if err := server.Start(t.Context(), device); !errors.Is(err, ErrClosed) {
			t.Fatalf("Start after Close = %v", err)
		}
		if device.closes.Load() != 0 {
			t.Fatal("server closed borrowed tunnel")
		}
	})
}

func TestLifecycleCancellationAndSingleStart(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	listener := newCountedListener(t)
	server, err := NewTCP(cfg, listener)
	if err != nil {
		t.Fatal(err)
	}
	device := &countedTunnel{PacketConn: testkitPacketPipeDevice(t)}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- server.Start(ctx, device) }()
	time.Sleep(20 * time.Millisecond)
	if err := server.Start(t.Context(), device); !errors.Is(err, ErrStarted) {
		t.Fatalf("concurrent Start = %v", err)
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatalf("Start after cancellation = %v", err)
	}
	if listener.closes.Load() != 1 {
		t.Fatalf("listener closes = %d", listener.closes.Load())
	}
	if device.closes.Load() != 0 {
		t.Fatal("server closed borrowed tunnel")
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if listener.closes.Load() != 1 {
		t.Fatalf("repeated Close closed listener %d times", listener.closes.Load())
	}
}

func TestCloseDuringAdmissionStalledTCPAndUDP(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			var listener net.Listener
			var socket net.PacketConn
			var server *Server
			var err error
			var address string
			if network == "tcp" {
				listener, err = net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				address = listener.Addr().String()
				server, err = NewTCP(cfg, listener)
			} else {
				socket, err = net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				address = socket.LocalAddr().String()
				server, err = NewUDP(cfg, socket)
			}
			if err != nil {
				t.Fatal(err)
			}
			device := testkitPacketPipeDevice(t)
			done := make(chan error, 1)
			go func() { done <- server.Start(t.Context(), device) }()
			var conn net.Conn
			if network == "tcp" {
				var err error
				conn, err = net.Dial("tcp4", address)
				if err != nil {
					t.Fatal(err)
				}
				// A partial TCP frame holds admission without a valid reset.
				if _, err := conn.Write([]byte{0, 50, 1}); err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
			} else {
				peer, err := net.Dial("udp4", address)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := peer.Write([]byte("not an OpenVPN reset")); err != nil {
					t.Fatal(err)
				}
				defer peer.Close()
			}
			time.Sleep(30 * time.Millisecond)
			if err := server.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, ErrClosed) {
					t.Fatalf("Start = %v", err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("Start did not unblock after Close")
			}
			if err := server.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFailedTLSAdmissionAllowsNextCandidate(t *testing.T) {
	pki := testPKI(t)
	other := testPKI(t)
	cfg := testServerConfig(t, pki)
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewTCP(cfg, listener)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	device := testkitPacketPipeDevice(t)
	defer device.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- server.Start(ctx, device) }()

	badCfg := testClientConfig(pki, "tcp", uint16(listener.Addr().(*net.TCPAddr).Port))
	badCfg.TLS.CA = other.CA
	badCfg.HandshakeTimeout = 2 * time.Second
	badClient, err := client.New(badCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := badClient.Connect(t.Context()); err == nil {
		t.Fatal("wrong-CA client was accepted")
	}
	_ = badClient.Close()
	goodCfg := testClientConfig(pki, "tcp", uint16(listener.Addr().(*net.TCPAddr).Port))
	good, err := client.New(goodCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer good.Close()
	if err := good.Connect(t.Context()); err != nil {
		t.Fatalf("valid candidate after failed admission: %v", err)
	}
	cancel()
	if err := <-done; err == nil {
		t.Fatal("Start returned nil")
	}
}

type countedListener struct {
	net.Listener
	closes atomic.Int32
}

func newCountedListener(t *testing.T) *countedListener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return &countedListener{Listener: listener}
}

func (l *countedListener) Close() error {
	l.closes.Add(1)
	return l.Listener.Close()
}

type countedTunnel struct {
	tunnel.PacketConn
	closes atomic.Int32
}

func (c *countedTunnel) Close() error {
	c.closes.Add(1)
	return c.PacketConn.Close()
}

type listenerPacketConn struct {
	listener net.Listener
}

func (l *listenerPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return 0, nil, io.EOF }
func (l *listenerPacketConn) WriteTo(p []byte, a net.Addr) (int, error) {
	return 0, io.EOF
}
func (l *listenerPacketConn) Close() error { return nil }
func (l *listenerPacketConn) LocalAddr() net.Addr {
	return l.listener.Addr()
}
func (l *listenerPacketConn) SetDeadline(time.Time) error      { return nil }
func (l *listenerPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (l *listenerPacketConn) SetWriteDeadline(time.Time) error { return nil }

type packetListener struct {
	conn net.PacketConn
}

func (p *packetListener) Accept() (net.Conn, error) { return nil, io.EOF }
func (p *packetListener) Close() error              { return nil }
func (p *packetListener) Addr() net.Addr            { return p.conn.LocalAddr() }

func testkitPacketPipeDevice(t *testing.T) tunnel.PacketConn {
	t.Helper()
	device, app := testkit.PacketPipe(1, transport.DefaultPacketSize)
	t.Cleanup(func() {
		device.Close()
		app.Close()
	})
	return device
}
