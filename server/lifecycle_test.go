package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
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
		server, err := NewTCP(cfg, newCountedListener(t))
		if err != nil {
			t.Fatal(err)
		}
		if err := server.Close(); err != nil {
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
	select {
	case <-listener.ready:
	case <-time.After(2 * time.Second):
		t.Fatal("Start did not enter Accept")
	}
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

func waitCandidateRelease(t *testing.T, errs <-chan error, want error) {
	t.Helper()
	select {
	case err := <-errs:
		if !errors.Is(err, want) {
			t.Fatalf("candidate error = %v, want %v", err, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("candidate did not release; want %v", want)
	}
}

func TestAbandonedCandidateReleasesAndFreshPeerConnects(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			pki := testPKI(t)
			server, port, device, app := startTestServer(t, network, testServerConfig(t, pki))
			server.candidateTimeout = 150 * time.Millisecond
			candidateErrs := make(chan error, 4)
			server.candidateDone = func(err error) { candidateErrs <- err }
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- server.Start(ctx, device) }()
			address := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
			stale, err := net.Dial(network+"4", address)
			if err != nil {
				t.Fatal(err)
			}
			defer stale.Close()
			frame := plainClientResetFrame(t, wire.SessionID{7})
			if network == "tcp" {
				framed := make([]byte, 2+len(frame))
				binary.BigEndian.PutUint16(framed, uint16(len(frame)))
				copy(framed[2:], frame)
				if _, err := stale.Write(framed); err != nil {
					t.Fatal(err)
				}
			} else if _, err := stale.Write(frame); err != nil {
				t.Fatal(err)
			}
			waitCandidateRelease(t, candidateErrs, context.DeadlineExceeded)
			if network == "udp" {
				// A delayed retransmission from the retired peer is bounded by
				// the same candidate deadline and cannot extend admission.
				if _, err := stale.Write(frame); err != nil {
					t.Fatal(err)
				}
				waitCandidateRelease(t, candidateErrs, context.DeadlineExceeded)
			}
			_ = stale.Close()

			goodCfg := testClientConfig(pki, network, port)
			goodCfg.HandshakeTimeout = 2 * time.Second
			good, err := client.New(goodCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer good.Close()
			if err := good.Connect(t.Context()); err != nil {
				t.Fatalf("fresh candidate after abandoned admission: %v", err)
			}
			clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
			defer clientDevice.Close()
			defer clientApp.Close()
			runCtx, runCancel := context.WithCancel(ctx)
			defer runCancel()
			go func() { _ = good.Run(runCtx, clientDevice) }()
			if err := clientApp.WritePacket(t.Context(), ipv4Packet("10.49.0.2", "10.49.0.1", []byte("fresh"))); err != nil {
				t.Fatal(err)
			}
			readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
			buf := make([]byte, 2048)
			n, err := app.ReadPacket(readCtx, buf)
			readCancel()
			if err != nil || string(buf[20:n]) != "fresh" {
				t.Fatalf("fresh candidate payload = %d %v", n, err)
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})
	}
}

func parseTestCertificate(t *testing.T, data []byte) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("invalid test certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func addTestCA(t *testing.T, pool *x509.CertPool, ca []byte) {
	t.Helper()
	pool.AddCert(parseTestCertificate(t, ca))
}

func verifyFixtureClient(t *testing.T, caPEM []byte, identity testkit.Identity, want string, wantInvalid error) {
	t.Helper()
	roots := x509.NewCertPool()
	addTestCA(t, roots, caPEM)
	leaf := parseTestCertificate(t, identity.Certificate)
	_, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: time.Now(),
	})
	if want == "" {
		if err != nil {
			t.Fatalf("expected valid fixture client: %v", err)
		}
		return
	}
	if err == nil {
		t.Fatalf("fixture client unexpectedly verified: %s", want)
	}
	switch want {
	case "unknown authority":
		var unknown x509.UnknownAuthorityError
		if !errors.As(err, &unknown) {
			t.Fatalf("fixture client error = %v, want unknown authority", err)
		}
	case "certificate invalid":
		var invalid x509.CertificateInvalidError
		wantInvalidErr := wantInvalid.(*x509.CertificateInvalidError)
		if !errors.As(err, &invalid) || invalid.Reason != wantInvalidErr.Reason {
			t.Fatalf("fixture client error = %v, want %v", err, wantInvalidErr.Reason)
		}
	}
}

func startTestServer(t *testing.T, network string, cfg Config) (*Server, uint16, *countedTunnel, tunnel.PacketConn) {
	t.Helper()
	var server *Server
	var port uint16
	var err error
	if network == "tcp" {
		listener, listenErr := net.Listen("tcp4", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		port = uint16(listener.Addr().(*net.TCPAddr).Port)
		server, err = NewTCP(cfg, listener)
	} else {
		socket, listenErr := net.ListenPacket("udp4", "127.0.0.1:0")
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		port = uint16(socket.LocalAddr().(*net.UDPAddr).Port)
		server, err = NewUDP(cfg, socket)
	}
	if err != nil {
		t.Fatal(err)
	}
	deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = app.Close()
	})
	device := &countedTunnel{PacketConn: deviceRaw}
	t.Cleanup(func() { server.Close() })
	return server, port, device, app
}

func TestServerRejectsUnauthorizedTLSAndAcceptsNextCandidate(t *testing.T) {
	pki := testPKI(t)
	other := testPKI(t)
	expired := testkit.NewPKIWithClient(t, func(c *x509.Certificate) {
		c.NotBefore = time.Now().Add(-2 * time.Hour)
		c.NotAfter = time.Now().Add(-time.Hour)
	})
	serverEKU := testkit.NewPKIWithClient(t, func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	})
	verifyFixtureClient(t, pki.CA, pki.Client, "", nil)
	verifyFixtureClient(t, pki.CA, other.Client, "unknown authority", nil)
	verifyFixtureClient(t, expired.CA, expired.Client, "certificate invalid", &x509.CertificateInvalidError{Reason: x509.Expired})
	verifyFixtureClient(t, serverEKU.CA, serverEKU.Client, "certificate invalid", &x509.CertificateInvalidError{Reason: x509.IncompatibleUsage})
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			serverCfg := testServerConfig(t, pki)
			addTestCA(t, serverCfg.ClientCAs, expired.CA)
			addTestCA(t, serverCfg.ClientCAs, serverEKU.CA)
			server, port, device, serverApp := startTestServer(t, network, serverCfg)
			candidateErrs := make(chan error, 4)
			server.candidateDone = func(err error) { candidateErrs <- err }
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- server.Start(ctx, device) }()

			cases := []struct {
				name string
				edit func(*client.Config)
			}{
				{"wrong_client_ca", func(c *client.Config) {
					c.TLS.CA, c.TLS.Certificate, c.TLS.PrivateKey = pki.CA, other.Client.Certificate, other.Client.PrivateKey
				}},
				{"no_client_certificate", func(c *client.Config) {
					c.TLS.Certificate, c.TLS.PrivateKey = nil, nil
					c.TLS.AllowPasswordOnly = true
					c.Credentials = &client.Credentials{Username: "test", Password: "test"}
				}},
				{"expired_client_certificate", func(c *client.Config) {
					c.TLS.CA, c.TLS.Certificate, c.TLS.PrivateKey = pki.CA, expired.Client.Certificate, expired.Client.PrivateKey
				}},
				{"server_only_client_eku", func(c *client.Config) {
					c.TLS.CA, c.TLS.Certificate, c.TLS.PrivateKey = pki.CA, serverEKU.Client.Certificate, serverEKU.Client.PrivateKey
				}},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					cfg := testClientConfig(pki, network, port)
					tc.edit(&cfg)
					bad, err := client.New(cfg)
					if err != nil {
						t.Fatal(err)
					}
					attemptCtx, cancelAttempt := context.WithCancel(t.Context())
					connectDone := make(chan error, 1)
					go func() { connectDone <- bad.Connect(attemptCtx) }()
					var serverErr error
					select {
					case serverErr = <-candidateErrs:
					case <-time.After(3 * time.Second):
						cancelAttempt()
						_ = bad.Close()
						t.Fatal("server did not reject the unauthorized candidate")
					}
					if !errors.Is(serverErr, tlscontrol.ErrCertificate) {
						cancelAttempt()
						_ = bad.Close()
						t.Fatalf("server rejection error = %v, want certificate rejection", serverErr)
					}
					cancelAttempt()
					select {
					case connectErr := <-connectDone:
						if connectErr == nil {
							t.Fatal("unauthorized client reported a successful connection")
						}
					case <-time.After(2 * time.Second):
						t.Fatal("unauthorized client did not stop after cancellation")
					}
					if _, ok := bad.ControlInfo(); ok {
						t.Fatal("unauthorized client published control info")
					}
					if _, ok := bad.ActiveEndpoint(); ok {
						t.Fatal("unauthorized client published an active endpoint")
					}
					_ = bad.Close()
					if device.closes.Load() != 0 {
						t.Fatal("server closed borrowed tunnel on rejected admission")
					}
				})
			}

			good, err := client.New(testClientConfig(pki, network, port))
			if err != nil {
				t.Fatal(err)
			}
			defer good.Close()
			if err := good.Connect(t.Context()); err != nil {
				t.Fatalf("valid candidate after rejected admissions: %v", err)
			}
			clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
			defer clientDevice.Close()
			defer clientApp.Close()
			runCtx, runCancel := context.WithCancel(ctx)
			defer runCancel()
			go func() { _ = good.Run(runCtx, clientDevice) }()
			if err := clientApp.WritePacket(t.Context(), ipv4Packet("10.49.0.2", "10.49.0.1", []byte("accepted"))); err != nil {
				t.Fatal(err)
			}
			readCtx, readCancel := context.WithTimeout(t.Context(), 3*time.Second)
			buf := make([]byte, 2048)
			n, err := serverApp.ReadPacket(readCtx, buf)
			readCancel()
			if err != nil || string(buf[20:n]) != "accepted" {
				t.Fatalf("good candidate forwarding = %d %v", n, err)
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
		})
	}
}

type countedListener struct {
	net.Listener
	closes atomic.Int32
	ready  chan struct{}
	once   sync.Once
}

func newCountedListener(t *testing.T) *countedListener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c := &countedListener{Listener: listener, ready: make(chan struct{})}
	t.Cleanup(func() { _ = listener.Close() })
	return c
}

func (l *countedListener) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.ready) })
	return l.Listener.Accept()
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
