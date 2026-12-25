package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
)

type runningAuthServer struct {
	server *Server
	cancel context.CancelFunc
	done   <-chan error
	joined atomic.Bool
}

func (r *runningAuthServer) stop(t *testing.T, want error) {
	t.Helper()
	if !r.joined.CompareAndSwap(false, true) {
		return
	}
	if r.cancel != nil {
		r.cancel()
	}
	select {
	case err := <-r.done:
		if want != nil {
			if !errors.Is(err, want) {
				t.Fatalf("server shutdown = %v, want %v", err, want)
			}
		} else if err == nil {
			t.Fatal("server Start returned nil")
		}
		if closeErr := r.server.Close(); closeErr != nil {
			t.Fatalf("server Close: %v", closeErr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server Start did not finish within 5s")
	}
}

func authTestServer(t *testing.T, network string, cfg Config) (*Server, uint16) {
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
	return server, port
}

func closeServerBounded(t *testing.T, server *Server, cancel context.CancelFunc, done <-chan error, want error, joined *atomic.Bool, emergency func()) {
	t.Helper()
	closeResult := make(chan error, 1)
	go func() { closeResult <- server.Close() }()
	var closeErr error
	select {
	case closeErr = <-closeResult:
	case <-time.After(5 * time.Second):
		if cancel != nil {
			cancel()
		}
		if emergency != nil {
			emergency()
		}
		if joined != nil {
			joined.Store(true)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		t.Fatalf("server Close did not finish within 5s")
	}
	var startErr error
	select {
	case startErr = <-done:
	case <-time.After(5 * time.Second):
		if cancel != nil {
			cancel()
		}
		if emergency != nil {
			emergency()
		}
		if joined != nil {
			joined.Store(true)
		}
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
		t.Fatalf("server Start did not finish within 5s after Close")
	}
	if joined != nil {
		joined.Store(true)
	}
	if closeErr != nil {
		t.Fatalf("server Close: %v", closeErr)
	}
	if want != nil {
		if !errors.Is(startErr, want) {
			t.Fatalf("server terminal = %v, want %v", startErr, want)
		}
	} else if startErr == nil {
		t.Fatal("server Start returned nil")
	}
}

func (r *runningAuthServer) closeBounded(t *testing.T, want error, emergency func()) {
	t.Helper()
	closeServerBounded(t, r.server, r.cancel, r.done, want, &r.joined, emergency)
}

func startAuthTestServer(t *testing.T, server *Server, device transport.PacketConn) *runningAuthServer {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- server.Start(ctx, device) }()
	running := &runningAuthServer{server: server, cancel: cancel, done: done}
	t.Cleanup(func() {
		if !running.joined.CompareAndSwap(false, true) {
			return
		}
		cancel()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("server Start returned nil during cleanup")
			}
			if closeErr := server.Close(); closeErr != nil {
				t.Errorf("server Close during cleanup: %v", closeErr)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("server Start did not finish during cleanup")
		}
	})
	return running
}

func passwordClientConfig(pki testkit.PKI, network string, port uint16, username, password string, certificate bool) client.Config {
	cfg := testClientConfig(pki, network, port)
	cfg.Credentials = &client.Credentials{Username: username, Password: password}
	if !certificate {
		cfg.TLS.Certificate, cfg.TLS.PrivateKey = nil, nil
		cfg.TLS.AllowPasswordOnly = true
	}
	return cfg
}

func connectAndCheckPayload(t *testing.T, cfg client.Config, serverApp transport.PacketConn) func() {
	t.Helper()
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(t.Context()); err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	ctx, cancel := context.WithCancel(t.Context())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		_ = c.Run(ctx, clientDevice)
	}()
	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(func() {
			cancel()
			select {
			case <-runDone:
				if err := c.Close(); err != nil {
					t.Errorf("client Close: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("client Run did not finish within 5s")
			}
			_ = clientDevice.Close()
			_ = clientApp.Close()
		})
	}
	t.Cleanup(stop)
	if err := clientApp.WritePacket(t.Context(), ipv4Packet("10.49.0.2", "10.49.0.1", []byte("auth-ok"))); err != nil {
		t.Fatal(err)
	}
	readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
	buf := make([]byte, 2048)
	n, err := serverApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || n < 20 || string(buf[20:n]) != "auth-ok" {
		t.Fatalf("payload after auth = %d %v", n, err)
	}
	if err := serverApp.WritePacket(t.Context(), ipv4Packet("10.49.0.1", "10.49.0.2", []byte("auth-reply"))); err != nil {
		t.Fatal(err)
	}
	readCtx, readCancel = context.WithTimeout(t.Context(), 2*time.Second)
	n, err = clientApp.ReadPacket(readCtx, buf)
	readCancel()
	if err != nil || n < 20 || string(buf[20:n]) != "auth-reply" {
		t.Fatalf("reverse payload after auth = %d %v", n, err)
	}
	return stop
}

func TestAuthModesEndToEnd(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		for _, tc := range []struct {
			name     string
			mode     AuthMode
			cert     bool
			wantCert bool
		}{
			{"cert_only", CertificateOnly, true, true},
			{"cert_password", CertificateAndPassword, true, true},
			{"optional_with_cert", OptionalCertificateAndPassword, true, true},
			{"optional_without_cert", OptionalCertificateAndPassword, false, false},
			{"password_only", PasswordOnly, false, false},
		} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				cfg := testServerConfig(t, pki)
				cfg.AuthMode = tc.mode
				if tc.mode == PasswordOnly {
					cfg.ClientCAs = nil
				}
				var calls atomic.Int32
				var gotFP [32]byte
				var borrowedPassword []byte
				if tc.mode != CertificateOnly {
					cfg.Authenticate = func(ctx context.Context, request AuthRequest) (string, error) {
						calls.Add(1)
						gotFP = request.CertificateFingerprint
						borrowedPassword = request.Password
						if request.Username != "alice" || string(request.Password) != "secret" {
							return "", errors.New("denied")
						}
						if request.HasCertificate != tc.wantCert {
							return "", errors.New("certificate presence mismatch")
						}
						return "account-42", nil
					}
				}
				server, port := authTestServer(t, network, cfg)
				deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
				t.Cleanup(func() {
					_ = deviceRaw.Close()
					_ = app.Close()
				})
				device := &countedTunnel{PacketConn: deviceRaw}
				identities := make(chan tlscontrol.ServerIdentity, 1)
				server.identityDone = func(id tlscontrol.ServerIdentity) { identities <- id }
				running := startAuthTestServer(t, server, device)
				clientCfg := testClientConfig(pki, network, port)
				if tc.mode == CertificateOnly {
					clientCfg.Credentials = nil
				} else {
					clientCfg = passwordClientConfig(pki, network, port, "alice", "secret", tc.cert)
				}
				stopClient := connectAndCheckPayload(t, clientCfg, app)
				select {
				case identity := <-identities:
					if tc.mode == CertificateOnly {
						sum := sha256.Sum256(parseTestCertificate(t, pki.Client.Certificate).Raw)
						want := "cert:" + hex.EncodeToString(sum[:])
						if identity.UserID != want || !identity.HasCertificate ||
							!strings.EqualFold(hex.EncodeToString(identity.CertificateFingerprint[:]),
								strings.ReplaceAll(testkit.Fingerprint(pki.Client), ":", "")) {
							t.Fatalf("cert-only identity = %+v", identity)
						}
					} else {
						if identity.UserID != "account-42" || identity.HasCertificate != tc.wantCert || calls.Load() != 1 {
							t.Fatalf("identity = %+v calls=%d", identity, calls.Load())
						}
						wantFP := [32]byte{}
						if tc.wantCert {
							raw, _ := hex.DecodeString(strings.ReplaceAll(testkit.Fingerprint(pki.Client), ":", ""))
							copy(wantFP[:], raw)
						}
						if gotFP != wantFP {
							t.Fatal("certificate fingerprint mismatch")
						}
						for _, b := range borrowedPassword {
							if b != 0 {
								t.Fatal("borrowed password buffer was not cleared before handshake completion")
							}
						}
						if len(borrowedPassword) == 0 {
							t.Fatal("borrowed password was not observed")
						}
					}
				case <-time.After(2 * time.Second):
					t.Fatal("identity not published")
				}
				running.stop(t, context.Canceled)
				stopClient()
				if device.closes.Load() != 0 {
					t.Fatal("server closed borrowed tunnel")
				}
			})
		}
	}
}

func TestAuthRejectsWrongCredentialsWithoutLeaking(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.AuthMode = CertificateAndPassword
			var calls atomic.Int32
			cfg.Authenticate = func(ctx context.Context, request AuthRequest) (string, error) {
				calls.Add(1)
				if string(request.Password) == "synthetic-password" {
					return "good-user", nil
				}
				return "", errors.New("backend-secret-detail")
			}
			server, port := authTestServer(t, network, cfg)
			deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = deviceRaw.Close()
				_ = app.Close()
			})
			device := &countedTunnel{PacketConn: deviceRaw}
			candidateErrs := make(chan error, 4)
			server.candidateDone = func(err error) { candidateErrs <- err }
			running := startAuthTestServer(t, server, device)

			bad, err := client.New(passwordClientConfig(pki, network, port, "alice", "wrong-synthetic-password", true))
			if err != nil {
				t.Fatal(err)
			}
			defer bad.Close()
			err = bad.Connect(t.Context())
			var typed *client.Error
			if !errors.As(err, &typed) || typed.Code != client.CodeAuthentication {
				t.Fatalf("wrong password error = %v", err)
			}
			if strings.Contains(err.Error(), "backend-secret-detail") || strings.Contains(err.Error(), "wrong-synthetic-password") {
				t.Fatal("credential detail leaked")
			}
			if _, ok := bad.ControlInfo(); ok {
				t.Fatal("failed auth published control info")
			}
			_ = bad.Close()
			select {
			case serverErr := <-candidateErrs:
				if !errors.Is(serverErr, tlscontrol.ErrAuth) {
					t.Fatalf("server auth error = %v", serverErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("server did not reject wrong password")
			}
			if calls.Load() != 1 {
				t.Fatalf("callback calls = %d", calls.Load())
			}
			stopGood := connectAndCheckPayload(t, passwordClientConfig(pki, network, port, "alice", "synthetic-password", true), app)
			running.stop(t, context.Canceled)
			stopGood()
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})
	}
}

func TestAuthCallbackFailuresAndCancellation(t *testing.T) {
	pki := testPKI(t)
	for _, tc := range []struct {
		name string
		fn   Authenticator
	}{
		{"empty_id", func(context.Context, AuthRequest) (string, error) { return "", nil }},
		{"whitespace_id", func(context.Context, AuthRequest) (string, error) { return "   ", nil }},
		{"too_long_id", func(context.Context, AuthRequest) (string, error) { return strings.Repeat("a", 129), nil }},
		{"control_id", func(context.Context, AuthRequest) (string, error) { return "bad\nid", nil }},
		{"panic", func(context.Context, AuthRequest) (string, error) { panic("synthetic panic") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.AuthMode = CertificateAndPassword
			cfg.Authenticate = tc.fn
			server, port := authTestServer(t, "tcp", cfg)
			deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = deviceRaw.Close()
				_ = app.Close()
			})
			candidateErrs := make(chan error, 1)
			server.candidateDone = func(err error) { candidateErrs <- err }
			running := startAuthTestServer(t, server, deviceRaw)
			bad, err := client.New(passwordClientConfig(pki, "tcp", port, "alice", "secret", true))
			if err != nil {
				t.Fatal(err)
			}
			defer bad.Close()
			clientErr := bad.Connect(t.Context())
			_ = bad.Close()
			var serverErr error
			select {
			case serverErr = <-candidateErrs:
			case <-time.After(2 * time.Second):
				t.Fatalf("callback failure did not release candidate (clientErr=%v)", clientErr)
			}
			var typed *client.Error
			if !errors.As(clientErr, &typed) || typed.Code != client.CodeAuthentication {
				t.Fatalf("invalid callback result = %v (serverErr=%v)", clientErr, serverErr)
			}
			if !errors.Is(serverErr, tlscontrol.ErrAuth) {
				t.Fatalf("server error = %v", serverErr)
			}
			running.stop(t, context.Canceled)
		})
	}

	t.Run("cancel_during_cooperative_callback", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.AuthMode = CertificateAndPassword
		entered := make(chan struct{})
		cfg.Authenticate = func(ctx context.Context, request AuthRequest) (string, error) {
			close(entered)
			<-ctx.Done()
			return "late-user", ctx.Err()
		}
		server, port := authTestServer(t, "tcp", cfg)
		deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
		t.Cleanup(func() {
			_ = deviceRaw.Close()
			_ = app.Close()
		})
		running := startAuthTestServer(t, server, deviceRaw)
		bad, err := client.New(passwordClientConfig(pki, "tcp", port, "alice", "secret", true))
		if err != nil {
			t.Fatal(err)
		}
		defer bad.Close()
		connectCtx, cancelConnect := context.WithCancel(t.Context())
		connectDone := make(chan struct{})
		go func() {
			defer close(connectDone)
			_ = bad.Connect(connectCtx)
		}()
		t.Cleanup(func() {
			cancelConnect()
			_ = bad.Close()
			select {
			case <-connectDone:
			case <-time.After(5 * time.Second):
				t.Errorf("canceled callback client Connect did not stop")
			}
		})
		select {
		case <-entered:
		case <-time.After(2 * time.Second):
			t.Fatal("callback not entered")
		}
		running.closeBounded(t, ErrClosed, func() {
			_ = deviceRaw.Close()
			_ = app.Close()
		})
	})
}

func TestAuthTrustPinsCRLAndPurpose(t *testing.T) {
	pki := testPKI(t)
	clientFP := testkit.Fingerprint(pki.Client)
	revoked := pki.IssueClient(t, 7, nil)
	crl := pki.RevocationList(t, time.Now(), 7)
	missingEKU := pki.IssueClient(t, 8, func(cert *x509.Certificate) { cert.ExtKeyUsage = nil })
	for _, tc := range []struct {
		name      string
		configure func(*Config)
		identity  testkit.Identity
		wantErr   error
	}{
		{"pin_match", func(c *Config) { c.ClientFingerprints = []string{clientFP} }, pki.Client, nil},
		{"pin_mismatch", func(c *Config) { c.ClientFingerprints = []string{testkit.Fingerprint(revoked)} }, pki.Client, tlscontrol.ErrCertificate},
		{"crl_revoked", func(c *Config) { c.ClientCRL = crl }, revoked, tlscontrol.ErrCertificate},
		{"crl_other_revoked_ok", func(c *Config) { c.ClientCRL = crl }, pki.Client, nil},
		{"purpose_ok", func(c *Config) { c.RequireClientPurpose = true }, pki.Client, nil},
		{"purpose_missing_eku", func(c *Config) { c.RequireClientPurpose = true }, missingEKU, tlscontrol.ErrCertificate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.AuthMode = CertificateAndPassword
			var called atomic.Int32
			cfg.Authenticate = func(ctx context.Context, request AuthRequest) (string, error) {
				called.Add(1)
				return "pinned-user", nil
			}
			tc.configure(&cfg)
			server, port := authTestServer(t, "tcp", cfg)
			deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = deviceRaw.Close()
				_ = app.Close()
			})
			candidateErrs := make(chan error, 1)
			server.candidateDone = func(err error) { candidateErrs <- err }
			running := startAuthTestServer(t, server, deviceRaw)
			clientCfg := passwordClientConfig(pki, "tcp", port, "alice", "secret", true)
			clientCfg.TLS.Certificate, clientCfg.TLS.PrivateKey = tc.identity.Certificate, tc.identity.PrivateKey
			c, err := client.New(clientCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.Connect(t.Context())
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("connect = %v", err)
				}
				if called.Load() != 1 {
					t.Fatalf("callback calls = %d", called.Load())
				}
				running.stop(t, context.Canceled)
				_ = c.Close()
			} else {
				_ = c.Close()
				if err == nil {
					t.Fatal("invalid client trusted")
				}
				select {
				case serverErr := <-candidateErrs:
					if !errors.Is(serverErr, tc.wantErr) {
						t.Fatalf("server rejection = %v", serverErr)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("server did not reject candidate")
				}
				if called.Load() != 0 {
					t.Fatal("callback invoked for rejected certificate")
				}
				running.stop(t, context.Canceled)
			}
		})
	}
}

func TestAuthConfigValidation(t *testing.T) {
	pki := testPKI(t)
	base := testServerConfig(t, pki)
	noop := func(context.Context, AuthRequest) (string, error) { return "id", nil }
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{"invalid_mode", func(c *Config) { c.AuthMode = AuthMode(99) }},
		{"cert_password_missing_callback", func(c *Config) { c.AuthMode = CertificateAndPassword }},
		{"optional_missing_callback", func(c *Config) { c.AuthMode = OptionalCertificateAndPassword }},
		{"password_only_missing_callback", func(c *Config) { c.AuthMode = PasswordOnly; c.ClientCAs = nil }},
		{"password_only_with_roots", func(c *Config) { c.AuthMode = PasswordOnly; c.Authenticate = noop }},
		{"password_only_with_pin", func(c *Config) {
			c.AuthMode = PasswordOnly
			c.ClientCAs = nil
			c.Authenticate = noop
			c.ClientFingerprints = []string{"bad"}
		}},
		{"password_only_with_purpose", func(c *Config) {
			c.AuthMode = PasswordOnly
			c.ClientCAs = nil
			c.Authenticate = noop
			c.RequireClientPurpose = true
		}},
		{"password_modes_need_roots", func(c *Config) {
			c.AuthMode = CertificateAndPassword
			c.Authenticate = noop
			c.ClientCAs = x509.NewCertPool()
		}},
		{"invalid_pin", func(c *Config) { c.ClientFingerprints = []string{"not-a-pin"} }},
		{"duplicate_pin", func(c *Config) {
			fp := testkit.Fingerprint(pki.Client)
			c.ClientFingerprints = []string{fp, fp}
		}},
		{"invalid_crl", func(c *Config) { c.ClientCRL = []byte("not a crl") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base
			tc.edit(&cfg)
			listener := newCountedListener(t)
			if _, err := NewTCP(cfg, listener); !errors.Is(err, ErrConfig) {
				t.Fatalf("NewTCP error = %v", err)
			}
			if listener.closes.Load() != 0 {
				t.Fatal("constructor failure closed caller listener")
			}
		})
	}
}

func TestDefaultCertIdentityIsStableAndLeafSpecific(t *testing.T) {
	pki := testPKI(t)
	other := pki.IssueClient(t, 10, nil)
	for _, tc := range []struct {
		name     string
		a, b     testkit.Identity
		expectEq bool
	}{
		{"same_cert_repeat", pki.Client, pki.Client, true},
		{"different_leaf_same_cn", pki.Client, other, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			identity := func(id testkit.Identity) string {
				cfg := testServerConfig(t, pki)
				server, port := authTestServer(t, "tcp", cfg)
				deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
				t.Cleanup(func() {
					_ = deviceRaw.Close()
					_ = app.Close()
				})
				identities := make(chan tlscontrol.ServerIdentity, 1)
				server.identityDone = func(identity tlscontrol.ServerIdentity) { identities <- identity }
				running := startAuthTestServer(t, server, deviceRaw)
				clientCfg := testClientConfig(pki, "tcp", port)
				clientCfg.TLS.Certificate, clientCfg.TLS.PrivateKey = id.Certificate, id.PrivateKey
				c, err := client.New(clientCfg)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				if err := c.Connect(t.Context()); err != nil {
					t.Fatal(err)
				}
				select {
				case got := <-identities:
					running.stop(t, context.Canceled)
					_ = c.Close()
					return got.UserID
				case <-time.After(2 * time.Second):
					running.stop(t, context.Canceled)
					_ = c.Close()
					t.Fatal("identity missing")
					return ""
				}
			}
			a, b := identity(tc.a), identity(tc.b)
			if tc.expectEq && a != b {
				t.Fatalf("cert identity changed: %q != %q", a, b)
			}
			if !tc.expectEq && a == b {
				t.Fatalf("different leaves collided: %q", a)
			}
		})
	}
}

func TestOptionalCertificatePolicyAndCertOnlyCallback(t *testing.T) {
	pki := testPKI(t)
	deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = app.Close()
	})

	// Optional mode: absent cert is accepted only without extra cert policy.
	cfg := testServerConfig(t, pki)
	cfg.AuthMode = OptionalCertificateAndPassword
	cfg.ClientFingerprints = []string{testkit.Fingerprint(pki.Client)}
	var optionalCalls atomic.Int32
	cfg.Authenticate = func(context.Context, AuthRequest) (string, error) {
		optionalCalls.Add(1)
		return "optional-user", nil
	}
	server, port := authTestServer(t, "tcp", cfg)
	candidateErrs := make(chan error, 1)
	server.candidateDone = func(err error) { candidateErrs <- err }
	running := startAuthTestServer(t, server, deviceRaw)
	bad, err := client.New(passwordClientConfig(pki, "tcp", port, "alice", "secret", false))
	if err != nil {
		t.Fatal(err)
	}
	err = bad.Connect(t.Context())
	_ = bad.Close()
	if err == nil {
		t.Fatal("optional mode accepted absent certificate while pin policy required one")
	}
	select {
	case serverErr := <-candidateErrs:
		if !errors.Is(serverErr, tlscontrol.ErrCertificate) || optionalCalls.Load() != 0 {
			t.Fatalf("optional absent rejection = %v calls=%d", serverErr, optionalCalls.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("optional absent cert was not rejected")
	}
	running.stop(t, context.Canceled)

	// Certificate-only callback can approve/map and deny using certificate-only input.
	secondLeaf := pki.IssueClient(t, 44, nil)
	mapping := map[string]string{
		strings.ToLower(strings.ReplaceAll(testkit.Fingerprint(pki.Client), ":", "")): "account-existing",
		strings.ToLower(strings.ReplaceAll(testkit.Fingerprint(secondLeaf), ":", "")): "account-existing",
	}
	connectIdentity := func(network string, identity testkit.Identity) (tlscontrol.ServerIdentity, error) {
		serverRaw, port := authTestServer(t, network, func() Config {
			c := testServerConfig(t, pki)
			c.AuthMode = CertificateOnly
			c.Authenticate = func(ctx context.Context, req AuthRequest) (string, error) {
				if id, ok := mapping[strings.ToLower(hex.EncodeToString(req.CertificateFingerprint[:]))]; ok {
					return id, nil
				}
				return "", errors.New("denied")
			}
			return c
		}())
		dev, peer := testkit.PacketPipe(8, transport.DefaultPacketSize)
		t.Cleanup(func() {
			_ = dev.Close()
			_ = peer.Close()
		})
		ids := make(chan tlscontrol.ServerIdentity, 1)
		serverRaw.identityDone = func(id tlscontrol.ServerIdentity) { ids <- id }
		subRunning := startAuthTestServer(t, serverRaw, dev)
		clientCfg := testClientConfig(pki, network, port)
		clientCfg.TLS.Certificate, clientCfg.TLS.PrivateKey = identity.Certificate, identity.PrivateKey
		c, err := client.New(clientCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		err = c.Connect(t.Context())
		if err != nil {
			_ = c.Close()
			subRunning.stop(t, context.Canceled)
			return tlscontrol.ServerIdentity{}, err
		}
		select {
		case id := <-ids:
			subRunning.stop(t, context.Canceled)
			_ = c.Close()
			return id, nil
		case <-time.After(2 * time.Second):
			subRunning.stop(t, context.Canceled)
			_ = c.Close()
			t.Fatal("identity not published")
			return tlscontrol.ServerIdentity{}, nil
		}
	}
	first, err := connectIdentity("tcp", pki.Client)
	if err != nil || first.UserID != "account-existing" || !first.HasCertificate {
		t.Fatalf("first cert-only mapping = %+v, %v", first, err)
	}
	renewed, err := connectIdentity("tcp", secondLeaf)
	if err != nil || renewed.UserID != first.UserID || renewed.CertificateFingerprint == first.CertificateFingerprint {
		t.Fatalf("renewed cert mapping = %+v, %v", renewed, err)
	}
	deniedLeaf := pki.IssueClient(t, 45, nil)
	if _, err := connectIdentity("tcp", deniedLeaf); err == nil {
		t.Fatal("certificate-only callback denial was accepted")
	}
}

func TestOptionalModePresentedInvalidCertificatesAndMissingCredentials(t *testing.T) {
	pki := testPKI(t)
	other := testPKI(t)
	deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = deviceRaw.Close()
		_ = app.Close()
	})
	cfg := testServerConfig(t, pki)
	cfg.AuthMode = OptionalCertificateAndPassword
	var calls atomic.Int32
	cfg.Authenticate = func(ctx context.Context, request AuthRequest) (string, error) {
		calls.Add(1)
		if request.Username != "alice" || string(request.Password) != "secret" {
			return "", errors.New("denied")
		}
		return "optional-account", nil
	}
	server, port := authTestServer(t, "tcp", cfg)
	candidateErrs := make(chan error, 4)
	server.candidateDone = func(err error) { candidateErrs <- err }
	identities := make(chan tlscontrol.ServerIdentity, 2)
	server.identityDone = func(id tlscontrol.ServerIdentity) { identities <- id }
	running := startAuthTestServer(t, server, deviceRaw)

	// Actually presented untrusted certificate with good credentials must fail
	// before the authenticator callback runs.
	badCfg := passwordClientConfig(pki, "tcp", port, "alice", "secret", true)
	badCfg.TLS.Certificate, badCfg.TLS.PrivateKey = other.Client.Certificate, other.Client.PrivateKey
	bad, err := client.New(badCfg)
	if err != nil {
		t.Fatal(err)
	}
	err = bad.Connect(t.Context())
	_ = bad.Close()
	if err == nil {
		t.Fatal("optional mode accepted untrusted presented certificate")
	}
	select {
	case serverErr := <-candidateErrs:
		if !errors.Is(serverErr, tlscontrol.ErrCertificate) || calls.Load() != 0 {
			t.Fatalf("untrusted presented cert rejection = %v calls=%d", serverErr, calls.Load())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not reject untrusted presented cert")
	}
	select {
	case id := <-identities:
		t.Fatalf("invalid certificate published identity: %+v", id)
	default:
	}
	dropCtx, dropCancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	if n, err := app.ReadPacket(dropCtx, make([]byte, 2048)); err == nil {
		dropCancel()
		t.Fatalf("untrusted presented cert forwarded %d bytes", n)
	}
	dropCancel()

	// The same live server admits a valid peer and forwards real payload.
	stopGood := connectAndCheckPayload(t, passwordClientConfig(pki, "tcp", port, "alice", "secret", true), app)
	select {
	case <-identities:
	case <-time.After(2 * time.Second):
		t.Fatal("valid peer did not publish identity")
	}
	running.stop(t, context.Canceled)
	stopGood()

	// Real TLS path: incompatible KeyUsage is rejected by default; absent
	// KeyUsage remains compatible by default.
	for _, tc := range []struct {
		name     string
		edit     func(*x509.Certificate)
		wantGood bool
	}{
		{"key_encipherment_only_rejected", func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }, false},
		{"absent_key_usage_compatible", func(c *x509.Certificate) { c.KeyUsage = 0 }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverRaw, port := authTestServer(t, "tcp", testServerConfig(t, pki))
			dev, peer := testkit.PacketPipe(8, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = dev.Close()
				_ = peer.Close()
			})
			errs := make(chan error, 1)
			ids := make(chan tlscontrol.ServerIdentity, 1)
			serverRaw.candidateDone = func(err error) { errs <- err }
			serverRaw.identityDone = func(id tlscontrol.ServerIdentity) { ids <- id }
			subRunning := startAuthTestServer(t, serverRaw, dev)
			leaf := pki.IssueClient(t, 70, tc.edit)
			raw, handshakeErr := dialRawClientAttempt(t, "tcp", port, pki, leaf, true)
			if raw != nil {
				defer raw.close()
			}
			if tc.wantGood {
				if handshakeErr != nil {
					t.Fatal(handshakeErr)
				}
				raw.sendKeyMethodAndPush(t, "tcp")
				select {
				case <-ids:
				case <-time.After(2 * time.Second):
					t.Fatal("absent KU leaf was not admitted")
				}
				subRunning.stop(t, context.Canceled)
			} else {
				select {
				case serverErr := <-errs:
					if !errors.Is(serverErr, tlscontrol.ErrCertificate) {
						t.Fatalf("incompatible KU rejection = %v (client handshake=%v)", serverErr, handshakeErr)
					}
				case <-time.After(2 * time.Second):
					t.Fatal("incompatible KU leaf was not rejected")
				}
				select {
				case id := <-ids:
					t.Fatalf("rejected KU leaf published identity: %+v", id)
				default:
				}
				subRunning.stop(t, context.Canceled)
			}
		})
	}
}

func TestPasswordModesMissingCredentialsSendGenericAuthFailed(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		for _, tc := range []struct {
			name     string
			mode     AuthMode
			username string
			password string
		}{
			{"missing_both", CertificateAndPassword, "", ""},
			{"missing_password", CertificateAndPassword, "alice", ""},
			{"missing_username_password_only", PasswordOnly, "", "secret"},
		} {
			t.Run(network+"/"+tc.name, func(t *testing.T) {
				cfg := testServerConfig(t, pki)
				cfg.AuthMode = tc.mode
				if tc.mode == PasswordOnly {
					cfg.ClientCAs = nil
				}
				var calls atomic.Int32
				cfg.Authenticate = func(context.Context, AuthRequest) (string, error) {
					calls.Add(1)
					return "id", nil
				}
				server, port := authTestServer(t, network, cfg)
				dev, peer := testkit.PacketPipe(8, transport.DefaultPacketSize)
				t.Cleanup(func() {
					_ = dev.Close()
					_ = peer.Close()
				})
				errs := make(chan error, 1)
				server.candidateDone = func(err error) { errs <- err }
				ids := make(chan tlscontrol.ServerIdentity, 1)
				server.identityDone = func(id tlscontrol.ServerIdentity) { ids <- id }
				running := startAuthTestServer(t, server, dev)
				raw := dialRawClient(t, network, port, pki)
				raw.sendKeyMethodWithCredentials(t, network, tc.username, tc.password)
				_ = raw.tls.SetReadDeadline(time.Now().Add(2 * time.Second))
				command, err := raw.reader.ReadSlice(0)
				if err != nil || string(bytes.TrimSuffix(command, []byte{0})) != "AUTH_FAILED" {
					raw.close()
					t.Fatalf("server command = %q %v, want generic AUTH_FAILED", command, err)
				}
				raw.close()
				select {
				case serverErr := <-errs:
					if !errors.Is(serverErr, tlscontrol.ErrAuth) || calls.Load() != 0 {
						t.Fatalf("missing credential rejection = %v calls=%d", serverErr, calls.Load())
					}
				case <-time.After(2 * time.Second):
					t.Fatal("missing credentials did not release candidate")
				}
				select {
				case id := <-ids:
					t.Fatalf("missing credentials published identity: %+v", id)
				default:
				}
				running.stop(t, context.Canceled)
			})
		}
	}
}

func TestPasswordOnlyVerifiesServerIdentity(t *testing.T) {
	pki := testPKI(t)
	other := testPKI(t)
	cfg := testServerConfig(t, pki)
	cfg.AuthMode = PasswordOnly
	cfg.ClientCAs = nil
	var calls atomic.Int32
	cfg.Authenticate = func(context.Context, AuthRequest) (string, error) {
		calls.Add(1)
		return "user", nil
	}
	server, port := authTestServer(t, "tcp", cfg)
	dev, peer := testkit.PacketPipe(8, transport.DefaultPacketSize)
	t.Cleanup(func() {
		_ = dev.Close()
		_ = peer.Close()
	})
	running := startAuthTestServer(t, server, dev)
	for _, edit := range []func(*client.Config){
		func(c *client.Config) { c.TLS.CA = other.CA },
		func(c *client.Config) { c.Endpoints[0].ServerName = "wrong.example.test" },
	} {
		clientCfg := passwordClientConfig(pki, "tcp", port, "alice", "secret", false)
		edit(&clientCfg)
		c, err := client.New(clientCfg)
		if err != nil {
			t.Fatal(err)
		}
		err = c.Connect(t.Context())
		_ = c.Close()
		var typed *client.Error
		if !errors.As(err, &typed) || typed.Code != client.CodeCertificate || calls.Load() != 0 {
			t.Fatalf("server identity rejection = %v calls=%d", err, calls.Load())
		}
	}
	running.stop(t, context.Canceled)
}

func TestAuthRejectionDeliversAuthFailedUnderDelayedConsumerAndBoundsStalledPeer(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run("delayed_consumer/"+network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.AuthMode = CertificateAndPassword
			var allow atomic.Bool
			var calls atomic.Int32
			cfg.Authenticate = func(ctx context.Context, request AuthRequest) (string, error) {
				calls.Add(1)
				if allow.Load() && request.Username == "alice" && string(request.Password) == "secret" {
					return "valid-user", nil
				}
				// Reproduces invalid whitespace callback ID (same rejection path as denied credentials).
				return "   ", nil
			}
			server, port := authTestServer(t, network, cfg)
			deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = deviceRaw.Close()
				_ = app.Close()
			})
			device := &countedTunnel{PacketConn: deviceRaw}
			candidateErrs := make(chan error, 4)
			server.candidateDone = func(err error) { candidateErrs <- err }
			identities := make(chan tlscontrol.ServerIdentity, 2)
			server.identityDone = func(id tlscontrol.ServerIdentity) { identities <- id }
			running := startAuthTestServer(t, server, device)

			// Reproduce the exact Go client ordering: read KM2 reply, write
			// PUSH_REQUEST (which piggybacks reliable ACKs for KM2 and AUTH_FAILED),
			// synchronize the control flight and ACKs, then delay reading
			// AUTH_FAILED from TLS while keeping the transport open.
			raw := dialRawClient(t, network, port, pki)
			raw.sendKeyMethodWithCredentials(t, network, "alice", "secret")
			if _, err := raw.tls.Write([]byte("PUSH_REQUEST\x00")); err != nil {
				raw.close()
				t.Fatalf("write PUSH_REQUEST = %v", err)
			}
			drainCtx, cancelDrain := context.WithTimeout(t.Context(), 2*time.Second)
			drainErr := raw.stream.Drain(drainCtx)
			cancelDrain()
			if drainErr != nil {
				raw.close()
				t.Fatalf("drain PUSH_REQUEST flight = %v", drainErr)
			}
			select {
			case serverErr := <-candidateErrs:
				raw.close()
				t.Fatalf("rejected candidate released before AUTH_FAILED consumption: %v", serverErr)
			default:
			}
			_ = raw.tls.SetReadDeadline(time.Now().Add(2 * time.Second))
			command, err := raw.reader.ReadSlice(0)
			if err != nil || string(bytes.TrimSuffix(command, []byte{0})) != "AUTH_FAILED" {
				streamErr := raw.stream.Err()
				raw.close()
				t.Fatalf("delayed consumer command = %q err=%v streamErr=%v, want generic AUTH_FAILED", command, err, streamErr)
			}
			select {
			case serverErr := <-candidateErrs:
				raw.close()
				t.Fatalf("rejected candidate released before peer close after AUTH_FAILED consumption: %v", serverErr)
			default:
			}
			raw.close()
			select {
			case serverErr := <-candidateErrs:
				if !errors.Is(serverErr, tlscontrol.ErrAuth) {
					t.Fatalf("delayed consumer server error = %v", serverErr)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("delayed consumer did not release candidate")
			}
			if calls.Load() != 1 {
				t.Fatalf("callback calls after delayed consumer = %d", calls.Load())
			}

			// Cooperative Go client must also observe CodeAuthentication, zero
			// ControlInfo, zero published identity and zero forwarded packets.
			bad, err := client.New(passwordClientConfig(pki, network, port, "alice", "secret", true))
			if err != nil {
				t.Fatal(err)
			}
			defer bad.Close()
			clientErr := bad.Connect(t.Context())
			if _, ok := bad.ControlInfo(); ok {
				t.Fatal("rejected Go client published ControlInfo")
			}
			_ = bad.Close()
			var serverErr error
			select {
			case serverErr = <-candidateErrs:
			case <-time.After(2 * time.Second):
				t.Fatalf("Go client rejection did not release candidate (clientErr=%v)", clientErr)
			}
			var typed *client.Error
			if !errors.As(clientErr, &typed) || typed.Code != client.CodeAuthentication {
				t.Fatalf("Go client error = %v (serverErr=%v), want CodeAuthentication", clientErr, serverErr)
			}
			if !errors.Is(serverErr, tlscontrol.ErrAuth) {
				t.Fatalf("Go client server error = %v", serverErr)
			}
			select {
			case id := <-identities:
				t.Fatalf("rejected auth published identity: %+v", id)
			default:
			}
			dropCtx, dropCancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			if n, err := app.ReadPacket(dropCtx, make([]byte, 2048)); err == nil {
				dropCancel()
				t.Fatalf("rejected auth forwarded %d bytes", n)
			}
			dropCancel()

			// Same live server admits the next valid peer cleanly.
			allow.Store(true)
			stopGood := connectAndCheckPayload(t, passwordClientConfig(pki, network, port, "alice", "secret", true), app)
			select {
			case id := <-identities:
				if id.UserID != "valid-user" {
					t.Fatalf("admitted identity = %+v", id)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("valid peer did not publish identity")
			}
			running.stop(t, context.Canceled)
			stopGood()
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})

		t.Run("unresponsive_peer/"+network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.AuthMode = CertificateAndPassword
			var allow atomic.Bool
			var calls atomic.Int32
			cfg.Authenticate = func(ctx context.Context, request AuthRequest) (string, error) {
				calls.Add(1)
				if allow.Load() {
					return "valid-user", nil
				}
				return "", errors.New("denied")
			}
			server, port := authTestServer(t, network, cfg)
			deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
			t.Cleanup(func() {
				_ = deviceRaw.Close()
				_ = app.Close()
			})
			candidateErrs := make(chan error, 4)
			server.candidateDone = func(err error) { candidateErrs <- err }
			running := startAuthTestServer(t, server, deviceRaw)

			// Peer ACKs AUTH_FAILED (via PUSH_REQUEST) and then stalls without
			// reading AUTH_FAILED or closing the connection. Rejection must stay
			// bounded by serverAlertFlushTimeout (250ms), never stalling for 8s.
			stalled := dialRawClient(t, network, port, pki)
			defer stalled.close()
			start := time.Now()
			stalled.sendKeyMethodWithCredentials(t, network, "alice", "wrong")
			_, _ = stalled.tls.Write([]byte("PUSH_REQUEST\x00"))
			select {
			case serverErr := <-candidateErrs:
				if !errors.Is(serverErr, tlscontrol.ErrAuth) {
					t.Fatalf("stalled peer server error = %v", serverErr)
				}
				if elapsed := time.Since(start); elapsed > time.Second {
					t.Fatalf("stalled peer rejection took %v, expected bounded <= 250ms", elapsed)
				}
			case <-time.After(1500 * time.Millisecond):
				t.Fatal("stalled peer rejection exceeded bounded budget")
			}
			if calls.Load() != 1 {
				t.Fatalf("callback calls for stalled peer = %d", calls.Load())
			}
			stalled.close()

			allow.Store(true)
			stopGood := connectAndCheckPayload(t, passwordClientConfig(pki, network, port, "alice", "secret", true), app)
			running.stop(t, context.Canceled)
			stopGood()
		})
	}

	t.Run("flooding_peer/tcp", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.AuthMode = CertificateAndPassword
		var calls atomic.Int32
		cfg.Authenticate = func(ctx context.Context, request AuthRequest) (string, error) {
			calls.Add(1)
			return "", errors.New("denied")
		}
		server, port := authTestServer(t, "tcp", cfg)
		deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
		t.Cleanup(func() {
			_ = deviceRaw.Close()
			_ = app.Close()
		})
		candidateErrs := make(chan error, 2)
		server.candidateDone = func(err error) { candidateErrs <- err }
		running := startAuthTestServer(t, server, deviceRaw)

		flood := dialRawClient(t, "tcp", port, pki)
		defer flood.close()
		flood.sendKeyMethodWithCredentials(t, "tcp", "alice", "wrong")
		floodPayload := bytes.Repeat([]byte("PUSH_REQUEST\x00"), 400) // > 4 KiB
		_, _ = flood.tls.Write(floodPayload)
		select {
		case serverErr := <-candidateErrs:
			if !errors.Is(serverErr, tlscontrol.ErrAuth) {
				t.Fatalf("flooding peer server error = %v", serverErr)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("flooding peer rejection did not terminate promptly")
		}
		if calls.Load() != 1 {
			t.Fatalf("flooding peer re-invoked callback: %d", calls.Load())
		}
		running.stop(t, context.Canceled)
	})

	t.Run("canceled_during_rejection/tcp", func(t *testing.T) {
		cfg := testServerConfig(t, pki)
		cfg.AuthMode = CertificateAndPassword
		cfg.Authenticate = func(context.Context, AuthRequest) (string, error) {
			return "", errors.New("denied")
		}
		server, port := authTestServer(t, "tcp", cfg)
		deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
		t.Cleanup(func() {
			_ = deviceRaw.Close()
			_ = app.Close()
		})
		candidateErrs := make(chan error, 1)
		server.candidateDone = func(err error) { candidateErrs <- err }
		running := startAuthTestServer(t, server, deviceRaw)
		stalled := dialRawClient(t, "tcp", port, pki)
		defer stalled.close()
		stalled.sendKeyMethodWithCredentials(t, "tcp", "alice", "wrong")
		if _, err := stalled.tls.Write([]byte("PUSH_REQUEST\x00")); err != nil {
			t.Fatalf("write PUSH_REQUEST = %v", err)
		}
		_ = stalled.tls.SetReadDeadline(time.Now().Add(2 * time.Second))
		command, err := stalled.reader.ReadSlice(0)
		if err != nil || string(bytes.TrimSuffix(command, []byte{0})) != "AUTH_FAILED" {
			t.Fatalf("canceled rejection command = %q err=%v, want generic AUTH_FAILED", command, err)
		}
		drainCtx, cancelDrain := context.WithTimeout(t.Context(), 2*time.Second)
		drainErr := stalled.stream.Drain(drainCtx)
		cancelDrain()
		if drainErr != nil {
			t.Fatalf("drain AUTH_FAILED ACKs = %v", drainErr)
		}
		select {
		case serverErr := <-candidateErrs:
			t.Fatalf("rejected candidate completed before explicit Close: %v", serverErr)
		default:
		}
		running.closeBounded(t, ErrClosed, func() {
			_ = deviceRaw.Close()
			_ = app.Close()
		})
	})
}
