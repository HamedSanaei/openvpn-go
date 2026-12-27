package server

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
)

func TestServerDataCiphersValidationAndOwnership(t *testing.T) {
	pki := testPKI(t)
	valid := testServerConfig(t, pki)
	for _, invalid := range [][]string{
		{"AES-256-CBC"},
		{""},
		{crypt.AES192GCM, crypt.AES192GCM},
		{crypt.AES256GCM, crypt.AES192GCM, crypt.AES128GCM, crypt.ChaCha20Poly1305, crypt.AES256GCM},
	} {
		t.Run("invalid-"+invalid[0], func(t *testing.T) {
			cfg := valid
			cfg.DataCiphers = slices.Clone(invalid)
			listener := newCountedListener(t)
			if server, err := NewTCP(cfg, listener); !errors.Is(err, ErrConfig) || server != nil {
				t.Fatalf("NewTCP = %v, %v; want ErrConfig", server, err)
			}
			if listener.closes.Load() != 0 {
				t.Fatal("invalid data-cipher configuration closed the caller listener")
			}
			socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			cfg.DataCiphers = slices.Clone(invalid)
			if server, err := NewUDP(cfg, socket); !errors.Is(err, ErrConfig) || server != nil {
				t.Fatalf("NewUDP = %v, %v; want ErrConfig", server, err)
			}
			if err := socket.Close(); err != nil {
				t.Fatalf("invalid data-cipher configuration closed or invalidated the caller socket: %v", err)
			}
		})
	}

	t.Run("explicit-allow-list-detached", func(t *testing.T) {
		cfg := valid
		cfg.DataCiphers = []string{crypt.AES192GCM, crypt.AES128GCM}
		server, err := NewTCP(cfg, newCountedListener(t))
		if err != nil {
			t.Fatal(err)
		}
		cfg.DataCiphers[0] = crypt.AES256GCM
		cfg.DataCiphers = append(cfg.DataCiphers, crypt.ChaCha20Poly1305)
		if !slices.Equal(server.dataCiphers, []string{crypt.AES192GCM, crypt.AES128GCM}) {
			t.Fatalf("server data ciphers changed after caller mutation: %v", server.dataCiphers)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("default-preserved-and-detached", func(t *testing.T) {
		cfg := valid
		cfg.DataCiphers = nil
		server, err := NewTCP(cfg, newCountedListener(t))
		if err != nil {
			t.Fatal(err)
		}
		want := []string{crypt.AES256GCM, crypt.AES128GCM, crypt.ChaCha20Poly1305}
		if !slices.Equal(server.dataCiphers, want) || slices.Contains(server.dataCiphers, crypt.AES192GCM) {
			t.Fatalf("default server data ciphers = %v; want %v", server.dataCiphers, want)
		}
		first := server.dataCiphers
		first[0] = crypt.AES192GCM
		next, err := NewTCP(cfg, newCountedListener(t))
		if err != nil {
			t.Fatal(err)
		}
		if next.dataCiphers[0] != crypt.AES256GCM {
			t.Fatal("default server cipher slice was shared between instances")
		}
		if err := next.Close(); err != nil {
			t.Fatal(err)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("valid-explicit-all-supported", func(t *testing.T) {
		cfg := valid
		cfg.DataCiphers = []string{crypt.AES192GCM, crypt.AES256GCM, crypt.AES128GCM, crypt.ChaCha20Poly1305}
		server, err := NewTCP(cfg, newCountedListener(t))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(server.dataCiphers, cfg.DataCiphers) {
			t.Fatalf("server data ciphers = %v", server.dataCiphers)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
	})
}

func TestServerRuntimeCipherPolicy(t *testing.T) {
	const subprocess = "OPENVPN_TEST_SERVER_FIPS_MODE"
	if mode := os.Getenv(subprocess); mode != "" {
		testServerRuntimeCipherPolicy(t, mode)
		return
	}
	for _, mode := range []string{"off", "on", "only"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestServerRuntimeCipherPolicy$")
			cmd.Env = append(os.Environ(), subprocess+"="+mode, "GODEBUG=fips140="+mode)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("FIPS mode %s: %v\n%s", mode, err, out)
			}
		})
	}
}

func testServerRuntimeCipherPolicy(t *testing.T, mode string) {
	t.Helper()
	pki := testPKI(t)
	base := testServerConfig(t, pki)
	for _, offer := range [][]string{
		nil,
		{crypt.AES128GCM},
		{crypt.AES192GCM},
		{crypt.AES256GCM},
		{crypt.ChaCha20Poly1305},
		{crypt.ChaCha20Poly1305, crypt.AES256GCM},
		{crypt.AES256GCM, crypt.AES192GCM, crypt.AES128GCM, crypt.ChaCha20Poly1305},
	} {
		cfg := base
		cfg.DataCiphers = offer
		listener := newCountedListener(t)
		server, err := NewTCP(cfg, listener)
		if mode == "only" {
			if !errors.Is(err, ErrConfig) || server != nil {
				t.Fatalf("server offer %v in FIPS mode %s = %v; want ErrConfig", offer, mode, err)
			}
			if listener.closes.Load() != 0 {
				t.Fatal("runtime cipher rejection closed the listener")
			}
			continue
		}
		if err != nil {
			t.Fatalf("server offer %v in FIPS mode %s rejected: %v", offer, mode, err)
		}
		if err := server.Close(); err != nil {
			t.Fatal(err)
		}
		if listener.closes.Load() != 1 {
			t.Fatalf("listener close count = %d", listener.closes.Load())
		}
	}
}

func TestServerExplicitAES192NegotiationRekeyAndDefaultRejection(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run("explicit/"+network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			cfg.DataCiphers = []string{crypt.AES192GCM, crypt.AES128GCM}
			cfg.RekeyInterval = -1
			cfg.PingInterval = time.Second
			cfg.PingTimeout = 2 * time.Second
			srv, port, device, serverApp := startTestServer(t, network, cfg)
			rekeys := make(chan uint64, 4)
			srv.rekeyDone = func(sessionID uint64, _ uint8) {
				select {
				case rekeys <- sessionID:
				default:
				}
			}
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()

			clientCfg := testClientConfig(pki, network, port)
			clientCfg.DataCiphers = []string{crypt.AES128GCM, crypt.AES192GCM}
			clientCfg.DisableTimedRekey = false
			clientCfg.RekeyInterval = time.Second
			rc := startRunningClient(t, clientCfg)
			if rc.info.DataCipher != crypt.AES192GCM || rc.info.KeyDerivation != client.KeyDerivationTLSExporter ||
				rc.info.DataFormat != client.DataFormatV2 || rc.info.TLSVersion == 0 {
				t.Fatalf("AES-192 negotiation = %+v", rc.info)
			}
			checkBidirectional(t, rc, serverApp, "aes192-before-rekey")
			select {
			case <-rekeys:
			case <-time.After(5 * time.Second):
				t.Fatal("AES-192 session did not complete a rekey")
			}
			var current client.ControlInfo
			var ok bool
			waitForTestCondition(t, 5*time.Second, "AES-192 client rekey policy update", func() bool {
				current, ok = rc.client.ControlInfo()
				return ok && current.KeyID != rc.info.KeyID
			})
			if current.DataCipher != crypt.AES192GCM ||
				current.KeyDerivation != client.KeyDerivationTLSExporter {
				t.Fatalf("AES-192 control info after rekey = %+v, %v", current, ok)
			}
			checkBidirectional(t, rc, serverApp, "aes192-after-rekey")
			rc.stop()
			waitForTestCondition(t, 6*time.Second, "AES-192 session cleanup", func() bool {
				return serverSessionStateEmpty(srv)
			})
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
		})

		t.Run("default-rejects-aes192/"+network, func(t *testing.T) {
			cfg := testServerConfig(t, pki)
			srv, port, device, _ := startTestServer(t, network, cfg)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- srv.Start(ctx, device) }()
			clientCfg := testClientConfig(pki, network, port)
			clientCfg.DataCiphers = []string{crypt.AES192GCM}
			c, err := client.New(clientCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			connectCtx, connectCancel := context.WithTimeout(t.Context(), time.Second)
			err = c.Connect(connectCtx)
			connectCancel()
			var failure *client.Error
			if err == nil || !errors.As(err, &failure) {
				t.Fatalf("default server accepted AES-192 client: %v", err)
			}
			switch failure.Code {
			case client.CodeProtocol, client.CodeAuthentication, client.CodeNetwork, client.CodeTimeout:
			default:
				t.Fatalf("unexpected AES-192 rejection code: %v", err)
			}
			if _, ok := c.ControlInfo(); ok {
				t.Fatal("rejected AES-192 client published control info")
			}
			if _, ok := c.ActiveEndpoint(); ok {
				t.Fatal("rejected AES-192 client published an active endpoint")
			}
			time.Sleep(50 * time.Millisecond)
			if sessions := srv.Sessions(); len(sessions) != 0 {
				t.Fatalf("rejected AES-192 client created sessions: %+v", sessions)
			}
			cancel()
			select {
			case err := <-done:
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("server shutdown = %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("server did not stop")
			}
		})
	}
}
