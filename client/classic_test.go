package client

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func TestRuntimeClassicPolicy(t *testing.T) {
	const subprocess = "OPENVPN_TEST_FIPS_CLASSIC"
	if mode := os.Getenv(subprocess); mode != "" {
		testRuntimeClassicPolicy(t, mode)
		return
	}
	for _, mode := range []string{"off", "on", "only"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestRuntimeClassicPolicy$")
			cmd.Env = append(os.Environ(), subprocess+"="+mode, "GODEBUG=fips140="+mode)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("FIPS mode %s: %v\n%s", mode, err, out)
			}
		})
	}
}

func testRuntimeClassicPolicy(t *testing.T, mode string) {
	t.Helper()
	pki := testkit.NewPKI(t)
	for _, offer := range [][]string{
		nil,
		{crypt.AES256GCM, crypt.AES128GCM},
		{crypt.AES192GCM, crypt.AES256GCM},
	} {
		cfg := Config{
			Endpoints: []Endpoint{{Host: "vpn.example.test", ClassicKM2: true, DataCipherFallback: offerFallback(offer)}},
			TLS: &TLSConfig{
				CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey,
			},
			DataCiphers: offer,
			Dialer: testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				t.Fatal("classic validation dialed the network")
				return nil, nil
			}),
			Authentication: Authentication{Credentials: func(context.Context) (Credentials, error) {
				t.Fatal("classic validation invoked the credential callback")
				return Credentials{}, nil
			}},
		}
		client, err := New(cfg)
		if mode == "off" {
			if err != nil {
				t.Fatalf("classic offer %v was rejected outside FIPS mode: %v", offer, err)
			}
			client.Close()
			continue
		}
		var failure *Error
		if !errors.As(err, &failure) || failure.Code != CodeConfig || client != nil {
			t.Fatalf("classic offer %v in FIPS mode %s = %v; want configuration rejection", offer, mode, err)
		}
	}
}

func offerFallback(offer []string) string {
	if len(offer) == 0 {
		return crypt.AES256GCM
	}
	return offer[0]
}

func TestClassicKM2ConfigurationValidationBeforeDial(t *testing.T) {
	pki := testkit.NewPKI(t)
	base := func() Config {
		return Config{
			Endpoints: []Endpoint{{Host: "vpn.example.test"}},
			TLS: &TLSConfig{
				CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey,
			},
			Dialer: testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				t.Fatal("configuration validation dialed the network")
				return nil, nil
			}),
			Authentication: Authentication{Credentials: func(context.Context) (Credentials, error) {
				t.Fatal("configuration validation invoked the credential callback")
				return Credentials{}, nil
			}},
		}
	}
	for _, tc := range []struct {
		name  string
		edit  func(*Config)
		valid bool
	}{
		{"classic-default-offer", func(c *Config) { c.Endpoints[0].ClassicKM2 = true }, true},
		{"classic-explicit-aes192", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.DataCiphers = []string{crypt.AES192GCM}
		}, true},
		{"classic-fallback-default", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = crypt.AES256GCM
		}, true},
		{"classic-fallback-aes192-in-offer", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = crypt.AES192GCM
			c.DataCiphers = []string{crypt.AES192GCM, crypt.AES256GCM}
		}, true},
		{"classic-reversed-offer-fallback", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = crypt.AES128GCM
			c.DataCiphers = []string{crypt.AES128GCM, crypt.AES256GCM}
		}, true},
		{"mixed-classic-and-modern-endpoints", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = crypt.AES128GCM
			c.Endpoints = append(c.Endpoints, Endpoint{Host: "modern.example.test"})
		}, true},
		{"modern-explicit-aes192", func(c *Config) {
			c.DataCiphers = []string{crypt.AES192GCM}
		}, true},
		{"classic-fixed-aead", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].FixedAEAD = crypt.AES256GCM
		}, false},
		{"classic-fixed-data-v1", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].FixedAEAD = crypt.AES256GCM
			c.Endpoints[0].FixedAEADDataV1 = true
		}, false},
		{"classic-fixed-data-v1-without-aead", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].FixedAEADDataV1 = true
		}, false},
		{"classic-expressvpn-fragmentation", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].ExpressVPNFragmentSize = 1300
		}, false},
		{"classic-uncompressed-lzo", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].UncompressedLZO = true
		}, false},
		{"classic-without-tls", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.TLS = nil
		}, false},
		{"fallback-without-classic", func(c *Config) {
			c.Endpoints[0].DataCipherFallback = crypt.AES256GCM
		}, false},
		{"fallback-cbc", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = "AES-256-CBC"
		}, false},
		{"fallback-chacha", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = crypt.ChaCha20Poly1305
		}, false},
		{"fallback-unsupported-aead", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = "AES-192-CCM"
		}, false},
		{"fallback-excluded-default-aes192", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = crypt.AES192GCM
		}, false},
		{"fallback-excluded-explicit", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.Endpoints[0].DataCipherFallback = crypt.AES256GCM
			c.DataCiphers = []string{crypt.AES192GCM, crypt.AES128GCM}
		}, false},
		{"classic-offer-chacha-only", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.DataCiphers = []string{crypt.ChaCha20Poly1305}
		}, false},
		{"classic-offer-chacha-mixed", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.DataCiphers = []string{crypt.AES256GCM, crypt.ChaCha20Poly1305}
		}, false},
		{"classic-offer-four-with-chacha", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.DataCiphers = []string{crypt.AES192GCM, crypt.AES256GCM, crypt.AES128GCM, crypt.ChaCha20Poly1305}
		}, false},
		{"classic-offer-unsupported", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.DataCiphers = []string{"AES-256-CBC"}
		}, false},
		{"classic-offer-duplicate", func(c *Config) {
			c.Endpoints[0].ClassicKM2 = true
			c.DataCiphers = []string{crypt.AES192GCM, crypt.AES192GCM}
		}, false},
		{"modern-duplicate-offer", func(c *Config) {
			c.DataCiphers = []string{crypt.AES192GCM, crypt.AES192GCM}
		}, false},
		{"modern-unsupported-offer", func(c *Config) {
			c.DataCiphers = []string{"AES-256-CBC"}
		}, false},
		{"modern-five-offer", func(c *Config) {
			c.DataCiphers = []string{crypt.AES256GCM, crypt.AES192GCM, crypt.AES128GCM, crypt.ChaCha20Poly1305, crypt.AES256GCM}
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := base()
			tc.edit(&cfg)
			c, err := New(cfg)
			if tc.valid {
				if err != nil {
					t.Fatalf("New = %v", err)
				}
				c.Close()
				return
			}
			var failure *Error
			if !errors.As(err, &failure) || failure.Code != CodeConfig || c != nil {
				t.Fatalf("New = %v; want %s", err, CodeConfig)
			}
		})
	}
}
