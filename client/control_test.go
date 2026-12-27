package client

import (
	"crypto/tls"
	"errors"
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestClientRejectsLegacyCrypto(t *testing.T) {
	pki := testkit.NewPKI(t)
	for _, tc := range []struct {
		name string
		edit func(*Config)
	}{
		{"TLS 1.0 minimum", func(c *Config) { c.TLS.MinVersion = tls.VersionTLS10 }},
		{"TLS 1.1 minimum", func(c *Config) { c.TLS.MinVersion = tls.VersionTLS11 }},
		{"TLS 1.0 maximum", func(c *Config) { c.TLS.MaxVersion = tls.VersionTLS10 }},
		{"TLS 1.1 maximum", func(c *Config) { c.TLS.MaxVersion = tls.VersionTLS11 }},
		{"MD5 digest", func(c *Config) { c.AuthDigest = "MD5" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{
				Endpoints: []Endpoint{testEndpoint},
				TLS:       &TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey},
			}
			tc.edit(&cfg)
			c, err := New(cfg)
			if c != nil {
				c.Close()
				t.Fatal("invalid security policy returned a client")
			}
			assertCode(t, err, CodeConfig)
		})
	}
}

func TestPasswordOnlyClientValidation(t *testing.T) {
	pki := testkit.NewPKI(t)
	credentials := &Credentials{Username: "user", Password: "password"}
	for _, tc := range []struct {
		name  string
		tls   TLSConfig
		creds *Credentials
		valid bool
	}{
		{"explicit opt-in", TLSConfig{CA: pki.CA, AllowPasswordOnly: true}, credentials, true},
		{"implicit omission", TLSConfig{CA: pki.CA}, credentials, false},
		{"missing credentials", TLSConfig{CA: pki.CA, AllowPasswordOnly: true}, nil, false},
		{"missing trust", TLSConfig{AllowPasswordOnly: true}, credentials, false},
		{"missing private key", TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, AllowPasswordOnly: true}, credentials, false},
		{"missing certificate", TLSConfig{CA: pki.CA, PrivateKey: pki.Client.PrivateKey, AllowPasswordOnly: true}, credentials, false},
		{"certificate mode", TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := New(Config{Endpoints: []Endpoint{{Host: "vpn.example.test"}}, TLS: &tc.tls, Credentials: tc.creds})
			if tc.valid {
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
			} else {
				var failure *Error
				if !errors.As(err, &failure) || failure.Code != CodeConfig {
					t.Fatalf("invalid identity policy = %v", err)
				}
			}
		})
	}
}
