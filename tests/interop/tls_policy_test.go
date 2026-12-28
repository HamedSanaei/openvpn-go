//go:build linux

package interop_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/profile"
)

func TestProfileTLSPolicyOpenVPN(t *testing.T) {
	peer := interopPeer(t)
	pki := testkit.NewPKIWithServer(t, func(server *x509.Certificate) {
		server.KeyUsage |= x509.KeyUsageKeyAgreement
		server.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 32473, 1}}
	})
	f := makePKIFixture(t, peer, pki)
	for _, version := range []string{"1.2", "1.3"} {
		t.Run(version, func(t *testing.T) {
			extra := []string{"--tls-version-min", version, "--tls-version-max", version, "--tls-groups", "prime256v1"}
			want := uint16(tls.VersionTLS13)
			var cipher string
			if version == "1.2" {
				extra = append(extra, "--tls-cipher", "ECDHE-ECDSA-AES128-GCM-SHA256")
				cipher = "tls-cipher ECDHE-ECDSA-AES128-GCM-SHA256\n"
				want = tls.VersionTLS12
			}
			port := f.start(t, "tcp", "tls", true, extra...)
			base := fmt.Sprintf("client\ndev tun\nremote 127.0.0.1 %d tcp4\nauth-user-pass\n", port) +
				"tls-groups secp256r1\ntls-cert-profile preferred\n" + cipher + profilePKI(pki)
			for _, tc := range []struct {
				name, policy string
				accept       bool
			}{
				{"server", "remote-cert-ku\nremote-cert-eku 'TLS Web Server Authentication'\n", true},
				{"custom", "remote-cert-ku a0 88\nremote-cert-eku 1.3.6.1.4.1.32473.1\n", true},
				{"wrong_ku", "remote-cert-ku a0\n", false},
				{"wrong_eku", "remote-cert-eku 1.3.6.1.4.1.32473.2\n", false},
				{"wrong_purpose", "remote-cert-tls server\nremote-cert-eku clientAuth\n", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					var calls atomic.Int32
					cfg, warnings, err := profile.Parse(strings.NewReader(base+tc.policy), profile.Options{
						Authentication: client.Authentication{Credentials: func(context.Context) (client.Credentials, error) {
							calls.Add(1)
							return client.Credentials{Username: username, Password: password}, nil
						}},
					})
					if err != nil || len(warnings) != 0 {
						t.Fatalf("Parse = %v, warnings %v", err, warnings)
					}
					cfg.HandshakeTimeout = 8 * time.Second
					cfg.Retry.MaxAttempts = 1
					if tc.accept {
						if info := connect(t, cfg); info.TLSVersion != want || calls.Load() != 1 {
							t.Fatalf("TLS version %x, credential calls %d", info.TLSVersion, calls.Load())
						}
						return
					}
					c, err := client.New(cfg)
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					err = c.Connect(t.Context())
					var failure *client.Error
					if !errors.As(err, &failure) || failure.Code != client.CodeCertificate || calls.Load() != 0 {
						t.Fatalf("expected certificate rejection before credentials, got %v and %d calls", err, calls.Load())
					}
					if _, ok := c.ActiveEndpoint(); ok {
						t.Fatal("failed verification published an active endpoint")
					}
				})
			}
		})
	}
}

// A matching pin narrows the allowed chain. It never extends leaf validity.
func TestPinnedCertificateValidityOpenVPN(t *testing.T) {
	peer := interopPeer(t)
	for _, state := range []string{"current", "expired", "future"} {
		t.Run(state, func(t *testing.T) {
			now := time.Now()
			pki := testkit.NewPKIWithServer(t, func(leaf *x509.Certificate) {
				switch state {
				case "expired":
					leaf.NotAfter = now.Add(-time.Minute)
				case "future":
					leaf.NotBefore = now.Add(time.Minute)
				}
			})
			f := makePKIFixture(t, peer, pki)
			port := f.start(t, "tcp", "tls", true)
			cfg := f.config(pki, "tcp", "tls", port, false)
			cfg.TLS.ServerFingerprints = []string{pki.ServerFingerprint()}
			var calls atomic.Int32
			cfg.Authentication.Credentials = func(context.Context) (client.Credentials, error) {
				calls.Add(1)
				return client.Credentials{Username: username, Password: password}, nil
			}
			c, err := client.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			err = c.Connect(t.Context())
			_, active := c.ActiveEndpoint()
			if state == "current" {
				if err != nil || !active || calls.Load() != 1 {
					t.Fatalf("current pin: err=%v active=%v calls=%d", err, active, calls.Load())
				}
				return
			}
			assertInteropCode(t, err, client.CodeCertificate)
			if active || calls.Load() != 0 || c.Stats().Connections != 0 {
				t.Fatalf("invalid certificate reached credentials or published a session")
			}
		})
	}
}
