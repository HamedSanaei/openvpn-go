//go:build linux

package interop_test

import (
	"context"
	"crypto/tls"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	openserver "github.com/hamedsanaei/openvpn-go/server"
)

func TestAES192GCMOpenVPN(t *testing.T) {
	binary := interopPeer(t)
	pki := testkit.NewPKI(t)
	f := makeFixture(t, binary, pki)

	for _, network := range []string{"tcp", "udp"} {
		for _, tlsVersion := range []string{"1.2", "1.3"} {
			t.Run("client_to_official/"+network+"/TLS"+tlsVersion, func(t *testing.T) {
				port, echo := startDataPeer(t, f, network, "tls", false, tlsVersion, crypt.AES192GCM,
					"--reneg-sec", "2")
				cfg := f.config(pki, network, "tls", port, false)
				cfg.DataCiphers = []string{crypt.AES192GCM}
				c, app := connectData(t, cfg)
				wantTLS := uint16(tls.VersionTLS12)
				if tlsVersion == "1.3" {
					wantTLS = tls.VersionTLS13
				}
				info, ok := c.ControlInfo()
				if !ok || info.DataCipher != crypt.AES192GCM ||
					info.KeyDerivation != client.KeyDerivationTLSExporter ||
					info.DataFormat != client.DataFormatV2 || info.TLSVersion != wantTLS ||
					!info.TunnelIP.Is4() || info.PeerID == 0xffffff {
					t.Fatalf("AES-192 initial negotiation = %+v (ok=%v)", info, ok)
				}
				tag := network + " TLS" + tlsVersion
				roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("aes192 before rekey "+tag))
				initialID := info.KeyID
				wantID := (initialID % 7) + 1
				waitForKeyIDWithin(t, c, wantID, 8*time.Second)
				after, ok := c.ControlInfo()
				if !ok || after.KeyID != wantID || after.DataCipher != info.DataCipher ||
					after.KeyDerivation != info.KeyDerivation || after.DataFormat != info.DataFormat ||
					after.TLSVersion != info.TLSVersion || after.PeerID != info.PeerID || after.TunnelIP != info.TunnelIP {
					t.Fatalf("AES-192 rekey changed policy: before=%+v after=%+v (ok=%v)", info, after, ok)
				}
				if reports := c.RekeyReports(); len(reports) == 0 || reports[len(reports)-1].Code != "" {
					t.Fatalf("missing successful AES-192 rekey report: %+v", reports)
				}
				roundtrip(t, app, echo, after.TunnelIP.AsSlice(), []byte("aes192 after rekey "+tag))
			})
		}
	}

	for _, network := range []string{"tcp", "udp"} {
		t.Run("default_offer_rejects_official_aes192/"+network, func(t *testing.T) {
			port, _ := startDataPeer(t, f, network, "tls", false, "1.3", crypt.AES192GCM)
			for _, tc := range []struct {
				name  string
				offer []string
			}{
				{"default", nil},
				{"explicit_other", []string{crypt.AES256GCM}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cfg := f.config(pki, network, "tls", port, false)
					cfg.DataCiphers = tc.offer
					c, err := client.New(cfg)
					if err != nil {
						t.Fatal(err)
					}
					defer c.Close()
					ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
					err = c.Connect(ctx)
					cancel()
					var failure *client.Error
					if !errors.As(err, &failure) ||
						(failure.Code != client.CodeAuthentication && failure.Code != client.CodeProtocol) {
						t.Fatalf("AES-192 offer %v rejection = %v", tc.offer, err)
					}
					if _, ok := c.ControlInfo(); ok {
						t.Fatal("rejected AES-192 offer published control information")
					}
					if _, ok := c.ActiveEndpoint(); ok {
						t.Fatal("rejected AES-192 offer published an active endpoint")
					}
				})
			}
		})
	}

	for _, network := range []string{"tcp", "udp"} {
		for _, tlsVersion := range []string{"1.2", "1.3"} {
			t.Run("official_to_native_server/"+network+"/TLS"+tlsVersion, func(t *testing.T) {
				device := "tun192" + network + strings.ReplaceAll(tlsVersion, ".", "")
				testNativeServerCaseWithConfig(t, binary, pki, network, tlsVersion, crypt.AES192GCM, device,
					func(cfg *openserver.Config) {
						cfg.DataCiphers = []string{crypt.AES192GCM}
						cfg.RekeyInterval = 2 * time.Second
					}, true)
			})
		}
	}

	// UDP rejection is silent until the client's handshake timeout, so the
	// official peer negative uses TCP; the server package also covers UDP.
	t.Run("native_server_default_rejects_official_aes192/tcp", func(t *testing.T) {
		cfg := nativeServerConfig(t, pki)
		port, _ := startNativeTestServer(t, "tcp", cfg)
		device := "tun192no0"
		profile := nativeClientProfile(pki, pki, "tcp", port, device, "1.3", crypt.AES192GCM)
		proc := launchNativeClientProcess(t, binary, profile, device,
			"--connect-retry-max", "1", "--connect-retry", "1", "1")
		deadline := time.Now().Add(6 * time.Second)
		for {
			raw, err := os.ReadFile(proc.logPath)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "Initialization Sequence Completed") {
				t.Fatalf("default native server accepted AES-192 client:\n%s", raw)
			}
			if strings.Contains(string(raw), "VERIFY OK: depth=0") &&
				(strings.Contains(string(raw), "Received control message: AUTH_FAILED") ||
					strings.Contains(string(raw), "TLS Error") ||
					strings.Contains(string(raw), "Connection reset")) {
				proc.stop(t)
				return
			}
			select {
			case <-proc.exited:
				t.Fatalf("official AES-192 client exited without a visible rejection:\n%s", raw)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("default native server did not reject AES-192 client:\n%s", raw)
			}
			time.Sleep(20 * time.Millisecond)
		}
	})
}
