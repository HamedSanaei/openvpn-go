//go:build linux

package interop_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestCommunity27EpochPolicy(t *testing.T) {
	if os.Getenv("OPENVPN_INTEROP_VERSION") != "2.7.9" {
		t.Skip("requires the pinned OpenVPN 2.7.9 reference")
	}
	binary := interopPeer(t)
	pki := testkit.NewPKI(t)
	f := makeFixture(t, binary, pki)
	t.Run("authenticated_epoch_push_is_rejected", func(t *testing.T) {
		port := localPort(t, "tcp")
		stop, logPath := f.launchArgs(t, serverArgs(port, "tcp", "tls", false, "--push", "protocol-flags tls-ekm aead-epoch"))
		rejectProtocol(t, f.config(pki, "tcp", "tls", port, false))
		stop()
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if push := serverPush(string(raw)); !strings.Contains(push, "protocol-flags tls-ekm aead-epoch") {
			t.Fatalf("the reference did not send the epoch flag: %q", push)
		} else {
			t.Log(push)
		}
	})
	t.Run("community_peers_select_epoch", func(t *testing.T) {
		port := f.start(t, "tcp", "tls", false)
		config := fmt.Sprintf("client\ndev tun\nproto tcp4-client\nremote 127.0.0.1 %d\n"+
			"remote-cert-tls server\nverify-x509-name %s name\n", port, testkit.TestServerName) + profilePKI(pki)
		file := filepath.Join(t.TempDir(), "community.ovpn")
		if err := os.WriteFile(file, []byte(config), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		log, err := os.CreateTemp(t.TempDir(), "community-log-")
		if err != nil {
			t.Fatal(err)
		}
		defer log.Close()
		cmd := exec.CommandContext(ctx, binary, "--config", file, "--disable-dco", "--ifconfig-noexec", "--route-noexec", "--verb", "4")
		cmd.Stdout, cmd.Stderr = log, log
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() { cancel(); cmd.Wait() }()
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); {
			raw, err := os.ReadFile(log.Name())
			if err != nil {
				t.Fatal(err)
			}
			output := string(raw)
			if strings.Contains(output, "Initialization Sequence Completed") {
				for line := range strings.SplitSeq(output, "\n") {
					if strings.Contains(line, "PUSH: Received control message: 'PUSH_REPLY") && strings.Contains(line, "aead-epoch") {
						t.Log(line)
						return
					}
				}
				t.Fatalf("the reference clients connected without selecting epoch:\n%s", output)
			}
			time.Sleep(10 * time.Millisecond)
		}
		raw, _ := os.ReadFile(log.Name())
		t.Fatalf("the reference clients did not connect:\n%s", raw)
	})
}

func TestLegacyCommunityAEADPolicy(t *testing.T) {
	binary, version := os.Getenv("OPENVPN_LEGACY_BIN"), os.Getenv("OPENVPN_LEGACY_VERSION")
	if binary == "" && version == "" {
		t.Skip("requires the pinned OpenVPN 2.4.12 or 2.5.11 reference")
	}
	out, err := exec.CommandContext(t.Context(), binary, "--version").Output()
	if !versionExitOK(err) || (version != "2.4.12" && version != "2.5.11") ||
		!strings.HasPrefix(string(out), "OpenVPN "+version+" ") {
		t.Fatalf("unexpected legacy peer version output: %v\n%s", err, out)
	}

	pki := testkit.NewPKI(t)
	f := makePKIFixture(t, binary, pki)
	port := localPort(t, "tcp")
	args := []string{
		"--dev", "tun", "--proto", "tcp4-server", "--local", "127.0.0.1", "--port", strconv.Itoa(int(port)),
		"--server", "10.49.0.0", "255.255.255.0", "--topology", "subnet", "--ifconfig-noexec", "--route-noexec",
		"--ca", "ca.pem", "--cert", "server.pem", "--key", "server.key", "--dh", "none",
		"--tls-version-min", "1.2", "--tls-version-max", "1.2", "--cipher", "AES-256-GCM", "--verb", "4",
	}
	const aead = "AES-256-GCM:AES-128-GCM"
	if version == "2.4.12" {
		args = append(args, "--ncp-ciphers", aead)
	} else {
		args = append(args, "--data-ciphers", aead)
	}
	stop, logPath := f.launchArgs(t, args)
	rejectProtocol(t, f.config(pki, "tcp", "tls", port, false))
	stop()
	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "Control Channel: TLSv1.2") {
		t.Fatal("legacy reference did not establish the authenticated TLS 1.2 control channel")
	}
	push := serverPush(string(raw))
	if push == "" {
		t.Fatal("legacy reference did not send a PUSH_REPLY")
	}
	if strings.Contains(push, "tls-ekm") || strings.Contains(push, "CBC") ||
		strings.Contains(push, "comp-lzo") || strings.Contains(push, ",compress") {
		t.Fatalf("unexpected legacy negotiation: %s", push)
	}
	if version == "2.4.12" && strings.Contains(push, ",cipher ") {
		t.Fatalf("2.4 unexpectedly negotiated a cipher without IV_NCP: %s", push)
	}
	if version == "2.5.11" && !strings.Contains(push, ",cipher AES-256-GCM") {
		t.Fatalf("2.5 did not select AES-256-GCM: %s", push)
	}
	t.Log(push)

	// Explicit classic KM2 authorization is required for positive negotiation.
	// Each scenario verifies real payload transfer before and after a
	// server-initiated soft-reset rekey and the authenticated policy snapshot.
	for _, tc := range []struct {
		name, network, serverCiphers, serverCipher, wantCipher, fallback string
		clientCiphers                                                    []string
	}{
		{"tcp/aes256", "tcp", "AES-256-GCM:AES-128-GCM", "AES-256-GCM", "AES-256-GCM", "", nil},
		{"udp/aes256", "udp", "AES-256-GCM:AES-128-GCM", "AES-256-GCM", "AES-256-GCM", "", nil},
		{"tcp/negotiated_aes128", "tcp", "AES-128-GCM:AES-256-GCM", "AES-256-GCM", "AES-128-GCM", "", nil},
		{"tcp/aes192", "tcp", "AES-192-GCM:AES-256-GCM:AES-128-GCM", "AES-192-GCM", "AES-192-GCM", "",
			[]string{"AES-192-GCM", "AES-256-GCM", "AES-128-GCM"}},
		{"udp/aes192", "udp", "AES-192-GCM:AES-256-GCM:AES-128-GCM", "AES-192-GCM", "AES-192-GCM", "",
			[]string{"AES-192-GCM", "AES-256-GCM", "AES-128-GCM"}},
		// A valid pushed cipher wins over an explicit fallback whose value
		// differs from the push. Both 2.4 (with IV_NCP=2) and 2.5 push it.
		{"tcp/pushed_cipher_wins_over_fallback", "tcp", "AES-192-GCM:AES-256-GCM:AES-128-GCM", "AES-192-GCM", "AES-192-GCM", "AES-256-GCM",
			[]string{"AES-192-GCM", "AES-256-GCM", "AES-128-GCM"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			port, echo, logPath := startLegacyDataPeer(t, f, version, tc.network, tc.serverCipher, tc.serverCiphers)
			cfg := f.config(pki, tc.network, "tls", port, false)
			cfg.Endpoints[0].ClassicKM2 = true
			cfg.Endpoints[0].DataCipherFallback = tc.fallback
			cfg.DataCiphers = tc.clientCiphers
			verifyLegacyClassicSession(t, cfg, echo, tc.wantCipher, tc.name)
			if tc.fallback != "" {
				raw, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				if push := serverPush(string(raw)); !strings.Contains(push, ",cipher "+tc.wantCipher) {
					t.Fatalf("fixture did not push the negotiated cipher before fallback: %q", push)
				}
			}
		})
	}

	// A 2.4 server with NCP enabled omits the cipher instead of pushing it
	// when the client offers no AES-128-GCM (no IV_NCP=2). The advertised
	// key-method-2 options hint must still match the configured fallback and
	// server cipher, or 2.4 poor-man's NCP adopts the first offered cipher.
	if version == "2.4.12" {
		t.Run("tcp/ncp_enabled_no_iv_ncp_fallback_not_first", func(t *testing.T) {
			port, echo, logPath := startLegacyDataPeer(t, f, version, "tcp",
				"AES-256-GCM", "AES-256-GCM:AES-192-GCM")
			cfg := f.config(pki, "tcp", "tls", port, false)
			cfg.Endpoints[0].ClassicKM2 = true
			cfg.Endpoints[0].DataCipherFallback = "AES-256-GCM"
			cfg.DataCiphers = []string{"AES-192-GCM", "AES-256-GCM"}
			verifyLegacyClassicSession(t, cfg, echo, "AES-256-GCM", "2.4 NCP no IV_NCP fallback")
			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			logText := string(raw)
			push := serverPush(logText)
			if !strings.Contains(push, ",peer-id ") || strings.Contains(push, ",cipher ") {
				t.Fatalf("2.4 NCP no-IV_NCP fixture push = %q; want peer-id without cipher", push)
			}
			if !strings.Contains(logText, "Control Channel: TLSv1.2") {
				t.Fatal("2.4 NCP fixture did not establish the expected TLS 1.2 control channel")
			}
			if strings.Contains(logText, "'cipher' is used inconsistently") {
				t.Fatal("2.4 NCP fixture observed an inconsistent advertised cipher hint")
			}
		})
	}

	// A non-NCP 2.4 server omits cipher from PUSH_REPLY. The explicit fallback
	// must match the authenticated key-method option hint and survive rekey.
	if version == "2.4.12" {
		for _, tc := range []struct {
			name, serverCiphers, serverCipher, fallback, wantCipher string
			clientCiphers                                           []string
			reject                                                  bool
			singleTarget                                            bool
		}{
			{"tcp/non_ncp_fallback_valid", "AES-256-GCM:AES-128-GCM", "AES-256-GCM", "AES-256-GCM", "AES-256-GCM", nil, false, true},
			{"udp/non_ncp_fallback_valid", "AES-256-GCM:AES-128-GCM", "AES-256-GCM", "AES-256-GCM", "AES-256-GCM", nil, false, true},
			{"tcp/non_ncp_fallback_not_first", "AES-256-GCM:AES-192-GCM", "AES-256-GCM", "AES-256-GCM", "AES-256-GCM",
				[]string{"AES-192-GCM", "AES-256-GCM"}, false, true},
			{"tcp/non_ncp_fallback_wrong", "AES-256-GCM:AES-128-GCM", "AES-256-GCM", "AES-128-GCM", "", nil, true, true},
			{"tcp/non_ncp_fallback_aes192", "AES-192-GCM:AES-256-GCM", "AES-192-GCM", "AES-192-GCM", "AES-192-GCM",
				[]string{"AES-192-GCM", "AES-256-GCM"}, false, true},
			{"udp/non_ncp_fallback_aes192", "AES-192-GCM:AES-256-GCM", "AES-192-GCM", "AES-192-GCM", "AES-192-GCM",
				[]string{"AES-192-GCM", "AES-256-GCM"}, false, true},
			// Without AES-128-GCM in the offer the client does not send
			// IV_NCP=2, so 2.4 omits the pushed cipher and no fallback exists.
			{"tcp/no_iv_ncp_without_aes128", "AES-192-GCM:AES-256-GCM", "AES-192-GCM", "", "",
				[]string{"AES-192-GCM", "AES-256-GCM"}, true, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				network := strings.Split(tc.name, "/")[0]
				extra := []string{"--ncp-disable"}
				if !tc.singleTarget {
					extra = nil
				}
				port, echo, logPath := startLegacyDataPeer(t, f, version, network,
					tc.serverCipher, tc.serverCiphers, extra...)
				cfg := f.config(pki, network, "tls", port, false)
				cfg.Endpoints[0].ClassicKM2 = true
				cfg.Endpoints[0].DataCipherFallback = tc.fallback
				cfg.DataCiphers = tc.clientCiphers
				if tc.reject {
					rejectProtocol(t, cfg)
					raw, err := os.ReadFile(logPath)
					if err != nil {
						t.Fatal(err)
					}
					if !strings.Contains(string(raw), "SENT CONTROL") {
						t.Fatalf("rejected fixture did not complete a push: %s", raw)
					}
					push := serverPush(string(raw))
					if tc.singleTarget && strings.Contains(push, ",cipher ") {
						t.Fatalf("2.4 non-NCP server unexpectedly pushed cipher: %s", push)
					}
					if !tc.singleTarget && strings.Contains(push, ",cipher ") {
						t.Fatalf("2.4 without IV_NCP=2 unexpectedly pushed cipher: %s", push)
					}
					return
				}
				verifyLegacyClassicSession(t, cfg, echo, tc.wantCipher, tc.name)
				raw, err := os.ReadFile(logPath)
				if err != nil {
					t.Fatal(err)
				}
				logText := string(raw)
				push := serverPush(logText)
				if !strings.Contains(push, ",peer-id ") || strings.Contains(push, ",cipher ") {
					t.Fatalf("2.4 non-NCP fixture push = %q; want peer-id without cipher", push)
				}
				if strings.Contains(logText, "'cipher' is used inconsistently") {
					t.Fatal("2.4 non-NCP fixture observed an inconsistent advertised cipher hint")
				}
			})
		}
	}

	// OpenVPN 2.5 with --ncp-disable still pushes a cipher. Its fallback is
	// therefore ignored in favor of the authenticated pushed cipher.
	if version == "2.5.11" {
		t.Run("tcp/non_ncp_pushed_cipher_over_fallback", func(t *testing.T) {
			port, echo, logPath := startLegacyDataPeer(t, f, version, "tcp",
				"AES-256-GCM", "AES-256-GCM:AES-128-GCM", "--ncp-disable")
			cfg := f.config(pki, "tcp", "tls", port, false)
			cfg.Endpoints[0].ClassicKM2 = true
			cfg.Endpoints[0].DataCipherFallback = "AES-128-GCM"
			verifyLegacyClassicSession(t, cfg, echo, "AES-256-GCM", "2.5 non-NCP")
			raw, err := os.ReadFile(logPath)
			if err != nil {
				t.Fatal(err)
			}
			if push := serverPush(string(raw)); !strings.Contains(push, ",cipher AES-256-GCM") {
				t.Fatalf("2.5 non-NCP fixture did not push cipher: %q", push)
			}
		})
	}

	t.Run("no_common_cipher_rejected", func(t *testing.T) {
		port, _, _ := startLegacyDataPeer(t, f, version, "tcp", "AES-128-GCM", "AES-128-GCM")
		cfg := f.config(pki, "tcp", "tls", port, false)
		cfg.Endpoints[0].ClassicKM2 = true
		cfg.DataCiphers = []string{"AES-256-GCM"}
		c, err := client.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		err = c.Connect(t.Context())
		var failure *client.Error
		want := client.CodeAuthentication
		if version == "2.4.12" {
			// 2.4 pushes no cipher and the client rejects missing selection;
			// 2.5 sends an authenticated AUTH_FAILED for no shared cipher.
			want = client.CodeProtocol
		}
		if !errors.As(err, &failure) || failure.Code != want {
			t.Fatalf("no-common-cipher Connect = %v, want redacted %s rejection", err, want)
		}
		if _, ok := c.ControlInfo(); ok {
			t.Fatal("rejected no-common-cipher negotiation published control information")
		}
		if _, ok := c.ActiveEndpoint(); ok {
			t.Fatal("rejected no-common-cipher negotiation published an active endpoint")
		}
	})
}

func startLegacyDataPeer(t *testing.T, f fixture, version, network, serverCipher, serverCiphers string, extra ...string) (uint16, *net.UDPConn, string) {
	t.Helper()
	port := localPort(t, network)
	proto := "udp4"
	if network == "tcp" {
		proto = "tcp4-server"
	}
	args := []string{
		"--dev", dataDevice, "--proto", proto, "--local", "127.0.0.1", "--port", strconv.Itoa(int(port)),
		"--server", "10.49.0.0", "255.255.255.0", "--topology", "subnet", "--ifconfig-noexec", "--route-noexec",
		"--ca", "ca.pem", "--cert", "server.pem", "--key", "server.key", "--dh", "none",
		"--tls-version-min", "1.2", "--tls-version-max", "1.2", "--cipher", serverCipher, "--verb", "4",
	}
	if serverCiphers != "" {
		if version == "2.4.12" {
			args = append(args, "--ncp-ciphers", serverCiphers)
		} else {
			args = append(args, "--data-ciphers", serverCiphers)
		}
	}
	renegSec := "2"
	if version == "2.4.12" {
		// The 2.4 server's initial PUSH_REPLY can follow the PUSH_REQUEST by
		// about three seconds on this fixture; keep rekeying after setup.
		renegSec = "5"
	}
	args = append(args, "--reneg-sec", renegSec)
	args = append(args, extra...)
	_, logPath := f.launchArgs(t, args)
	configureLink(t, dataDevice, "10.49.0.1/24")
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(10, 49, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	return port, echo, logPath
}

func verifyLegacyClassicSession(t *testing.T, cfg client.Config, echo *net.UDPConn, wantCipher, tag string) {
	t.Helper()
	c, app := connectData(t, cfg)
	info, ok := c.ControlInfo()
	if !ok || info.DataCipher != wantCipher || info.KeyDerivation != client.KeyDerivationClassicKM2 ||
		info.DataFormat != client.DataFormatV2 || info.TLSVersion != tls.VersionTLS12 ||
		!info.TunnelIP.Is4() || info.TunnelIP.String() != "10.49.0.2" || info.PeerID == 0xffffff {
		t.Fatalf("initial classic negotiation = %+v (ok=%v)", info, ok)
	}
	initialAttempts := c.AttemptReports(0)
	if len(initialAttempts) != 1 || initialAttempts[0].Stage != client.StageConnected ||
		initialAttempts[0].Generation != 1 || c.Stats().Reconnects != 0 {
		t.Fatalf("unexpected initial connection reports = %+v", initialAttempts)
	}
	roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("classic before rekey "+tag))
	initialID := info.KeyID
	wantID := (initialID % 7) + 1
	waitForKeyIDWithin(t, c, wantID, 8*time.Second)
	after, ok := c.ControlInfo()
	if !ok || after.KeyID != wantID || after.DataCipher != info.DataCipher ||
		after.KeyDerivation != info.KeyDerivation || after.DataFormat != info.DataFormat ||
		after.PeerID != info.PeerID || after.TunnelIP != info.TunnelIP {
		t.Fatalf("classic rekey changed policy: before=%+v after=%+v", info, after)
	}
	if reports := c.RekeyReports(); len(reports) == 0 || reports[len(reports)-1].Code != "" {
		t.Fatalf("missing successful classic rekey report: %+v", reports)
	}
	attempts := c.AttemptReports(0)
	stats := c.Stats()
	if len(attempts) != 1 || stats.Connections != 1 || stats.Reconnects != 0 ||
		len(c.CompletedGenerationReports(0)) != 0 {
		t.Fatalf("classic rekey reconnected: attempts=%+v stats=%+v generations=%+v",
			attempts, stats, c.CompletedGenerationReports(0))
	}
	roundtrip(t, app, echo, after.TunnelIP.AsSlice(), []byte("classic after rekey "+tag))
}

func serverPush(log string) string {
	for line := range strings.SplitSeq(log, "\n") {
		if strings.Contains(line, "SENT CONTROL") && strings.Contains(line, "PUSH_REPLY") {
			return line
		}
	}
	return ""
}

func rejectProtocol(t *testing.T, cfg client.Config) {
	t.Helper()
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.Connect(t.Context())
	var typed *client.Error
	if !errors.As(err, &typed) || typed.Code != client.CodeProtocol {
		t.Fatalf("Connect = %v; want %s", err, client.CodeProtocol)
	}
	if _, ok := c.ControlInfo(); ok {
		t.Fatal("rejected negotiation published control information")
	}
	if _, ok := c.ActiveEndpoint(); ok {
		t.Fatal("rejected negotiation published an active endpoint")
	}
}

// OpenVPN 2.4 and 2.5 can exit with status 1 after printing --version.
func versionExitOK(err error) bool {
	var exit *exec.ExitError
	return err == nil || errors.As(err, &exit) && exit.ExitCode() == 1
}
