//go:build linux

package interop_test

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/integrations/webauth"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/profile"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func writeAuthScript(t *testing.T, f fixture, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.dir, name), []byte(body), 0700); err != nil {
		t.Fatal(err)
	}
}

func replaceScriptValues(script string, values map[string]string) string {
	for key, value := range values {
		script = strings.ReplaceAll(script, key, value)
	}
	return script
}

func requireAuthFailure(t *testing.T, cfg client.Config, want client.ErrorCode) *client.Error {
	t.Helper()
	c, err := client.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	err = c.Connect(t.Context())
	var failure *client.Error
	if !errors.As(err, &failure) || failure.Code != want {
		t.Fatalf("Connect = %v; want %s", err, want)
	}
	if _, ok := c.ControlInfo(); ok {
		t.Fatal("unauthenticated session published control information")
	}
	if _, ok := c.ActiveEndpoint(); ok {
		t.Fatal("unauthenticated session published an active endpoint")
	}
	return failure
}

func connectAuthData(t *testing.T, cfg client.Config, echo *net.UDPConn, payload string) (*client.Client, string) {
	t.Helper()
	c, app := connectData(t, cfg)
	info, ok := c.ControlInfo()
	if !ok {
		t.Fatal("authenticated session missing control info")
	}
	roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte(payload))
	return c, info.TunnelIP.String()
}

func TestInteractiveAuthenticationOpenVPN(t *testing.T) {
	binary := interopPeer(t)
	pki := testkit.NewPKI(t)
	f := makeFixture(t, binary, pki)
	renamed64 := base64.StdEncoding.EncodeToString([]byte("renamed-user"))

	t.Run("nointeract_pending_retry", func(t *testing.T) {
		for _, prompt := range []struct{ method, message string }{
			{"crtext", "CR_TEXT:R:Enter PIN"},
			{"webauth", "WEB_AUTH:external:https://login.example.test/start"},
			{"openurl", "OPEN_URL:https://login.example.test/start"},
		} {
			t.Run(prompt.method, func(t *testing.T) {
				marker := filepath.Join(f.dir, "retry-"+prompt.method)
				writeAuthScript(t, f, "pending-retry", replaceScriptValues(`#!/bin/sh
if [ ! -f "__MARK__" ]; then
    echo first > "__MARK__"
    exit 1
fi
echo second >> "__MARK__"
printf '5\n__METHOD__\n__PROMPT__\n' > "$auth_pending_file" || exit 1
( sleep 0.5; printf '1' > "$auth_control_file" ) >/dev/null 2>&1 &
exit 2
`, map[string]string{"__MARK__": marker, "__METHOD__": prompt.method, "__PROMPT__": prompt.message}))
				port, _ := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM", "--script-security", "2", "--auth-user-pass-verify", "./pending-retry", "via-file")
				cfg := f.config(pki, "tcp", "tls", port, true)
				cfg.Retry = client.RetryPolicy{MaxAttempts: 2, AuthRetry: client.AuthRetryNoInteract, InitialBackoff: time.Millisecond}
				var calls atomic.Int32
				cfg.Authentication.Challenge = func(context.Context, client.Challenge) (string, error) { calls.Add(1); return "123", nil }
				cfg.Authentication.WebAuth = func(context.Context, string) error { calls.Add(1); return nil }
				requireAuthFailure(t, cfg, client.CodeAuthentication)
				if got, err := os.ReadFile(marker); err != nil || string(got) != "first\nsecond\n" || calls.Load() != 0 {
					t.Fatalf("pending retries %q, calls=%d, err=%v", got, calls.Load(), err)
				}
			})
		}
	})

	t.Run("nointeract_new_candidate", func(t *testing.T) {
		// Both candidates use the same verified local TLS fixture. Only the first
		// may receive an acquired SCRV1 password, even after a successful redial.
		marker := filepath.Join(f.dir, "candidate-attempts")
		writeAuthScript(t, f, "candidate-retry", replaceScriptValues(`#!/bin/sh
echo received >> "__MARK__"
printf 'TEMP[advance addr]: busy' > "$auth_failed_reason_file"
exit 1
`, map[string]string{"__MARK__": marker}))
		port, _ := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM", "--script-security", "2", "--auth-user-pass-verify", "./candidate-retry", "via-file")
		cfg := f.config(pki, "tcp", "tls", port, false)
		cfg.Endpoints[0].Host = testkit.TestServerName
		cfg.Resolver = interopResolver(func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")}, nil
		})
		var addresses []string
		cfg.Dialer = transport.SocketDialer{}.WithDialContext(func(ctx context.Context, network, addr string) (net.Conn, error) {
			addresses = append(addresses, addr)
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
		})
		cfg.Retry = client.RetryPolicy{MaxAttempts: 2, AuthRetry: client.AuthRetryNoInteract, InitialBackoff: time.Millisecond}
		var creds, otp atomic.Int32
		cfg.Authentication.Credentials = func(context.Context) (client.Credentials, error) {
			creds.Add(1)
			return client.Credentials{Username: username, Password: password}, nil
		}
		cfg.Authentication.StaticChallenge = &client.Challenge{Prompt: "Enter OTP", Required: true}
		cfg.Authentication.Challenge = func(context.Context, client.Challenge) (string, error) { otp.Add(1); return "123", nil }
		requireAuthFailure(t, cfg, client.CodeAuthentication)
		if got, err := os.ReadFile(marker); err != nil || string(got) != "received\n" || creds.Load() != 1 || otp.Load() != 1 || len(addresses) != 2 || !strings.HasPrefix(addresses[1], "127.0.0.2:") {
			t.Fatalf("server attempts %q, dials=%v creds=%d otp=%d err=%v", got, addresses, creds.Load(), otp.Load(), err)
		}
	})

	t.Run("callbacks_only_after_verified_tls", func(t *testing.T) {
		port := f.start(t, "tcp", "tls", false)
		other := testkit.NewPKI(t)
		cfg := f.config(pki, "tcp", "tls", port, false)
		cfg.TLS.CA = other.CA
		var credentials, challenge, web atomic.Int32
		cfg.Authentication.Credentials = func(context.Context) (client.Credentials, error) {
			credentials.Add(1)
			return client.Credentials{Username: username, Password: password}, nil
		}
		cfg.Authentication.Challenge = func(context.Context, client.Challenge) (string, error) {
			challenge.Add(1)
			return "123456", nil
		}
		cfg.Authentication.WebAuth = func(context.Context, string) error {
			web.Add(1)
			return nil
		}
		cfg.Authentication.StaticChallenge = &client.Challenge{Prompt: "Enter OTP"}
		requireAuthFailure(t, cfg, client.CodeCertificate)
		if credentials.Load() != 0 || challenge.Load() != 0 || web.Load() != 0 {
			t.Fatalf("callbacks ran before TLS verification: credentials=%d challenge=%d web=%d",
				credentials.Load(), challenge.Load(), web.Load())
		}
	})

	t.Run("static_otp_token_rekey", func(t *testing.T) {
		logPath := filepath.Join(f.dir, "auth-static.log")
		script := `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
printf '%s|%s\n' "$user" "$pass" >> __LOG__
[ "$user" = "interop-user" ] || exit 1
case "$pass" in SCRV1:*) ;; *) exit 1 ;; esac
rest=${pass#SCRV1:}
p64=${rest%%:*}
resp=${rest#*:}
[ "$p64" != "$rest" ] || exit 1
r64=${resp%%:*}
p=$(printf '%s' "$p64" | base64 -d 2>/dev/null) || exit 1
r=$(printf '%s' "$r64" | base64 -d 2>/dev/null) || exit 1
[ "$p" = "interop-password" ] && [ "$r" = "123456" ] || exit 1
exit 0
`
		writeAuthScript(t, f, "verify-scrv1", replaceScriptValues(script, map[string]string{"__LOG__": logPath}))
		port, echo := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
			"--script-security", "2", "--auth-user-pass-verify", "./verify-scrv1", "via-file",
			"--auth-gen-token", "120")
		cfg := f.config(pki, "tcp", "tls", port, true)
		cfg.RekeyInterval = 2 * time.Second
		var calls atomic.Int32
		cfg.Authentication.StaticChallenge = &client.Challenge{Prompt: "Enter OTP", Echo: true}
		cfg.Authentication.Challenge = func(_ context.Context, challenge client.Challenge) (string, error) {
			calls.Add(1)
			if challenge.Prompt != "Enter OTP" || !challenge.Echo || challenge.Required {
				t.Errorf("unexpected static challenge: %+v", challenge)
			}
			return "123456", nil
		}
		c, app := connectData(t, cfg)
		info, ok := c.ControlInfo()
		if !ok {
			t.Fatal("missing control info")
		}
		roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("static before rekey"))
		wantID := (info.KeyID % 7) + 1
		waitForKeyIDWithin(t, c, wantID, 8*time.Second)
		after, ok := c.ControlInfo()
		if !ok || after.KeyID != wantID || after.DataCipher != info.DataCipher ||
			after.KeyDerivation != info.KeyDerivation || after.PeerID != info.PeerID || after.TunnelIP != info.TunnelIP {
			t.Fatalf("static rekey changed policy: before=%+v after=%+v", info, after)
		}
		roundtrip(t, app, echo, after.TunnelIP.AsSlice(), []byte("static after rekey"))
		if calls.Load() != 1 {
			t.Fatalf("static OTP callback calls = %d, want 1 with auth-token", calls.Load())
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(raw), "interop-user|SCRV1:") != 1 {
			t.Fatalf("server auth script did not receive one SCRV1 attempt:\n%s", raw)
		}
	})

	t.Run("profile_static_challenge_and_auth_retry", func(t *testing.T) {
		logPath := filepath.Join(f.dir, "auth-profile.log")
		script := `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
printf '%s|%s\n' "$user" "$pass" >> __LOG__
[ "$user" = "interop-user" ] && [ "$pass" = "__SCRV1__" ] && exit 0
exit 1
`
		writeAuthScript(t, f, "verify-profile-scrv1", replaceScriptValues(script, map[string]string{
			"__LOG__": logPath,
			"__SCRV1__": "SCRV1:" + base64.StdEncoding.EncodeToString([]byte(password)) + ":" +
				base64.StdEncoding.EncodeToString([]byte("123456")),
		}))
		port, echo := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
			"--script-security", "2", "--auth-user-pass-verify", "./verify-profile-scrv1", "via-file")
		source := "client\ndev tun\nremote 127.0.0.1 " + strconv.Itoa(int(port)) + " tcp4-client\n" +
			"remote-cert-tls server\nverify-x509-name " + testkit.TestServerName + " name\n" +
			"auth-user-pass\nstatic-challenge \"Enter OTP\" 1\nauth-retry interact\n" +
			"<ca>\n" + string(pki.CA) + "</ca>\n" +
			"<cert>\n" + string(pki.Client.Certificate) + "</cert>\n" +
			"<key>\n" + string(pki.Client.PrivateKey) + "</key>\n"
		var calls atomic.Int32
		cfg, _, err := profile.Parse(strings.NewReader(source), profile.Options{
			Credentials: &client.Credentials{Username: username, Password: password},
			Authentication: client.Authentication{Challenge: func(_ context.Context, challenge client.Challenge) (string, error) {
				calls.Add(1)
				if challenge.Prompt != "Enter OTP" || !challenge.Echo {
					t.Errorf("profile challenge = %+v", challenge)
				}
				return "123456", nil
			}},
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: cfg.Retry.AuthRetry,
			InitialBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
		if cfg.Retry.AuthRetry != client.AuthRetryInteract {
			t.Fatalf("profile auth-retry = %v", cfg.Retry.AuthRetry)
		}
		connectAuthData(t, cfg, echo, "profile static traffic")
		if calls.Load() != 1 {
			t.Fatalf("profile static challenge calls = %d, want 1", calls.Load())
		}
	})

	t.Run("static_otp_wrong_retry_modes", func(t *testing.T) {
		logPath := filepath.Join(f.dir, "auth-static-wrong.log")
		script := `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
printf '%s|%s\n' "$user" "$pass" >> __LOG__
[ "$user" = "interop-user" ] || exit 1
[ "$pass" = "__SCRV1__" ] || exit 1
`
		writeAuthScript(t, f, "verify-scrv1-wrong", replaceScriptValues(script, map[string]string{
			"__LOG__": logPath,
			"__SCRV1__": "SCRV1:" + base64.StdEncoding.EncodeToString([]byte(password)) + ":" +
				base64.StdEncoding.EncodeToString([]byte("123456")),
		}))
		port, echo := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
			"--script-security", "2", "--auth-user-pass-verify", "./verify-scrv1-wrong", "via-file")

		t.Run("none-terminal", func(t *testing.T) {
			cfg := f.config(pki, "tcp", "tls", port, true)
			calls := 0
			cfg.Authentication.StaticChallenge = &client.Challenge{Prompt: "Enter OTP"}
			cfg.Authentication.Challenge = func(context.Context, client.Challenge) (string, error) {
				calls++
				return "wrong", nil
			}
			requireAuthFailure(t, cfg, client.CodeAuthentication)
			if calls != 1 {
				t.Fatalf("terminal static OTP callback calls = %d", calls)
			}
		})
		t.Run("interact-retry", func(t *testing.T) {
			cfg := f.config(pki, "tcp", "tls", port, true)
			cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: client.AuthRetryInteract,
				InitialBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
			calls := 0
			cfg.Authentication.StaticChallenge = &client.Challenge{Prompt: "Enter OTP"}
			cfg.Authentication.Challenge = func(context.Context, client.Challenge) (string, error) {
				calls++
				if calls == 1 {
					return "wrong", nil
				}
				return "123456", nil
			}
			connectAuthData(t, cfg, echo, "static retry traffic")
			if calls != 2 {
				t.Fatalf("interact static OTP callback calls = %d, want 2", calls)
			}
		})
	})

	t.Run("dynamic_crv1_username_retry_token", func(t *testing.T) {
		logPath := filepath.Join(f.dir, "auth-crv1.log")
		script := `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
printf '%s|%s\n' "$user" "$pass" >> __LOG__
case "$pass" in
  CRV1::dyn-state-2::8675309)
    [ "$user" = "renamed-user" ] && exit 0
    ;;
  CRV1::dyn-state::8675309)
    [ "$user" = "renamed-user" ] && exit 0
    ;;
  CRV1::dyn-state::*)
    printf 'CRV1:R,E:dyn-state-2:__RENAMED__:Second: dynamic PIN' > "$auth_failed_reason_file"
    exit 1
    ;;
  CRV1::*)
    printf 'dynamic authentication denied' > "$auth_failed_reason_file"
    exit 1
    ;;
esac
printf 'CRV1:R,E:dyn-state:__RENAMED__:First: dynamic PIN' > "$auth_failed_reason_file"
exit 1
`
		writeAuthScript(t, f, "verify-crv1", replaceScriptValues(script, map[string]string{
			"__LOG__": logPath, "__RENAMED__": renamed64,
		}))
		port, echo := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
			"--script-security", "2", "--auth-user-pass-verify", "./verify-crv1", "via-file",
			"--auth-gen-token", "120")
		cfg := f.config(pki, "tcp", "tls", port, true)
		cfg.RekeyInterval = 2 * time.Second
		cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: client.AuthRetryInteract,
			InitialBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
		var prompts atomic.Int32
		var credentialCalls atomic.Int32
		cfg.Credentials = nil
		cfg.Authentication.Credentials = func(context.Context) (client.Credentials, error) {
			credentialCalls.Add(1)
			return client.Credentials{Username: username, Password: password}, nil
		}
		cfg.Authentication.Challenge = func(_ context.Context, challenge client.Challenge) (string, error) {
			calls := prompts.Add(1)
			switch calls {
			case 1:
				if challenge.Prompt != "First: dynamic PIN" || !challenge.Echo || !challenge.Required {
					t.Errorf("unexpected first dynamic challenge: %+v", challenge)
				}
				return "wrong", nil
			case 2:
				if challenge.Prompt != "Second: dynamic PIN" || !challenge.Echo || !challenge.Required {
					t.Errorf("unexpected second dynamic challenge: %+v", challenge)
				}
				return "8675309", nil
			default:
				t.Fatalf("unexpected extra dynamic challenge: %+v", challenge)
				return "", nil
			}
		}
		c, app := connectData(t, cfg)
		info, ok := c.ControlInfo()
		if !ok {
			t.Fatal("missing dynamic control info")
		}
		roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("dynamic before rekey"))
		wantID := (info.KeyID % 7) + 1
		waitForKeyIDWithin(t, c, wantID, 8*time.Second)
		after, ok := c.ControlInfo()
		if !ok || after.KeyID != wantID || after.DataCipher != info.DataCipher || after.TunnelIP != info.TunnelIP {
			t.Fatalf("dynamic rekey changed policy: before=%+v after=%+v", info, after)
		}
		roundtrip(t, app, echo, after.TunnelIP.AsSlice(), []byte("dynamic after rekey"))
		if prompts.Load() != 2 || credentialCalls.Load() != 1 {
			t.Fatalf("dynamic prompts=%d credential calls=%d, want 2/1", prompts.Load(), credentialCalls.Load())
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		if !strings.Contains(text, "renamed-user|CRV1::dyn-state::wrong") ||
			!strings.Contains(text, "renamed-user|CRV1::dyn-state-2::8675309") ||
			strings.Count(text, "renamed-user|CRV1::") != 2 {
			t.Fatalf("unexpected CRV1 server exchanges:\n%s", text)
		}
	})

	t.Run("dynamic_crv1_terminal_and_nointeract", func(t *testing.T) {
		logPath := filepath.Join(f.dir, "auth-crv1-terminal.log")
		script := `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
printf '%s|%s\n' "$user" "$pass" >> __LOG__
printf 'CRV1:R:state-terminal:__RENAMED__:Dynamic PIN' > "$auth_failed_reason_file"
exit 1
`
		writeAuthScript(t, f, "verify-crv1-terminal", replaceScriptValues(script, map[string]string{
			"__LOG__": logPath, "__RENAMED__": renamed64,
		}))
		port, _ := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
			"--script-security", "2", "--auth-user-pass-verify", "./verify-crv1-terminal", "via-file")
		for _, mode := range []client.AuthRetryMode{client.AuthRetryNone, client.AuthRetryNoInteract} {
			t.Run(map[client.AuthRetryMode]string{
				client.AuthRetryNone: "none", client.AuthRetryNoInteract: "nointeract",
			}[mode], func(t *testing.T) {
				cfg := f.config(pki, "tcp", "tls", port, true)
				cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: mode,
					InitialBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
				calls := 0
				cfg.Authentication.Challenge = func(context.Context, client.Challenge) (string, error) {
					calls++
					return "8675309", nil
				}
				requireAuthFailure(t, cfg, client.CodeAuthentication)
				if calls != 0 {
					t.Fatalf("mode %v invoked challenge callback %d times", mode, calls)
				}
			})
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Count(string(raw), "interop-user|interop-password"); got != 2 {
			t.Fatalf("terminal CRV1 attempts = %d, want 2 (none + nointeract):\n%s", got, raw)
		}
	})

	t.Run("open_url_success_and_not_completion", func(t *testing.T) {
		const pending = `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
[ "$user" = "__USER__" ] && [ "$pass" = "__PASS__" ] || exit 1
printf '5\nopenurl\nOPEN_URL:https://login.example.test/start?state=one\n' > "$auth_pending_file" || exit 1
( sleep 0.3; printf '__RESULT__' > "$auth_control_file" ) >/dev/null 2>&1 &
exit 2
`
		t.Run("success", func(t *testing.T) {
			writeAuthScript(t, f, "defer-openurl-ok", replaceScriptValues(pending, map[string]string{
				"__USER__": username, "__PASS__": password, "__RESULT__": "1",
			}))
			port, echo := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
				"--script-security", "2", "--auth-user-pass-verify", "./defer-openurl-ok", "via-file")
			cfg := f.config(pki, "tcp", "tls", port, true)
			opened := 0
			loginURL := ""
			handler, err := webauth.New("https://login.example.test", "https://app.example.test/callback",
				time.Second, func(_ context.Context, address, state string) (string, error) {
					opened++
					loginURL = address
					return "https://app.example.test/callback?state=" + state, nil
				})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Authentication.WebAuth = handler
			connectAuthData(t, cfg, echo, "openurl traffic")
			if opened != 1 || loginURL != "https://login.example.test/start?state=one" {
				t.Fatalf("OPEN_URL handoffs opened=%d url=%q", opened, loginURL)
			}
		})
		t.Run("denied_not_completion", func(t *testing.T) {
			writeAuthScript(t, f, "defer-openurl-deny", replaceScriptValues(pending, map[string]string{
				"__USER__": username, "__PASS__": password, "__RESULT__": "0",
			}))
			port, _ := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
				"--script-security", "2", "--auth-user-pass-verify", "./defer-openurl-deny", "via-file")
			cfg := f.config(pki, "tcp", "tls", port, true)
			var gotURLs []string
			cfg.Authentication.WebAuth = func(_ context.Context, address string) error {
				gotURLs = append(gotURLs, address)
				return nil
			}
			requireAuthFailure(t, cfg, client.CodeAuthentication)
			if len(gotURLs) != 1 {
				t.Fatalf("denied OPEN_URL handoffs = %v", gotURLs)
			}
		})
		t.Run("insecure_url", func(t *testing.T) {
			invalid := strings.Replace(pending, "https://login.example.test/start?state=one", "http://login.example.test/start", 1)
			writeAuthScript(t, f, "defer-openurl-insecure", replaceScriptValues(invalid, map[string]string{
				"__USER__": username, "__PASS__": password, "__RESULT__": "1",
			}))
			port, _ := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
				"--script-security", "2", "--auth-user-pass-verify", "./defer-openurl-insecure", "via-file")
			cfg := f.config(pki, "tcp", "tls", port, true)
			calls := 0
			cfg.Authentication.WebAuth = func(context.Context, string) error {
				calls++
				return nil
			}
			requireAuthFailure(t, cfg, client.CodeAuthentication)
			if calls != 0 {
				t.Fatalf("insecure OPEN_URL reached callback %d times", calls)
			}
		})
	})

	t.Run("temporary_auth_failure_and_retry_modes", func(t *testing.T) {
		t.Run("temporary_backoff", func(t *testing.T) {
			tempLog := filepath.Join(f.dir, "auth-temp.log")
			tempScript := `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
printf '%s|%s\n' "$user" "$pass" >> __LOG__
[ "$user" = "interop-user" ] && [ "$pass" = "interop-password" ] || exit 1
if [ ! -f __MARK__ ]; then
  : > __MARK__
  printf 'TEMP[backoff 1,advance no]: busy' > "$auth_failed_reason_file"
  exit 1
fi
exit 0
`
			writeAuthScript(t, f, "verify-temp", replaceScriptValues(tempScript, map[string]string{
				"__LOG__": tempLog, "__MARK__": filepath.Join(f.dir, "temp.mark"),
			}))
			port, echo := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
				"--script-security", "2", "--auth-user-pass-verify", "./verify-temp", "via-file")
			cfg := f.config(pki, "tcp", "tls", port, true)
			cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: client.AuthRetryInteract,
				InitialBackoff: 10 * time.Millisecond, MaxBackoff: 2 * time.Second}
			start := time.Now()
			connectAuthData(t, cfg, echo, "temp retry traffic")
			if elapsed := time.Since(start); elapsed < time.Second {
				t.Fatalf("server TEMP backoff returned after %v", elapsed)
			}
		})
		t.Run("interact_and_nointeract", func(t *testing.T) {
			retryLog := filepath.Join(f.dir, "auth-retry.log")
			retryScript := `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
printf '%s|%s\n' "$user" "$pass" >> __LOG__
[ "$user" = "interop-user" ] && [ "$pass" = "interop-password" ] || exit 1
`
			writeAuthScript(t, f, "verify-retry", replaceScriptValues(retryScript, map[string]string{"__LOG__": retryLog}))

			t.Run("interact", func(t *testing.T) {
				portRetry, echoRetry := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
					"--script-security", "2", "--auth-user-pass-verify", "./verify-retry", "via-file")
				cfg := f.config(pki, "tcp", "tls", portRetry, false)
				cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: client.AuthRetryInteract,
					InitialBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
				var calls atomic.Int32
				cfg.Authentication.Credentials = func(context.Context) (client.Credentials, error) {
					n := calls.Add(1)
					if n == 1 {
						return client.Credentials{Username: username, Password: "wrong-password"}, nil
					}
					return client.Credentials{Username: username, Password: password}, nil
				}
				connectAuthData(t, cfg, echoRetry, "interact retry traffic")
				if calls.Load() != 2 {
					t.Fatalf("interact credential callback calls = %d, want 2", calls.Load())
				}
			})
			t.Run("nointeract", func(t *testing.T) {
				portNoInteract, _ := startDataPeer(t, f, "tcp", "tls", false, "1.2", "AES-256-GCM",
					"--script-security", "2", "--auth-user-pass-verify", "./verify-retry", "via-file")
				cfg := f.config(pki, "tcp", "tls", portNoInteract, false)
				cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: client.AuthRetryNoInteract,
					InitialBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond}
				var calls atomic.Int32
				cfg.Authentication.Credentials = func(context.Context) (client.Credentials, error) {
					n := calls.Add(1)
					if n == 1 {
						return client.Credentials{Username: username, Password: "wrong-password"}, nil
					}
					return client.Credentials{Username: username, Password: password}, nil
				}
				requireAuthFailure(t, cfg, client.CodeAuthentication)
				if calls.Load() != 1 {
					t.Fatalf("nointeract credential callback calls = %d, want 1", calls.Load())
				}
			})
		})
	})
}

func TestLegacyInteractiveAuthentication(t *testing.T) {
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
	logPath := filepath.Join(f.dir, "legacy-auth.log")
	scrv1 := "SCRV1:" + base64.StdEncoding.EncodeToString([]byte(password)) + ":" +
		base64.StdEncoding.EncodeToString([]byte("123456"))
	script := `#!/bin/sh
file="$1"
user=$(sed -n '1p' "$file")
pass=$(sed -n '2p' "$file")
printf '%s|%s\n' "$user" "$pass" >> __LOG__
[ "$user" = "interop-user" ] && [ "$pass" = "__SCRV1__" ] && exit 0
exit 1
`
	writeAuthScript(t, f, "verify-legacy-scrv1", replaceScriptValues(script, map[string]string{
		"__LOG__": logPath, "__SCRV1__": scrv1,
	}))

	t.Run("static_otp_token_rekey", func(t *testing.T) {
		port, echo, _ := startLegacyDataPeer(t, f, version, "tcp", "AES-256-GCM", "AES-256-GCM:AES-128-GCM",
			"--script-security", "2", "--auth-user-pass-verify", "./verify-legacy-scrv1", "via-file",
			"--auth-gen-token", "120")
		cfg := f.config(pki, "tcp", "tls", port, true)
		cfg.Endpoints[0].ClassicKM2 = true
		cfg.RekeyInterval = 2 * time.Second
		var calls atomic.Int32
		cfg.Authentication.StaticChallenge = &client.Challenge{Prompt: "Enter OTP"}
		cfg.Authentication.Challenge = func(context.Context, client.Challenge) (string, error) {
			calls.Add(1)
			return "123456", nil
		}
		c, app := connectData(t, cfg)
		info, ok := c.ControlInfo()
		if !ok {
			t.Fatal("missing legacy control info")
		}
		roundtrip(t, app, echo, info.TunnelIP.AsSlice(), []byte("legacy static before rekey"))
		wantID := (info.KeyID % 7) + 1
		waitForKeyIDWithin(t, c, wantID, 10*time.Second)
		after, ok := c.ControlInfo()
		if !ok || after.KeyID != wantID || after.DataCipher != info.DataCipher ||
			after.KeyDerivation != info.KeyDerivation || after.PeerID != info.PeerID || after.TunnelIP != info.TunnelIP {
			t.Fatalf("legacy static rekey changed policy: before=%+v after=%+v", info, after)
		}
		roundtrip(t, app, echo, after.TunnelIP.AsSlice(), []byte("legacy static after rekey"))
		if calls.Load() != 1 {
			t.Fatalf("legacy static OTP callback calls = %d, want 1", calls.Load())
		}
		raw, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Count(string(raw), "interop-user|SCRV1:") != 1 {
			t.Fatalf("legacy server did not receive one SCRV1 attempt:\n%s", raw)
		}
	})

	t.Run("static_otp_retry", func(t *testing.T) {
		port, echo, _ := startLegacyDataPeer(t, f, version, "tcp", "AES-256-GCM", "AES-256-GCM:AES-128-GCM",
			"--script-security", "2", "--auth-user-pass-verify", "./verify-legacy-scrv1", "via-file")
		cfg := f.config(pki, "tcp", "tls", port, true)
		cfg.Endpoints[0].ClassicKM2 = true
		cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: client.AuthRetryInteract,
			InitialBackoff: 10 * time.Millisecond, MaxBackoff: 50 * time.Millisecond}
		var retryCalls atomic.Int32
		cfg.Authentication.StaticChallenge = &client.Challenge{Prompt: "Enter OTP"}
		cfg.Authentication.Challenge = func(context.Context, client.Challenge) (string, error) {
			if retryCalls.Add(1) == 1 {
				return "wrong", nil
			}
			return "123456", nil
		}
		connectAuthData(t, cfg, echo, "legacy retry traffic")
		if retryCalls.Load() != 2 {
			t.Fatalf("legacy static retry callback calls = %d, want 2", retryCalls.Load())
		}
	})

	// Give deferred management decisions the same headroom as OPEN_URL.
	// The short rollover fixture can expire a pending decision before
	// client-auth-nt arrives on 2.5. Keep the static rekey case separate.
	t.Run("dynamic_crv1_management", func(t *testing.T) {
		renamed := base64.StdEncoding.EncodeToString([]byte("renamed-user"))
		mgmtPort := freeManagementPort(t)
		port, echo, _ := startLegacyDataPeer(t, f, version, "tcp", "AES-256-GCM", "AES-256-GCM:AES-128-GCM",
			"--management", "127.0.0.1", strconv.Itoa(mgmtPort), "--management-client-auth", "--reneg-sec", "30")
		conn := dialLegacyManagement(t, mgmtPort)
		var mu sync.Mutex
		var seen []string
		serveLegacyManagement(t, conn, func(session *legacyManagementSession, cid, kid int, env map[string]string, reauth bool) {
			mu.Lock()
			seen = append(seen, env["username"]+"|"+env["password"])
			mu.Unlock()
			if env["username"] == "renamed-user" && env["password"] == "CRV1::legacy-state::8675309" {
				session.allow(cid, kid)
				return
			}
			session.deny(cid, kid, "dynamic challenge required",
				"CRV1:R,E:legacy-state:"+renamed+":Legacy dynamic PIN")
		})
		cfg := f.config(pki, "tcp", "tls", port, true)
		cfg.Endpoints[0].ClassicKM2 = true
		cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: client.AuthRetryInteract,
			InitialBackoff: 10 * time.Millisecond, MaxBackoff: 100 * time.Millisecond}
		var prompts atomic.Int32
		cfg.Authentication.Challenge = func(_ context.Context, challenge client.Challenge) (string, error) {
			prompts.Add(1)
			if challenge.Prompt != "Legacy dynamic PIN" || !challenge.Required || !challenge.Echo {
				t.Errorf("legacy dynamic challenge = %+v", challenge)
			}
			return "8675309", nil
		}
		connectAuthData(t, cfg, echo, "legacy dynamic traffic")
		mu.Lock()
		got := strings.Join(seen, "\n")
		mu.Unlock()
		if prompts.Load() != 1 || !strings.Contains(got, "interop-user|interop-password") ||
			!strings.Contains(got, "renamed-user|CRV1::legacy-state::8675309") {
			t.Fatalf("legacy dynamic exchanges prompts=%d:\n%s", prompts.Load(), got)
		}
	})

	t.Run("temporary_auth_failure_management", func(t *testing.T) {
		mgmtPort := freeManagementPort(t)
		port, echo, _ := startLegacyDataPeer(t, f, version, "tcp", "AES-256-GCM", "AES-256-GCM:AES-128-GCM",
			"--management", "127.0.0.1", strconv.Itoa(mgmtPort), "--management-client-auth", "--reneg-sec", "30")
		conn := dialLegacyManagement(t, mgmtPort)
		var mu sync.Mutex
		attempts := 0
		serveLegacyManagement(t, conn, func(session *legacyManagementSession, cid, kid int, env map[string]string, reauth bool) {
			mu.Lock()
			attempts++
			attempt := attempts
			mu.Unlock()
			if attempt == 1 {
				session.deny(cid, kid, "temporarily unavailable", "TEMP[backoff 1,advance no]: busy")
				return
			}
			session.allow(cid, kid)
		})
		cfg := f.config(pki, "tcp", "tls", port, true)
		cfg.Endpoints[0].ClassicKM2 = true
		cfg.Retry = client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts, AuthRetry: client.AuthRetryInteract,
			InitialBackoff: 10 * time.Millisecond, MaxBackoff: 2 * time.Second}
		start := time.Now()
		connectAuthData(t, cfg, echo, "legacy temp traffic")
		if elapsed := time.Since(start); elapsed < time.Second {
			t.Fatalf("legacy TEMP backoff returned after %v", elapsed)
		}
		mu.Lock()
		got := attempts
		mu.Unlock()
		if got != 2 {
			t.Fatalf("legacy TEMP attempts = %d, want 2", got)
		}
	})

	t.Run("open_url_management", func(t *testing.T) {
		if version == "2.4.12" {
			t.Skip("OpenVPN 2.4 has no client-pending-auth management command; covered by protocol fixtures")
		}
		mgmtPort := freeManagementPort(t)
		port, echo, _ := startLegacyDataPeer(t, f, version, "tcp", "AES-256-GCM", "AES-256-GCM:AES-128-GCM",
			"--management", "127.0.0.1", strconv.Itoa(mgmtPort), "--management-client-auth", "--reneg-sec", "30")
		conn := dialLegacyManagement(t, mgmtPort)
		serveLegacyManagement(t, conn, func(session *legacyManagementSession, cid, kid int, env map[string]string, reauth bool) {
			session.send(fmt.Sprintf("client-pending-auth %d OPEN_URL:https://login.example.test/start?state=one", cid))
			go func() {
				time.Sleep(250 * time.Millisecond)
				session.allow(cid, kid)
			}()
		})
		cfg := f.config(pki, "tcp", "tls", port, true)
		cfg.Endpoints[0].ClassicKM2 = true
		var opened []string
		cfg.Authentication.WebAuth = func(_ context.Context, address string) error {
			opened = append(opened, address)
			return nil
		}
		connectAuthData(t, cfg, echo, "legacy openurl traffic")
		if len(opened) != 1 || opened[0] != "https://login.example.test/start?state=one" {
			t.Fatalf("legacy OPEN_URL handoffs = %v", opened)
		}
	})
}
