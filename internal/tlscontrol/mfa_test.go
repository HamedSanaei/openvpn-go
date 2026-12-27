package tlscontrol

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestStaticChallengeSerializationAndValidation(t *testing.T) {
	ctx := t.Context()
	var got Challenge
	calls := 0
	interaction := Interaction{
		Challenge: func(_ context.Context, challenge Challenge) (string, error) {
			calls++
			got = challenge
			return "8675309", nil
		},
		StaticChallenge: &Challenge{Prompt: "Enter token PIN", Echo: true},
	}
	auth := NewAuthentication(Credentials{Username: "foo", Password: "bar"})
	retry := NewAuthRetryState(false)
	defer retry.Clear()
	cred, err := auth.forHandshake(ctx, interaction, retry)
	if err != nil || calls != 1 || got.Prompt != "Enter token PIN" || !got.Echo || got.Required {
		t.Fatalf("static challenge result = %+v, %v, challenge=%+v calls=%d", cred, err, got, calls)
	}
	wantPassword := "SCRV1:" + base64.StdEncoding.EncodeToString([]byte("bar")) + ":" +
		base64.StdEncoding.EncodeToString([]byte("8675309"))
	if cred.Username != "foo" || cred.Password != wantPassword {
		t.Fatalf("static credentials = %+v, want SCRV1 %q", cred, wantPassword)
	}
	if err := cred.Validate(); err != nil {
		t.Fatalf("SCRV1 credential did not validate: %v", err)
	}

	// A valid session token takes precedence and never prompts for another OTP.
	auth.set([]byte("session-token"), "token-user")
	interaction.Challenge = func(context.Context, Challenge) (string, error) {
		t.Fatal("token handshake invoked challenge callback")
		return "", nil
	}
	tokenCred, err := auth.forHandshake(ctx, interaction, retry)
	if err != nil || tokenCred.Username != "token-user" || tokenCred.Password != "session-token" {
		t.Fatalf("token credential = %+v, %v", tokenCred, err)
	}

	// Missing callback and malformed prompts are rejected before use.
	if err := validateClientOptions(Options{Interaction: Interaction{
		StaticChallenge: &Challenge{Prompt: "Enter token PIN"},
	}}); !errors.Is(err, ErrConfig) {
		t.Fatalf("classic missing challenge callback = %v", err)
	}
	for _, prompt := range []string{"", strings.Repeat("x", maxChallengeText+1), "line\nbreak", "nul\x00"} {
		if err := validateClientOptions(Options{Interaction: Interaction{
			Challenge:       interaction.Challenge,
			StaticChallenge: &Challenge{Prompt: prompt},
		}}); !errors.Is(err, ErrConfig) {
			t.Fatalf("invalid static prompt %q accepted: %v", prompt, err)
		}
	}

	for _, tc := range []struct {
		name     string
		password string
		answer   string
		required bool
		wantErr  error
	}{
		{"empty-response", "bar", "", false, nil},
		{"required-empty", "bar", "", true, ErrAuth},
		{"oversized-response", "bar", strings.Repeat("r", maxKeyString), false, ErrAuth},
		{"oversized-password", strings.Repeat("p", 2900), strings.Repeat("r", 400), false, ErrAuth},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			interaction := Interaction{
				Challenge: func(context.Context, Challenge) (string, error) {
					calls++
					return tc.answer, nil
				},
				StaticChallenge: &Challenge{Prompt: "Enter token PIN", Required: tc.required},
			}
			auth := NewAuthentication(Credentials{Username: "foo", Password: tc.password})
			retry := NewAuthRetryState(false)
			defer retry.Clear()
			cred, err := auth.forHandshake(ctx, interaction, retry)
			if !errors.Is(err, tc.wantErr) || calls != 1 {
				t.Fatalf("static challenge error = %v, calls=%d, want %v", err, calls, tc.wantErr)
			}
			if tc.wantErr == nil && tc.answer == "" && !strings.HasSuffix(cred.Password, ":") {
				t.Fatalf("empty static response was not encoded: %q", cred.Password)
			}
		})
	}

	for _, tc := range []struct {
		name string
		cb   func(context.Context) (string, error)
		want error
	}{
		{"callback-error", func(context.Context) (string, error) {
			return "", errors.New("private-callback-secret")
		}, ErrAuth},
		{"callback-canceled", func(context.Context) (string, error) {
			return "", context.Canceled
		}, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			interaction := Interaction{
				Challenge: func(ctx context.Context, _ Challenge) (string, error) {
					calls++
					return tc.cb(ctx)
				},
				StaticChallenge: &Challenge{Prompt: "Enter token PIN"},
			}
			auth := NewAuthentication(Credentials{Username: "foo", Password: "bar"})
			_, err := auth.forHandshake(ctx, interaction, NewAuthRetryState(false))
			if !errors.Is(err, tc.want) || strings.Contains(err.Error(), "private-callback-secret") || calls != 1 {
				t.Fatalf("static callback failure = %v, calls=%d", err, calls)
			}
		})
	}
	t.Run("context-canceled-while-waiting", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		started := make(chan struct{})
		done := make(chan error, 1)
		go func() {
			auth := NewAuthentication(Credentials{Username: "foo", Password: "bar"})
			_, err := auth.forHandshake(ctx, Interaction{
				Challenge: func(cb context.Context, _ Challenge) (string, error) {
					close(started)
					<-cb.Done()
					return "", cb.Err()
				},
				StaticChallenge: &Challenge{Prompt: "Enter token PIN"},
			}, NewAuthRetryState(false))
			done <- err
		}()
		<-started
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled static callback = %v", err)
		}
	})
}

func TestAuthFailureParsing(t *testing.T) {
	challenge, ok := parseDynamicChallenge("CRV1:R,E:state-1:Y3Ix:Enter: token: PIN")
	if !ok || challenge.Prompt != "Enter: token: PIN" || !challenge.Required || !challenge.Echo ||
		challenge.stateID != "state-1" || challenge.username != "cr1" {
		t.Fatalf("valid CRV1 parse = %+v, %v", challenge, ok)
	}
	for _, reason := range []string{
		"CRV1:R:E::Y3Ix:prompt",
		"CRV1:X:state:Y3Ix:prompt",
		"CRV1:R:R:state:Y3Ix:prompt",
		"CRV1:R,E:state:not-base64:prompt",
		"CRV1:R,E:state:Y3Ix:" + strings.Repeat("p", maxChallengeText+1),
		"CRV1:R,E:" + strings.Repeat("s", maxChallengeState+1) + ":Y3Ix:prompt",
		"CRV1:R,E:state:\x01:prompt",
		"CRV1:R,E:state:Y3Ix:bad\x01prompt",
		"CRV1:R,E:state:Y3Ix",
	} {
		if _, ok := parseDynamicChallenge(reason); ok {
			t.Fatalf("malformed CRV1 accepted: %q", reason)
		}
	}

	for _, message := range []string{
		"AUTH_FAILED,CRV1:bad",
		"AUTH_FAILED,TEMP[backoff 42,backoff 1]: message",
		"AUTH_FAILED,TEMP[backoff -1]: message",
		"AUTH_FAILED,TEMP[advance elsewhere]: message",
		"AUTH_FAILED,TEMP[backoff 42: message",
	} {
		if err := parseAuthFailure([]byte(message)); err != ErrAuth {
			t.Fatalf("malformed response became retryable: %v", err)
		}
	}

	for _, tc := range []struct {
		message string
		check   func(*testing.T, *AuthFailure)
	}{
		{"AUTH_FAILED,CRV1:R:state:Y3Ix:Prompt", func(t *testing.T, f *AuthFailure) {
			if f.Challenge == nil || f.Challenge.stateID != "state" || f.Challenge.username != "cr1" {
				t.Fatal("missing dynamic challenge")
			}
		}},
		{"AUTH_FAILED,TEMP[backoff 42,advance no]: No free IP addresses", func(t *testing.T, f *AuthFailure) {
			if f.Temp == nil || f.Temp.Backoff != 42*time.Second || f.Temp.Advance != AuthAdvanceSame {
				t.Fatal("missing TEMP no-advance hint")
			}
		}},
		{"AUTH_FAILED,TEMP[backoff 7,advance addr]: message", func(t *testing.T, f *AuthFailure) {
			if f.Temp == nil || f.Temp.Backoff != 7*time.Second || f.Temp.Advance != AuthAdvanceAddress {
				t.Fatal("missing TEMP addr hint")
			}
		}},
		{"AUTH_FAILED,TEMP[advance remote]: message", func(t *testing.T, f *AuthFailure) {
			if f.Temp == nil || f.Temp.Backoff != 0 || f.Temp.Advance != AuthAdvanceRemote {
				t.Fatal("missing TEMP remote hint")
			}
		}},
		{"AUTH_FAILED,TEMP: message", func(t *testing.T, f *AuthFailure) {
			if f.Temp == nil || f.Temp.Backoff != 0 || f.Temp.Advance != AuthAdvanceSame {
				t.Fatal("missing bare TEMP hint")
			}
		}},
		{"AUTH_FAILED,SESSION:private-session-token", func(t *testing.T, f *AuthFailure) {
			if !f.TokenExpired || f.Temp != nil || f.Challenge != nil {
				t.Fatal("SESSION was not classified as token expiry")
			}
		}},
		{"AUTH_FAILED,private reason", func(t *testing.T, f *AuthFailure) {
			if f.TokenExpired || f.Temp != nil || f.Challenge != nil {
				t.Fatal("ordinary AUTH_FAILED gained retry metadata")
			}
		}},
	} {
		t.Run(tc.message, func(t *testing.T) {
			err := parseAuthFailure([]byte(tc.message))
			failure, ok := errors.AsType[*AuthFailure](err)
			if !ok || !errors.Is(err, ErrAuth) || tc.message != "" && strings.Contains(err.Error(), "private") {
				t.Fatalf("parseAuthFailure = %v", err)
			}
			tc.check(t, failure)
		})
	}
	if err := parseAuthFailure([]byte("AUTH_FAILED,CRV1:" + strings.Repeat("x", maxKeyString))); !errors.Is(err, ErrAuth) {
		t.Fatalf("oversized AUTH_FAILED = %v; want redacted ErrAuth", err)
	}
}

func TestDynamicChallengeResponseState(t *testing.T) {
	ctx := t.Context()
	challenge, ok := parseDynamicChallenge("CRV1:R,E:state-1:Y3Ix:Enter token PIN")
	if !ok {
		t.Fatal("valid challenge rejected")
	}
	var got Challenge
	calls := 0
	auth := NewAuthentication(Credentials{Username: "original", Password: "password"})
	retry := NewAuthRetryState(false)
	defer retry.Clear()
	if !retry.SetChallenge(challenge) || retry.SetChallenge(challenge) {
		t.Fatal("challenge single-use or duplicate state check failed")
	}
	cred, err := auth.forHandshake(ctx, Interaction{
		Challenge: func(_ context.Context, challenge Challenge) (string, error) {
			calls++
			got = challenge
			return "8675309", nil
		},
	}, retry)
	if err != nil || calls != 1 || got.Prompt != "Enter token PIN" || !got.Echo || !got.Required ||
		cred.Username != "cr1" || cred.Password != "CRV1::state-1::8675309" {
		t.Fatalf("dynamic response = %+v, %v, challenge=%+v calls=%d", cred, err, got, calls)
	}
	if retry.challenge != nil || retry.SetChallenge(&DynamicChallenge{
		Prompt: "new", stateID: "state-1", username: "cr1",
	}) {
		t.Fatal("reused challenge state identifier was accepted")
	}
	if base, err := auth.forHandshake(ctx, Interaction{}, nil); err != nil || base.Username != "original" || base.Password != "password" {
		t.Fatal("a tokenless rekey changed the static credentials")
	}
	// The authenticated username change remains token metadata.
	auth.set([]byte("token"), "")
	if next, err := auth.forHandshake(ctx, Interaction{}, retry); err != nil ||
		next.Username != "cr1" || next.Password != "token" {
		t.Fatalf("dynamic username token metadata = %+v, %v", next, err)
	}

	// No-interact never invokes the challenge callback.
	challenge, _ = parseDynamicChallenge("CRV1:E:state-2:Y3Ix:Optional prompt")
	noInteract := NewAuthRetryState(true)
	defer noInteract.Clear()
	if !noInteract.SetChallenge(challenge) {
		t.Fatal("nointeract challenge rejected")
	}
	calls = 0
	cred, err = NewAuthentication(Credentials{}).forHandshake(ctx, Interaction{
		Challenge: func(context.Context, Challenge) (string, error) {
			calls++
			return "should-not-run", nil
		},
	}, noInteract)
	if err != nil || calls != 0 || cred.Username != "cr1" || cred.Password != "CRV1::state-2::" {
		t.Fatalf("nointeract optional challenge = %+v, %v, calls=%d", cred, err, calls)
	}
	required, _ := parseDynamicChallenge("CRV1:R:state-3:Y3Ix:Required prompt")
	noInteractRequired := NewAuthRetryState(true)
	defer noInteractRequired.Clear()
	if !noInteractRequired.SetChallenge(required) {
		t.Fatal("required nointeract challenge was not stored")
	}
	calls = 0
	if _, err := NewAuthentication(Credentials{}).forHandshake(ctx, Interaction{
		Challenge: func(context.Context, Challenge) (string, error) {
			calls++
			return "8675309", nil
		},
	}, noInteractRequired); !errors.Is(err, ErrAuth) || calls != 0 {
		t.Fatalf("nointeract required challenge = %v, calls=%d", err, calls)
	}

	// Required empty and oversized responses are rejected after callback.
	for _, response := range []string{"", strings.Repeat("r", maxKeyString)} {
		ch, _ := parseDynamicChallenge("CRV1:R:state-4:Y3Ix:Prompt")
		state := NewAuthRetryState(false)
		state.SetChallenge(ch)
		_, err := NewAuthentication(Credentials{}).forHandshake(ctx, Interaction{
			Challenge: func(context.Context, Challenge) (string, error) { return response, nil },
		}, state)
		if !errors.Is(err, ErrAuth) {
			t.Fatalf("invalid dynamic response length/empty = %v", err)
		}
	}

	// Missing callback and callback failure remain redacted.
	ch, _ := parseDynamicChallenge("CRV1:R:state-5:Y3Ix:Prompt")
	state := NewAuthRetryState(false)
	state.SetChallenge(ch)
	if _, err := NewAuthentication(Credentials{}).forHandshake(ctx, Interaction{}, state); !errors.Is(err, ErrAuth) {
		t.Fatalf("missing dynamic callback = %v", err)
	}
	ch, _ = parseDynamicChallenge("CRV1:R:state-6:Y3Ix:Prompt")
	state = NewAuthRetryState(false)
	state.SetChallenge(ch)
	if _, err := NewAuthentication(Credentials{}).forHandshake(ctx, Interaction{
		Challenge: func(context.Context, Challenge) (string, error) {
			return "", errors.New("private-dynamic-secret")
		},
	}, state); err == nil || !errors.Is(err, ErrAuth) || strings.Contains(err.Error(), "private") {
		t.Fatalf("dynamic callback failure = %v", err)
	}

	// Prompt budget is bounded across the authentication sequence.
	state = NewAuthRetryState(false)
	for i := range maxChallengePrompts + 1 {
		ch, _ := parseDynamicChallenge("CRV1:R:state-" + string(rune('a'+i)) + ":Y3Ix:Prompt")
		state.ClearChallenge()
		state.challenge = ch
		_, err := NewAuthentication(Credentials{}).forHandshake(ctx, Interaction{
			Challenge: func(context.Context, Challenge) (string, error) { return "1", nil },
		}, state)
		if i < maxChallengePrompts && err != nil {
			t.Fatalf("challenge prompt %d rejected: %v", i, err)
		}
		if i == maxChallengePrompts && !errors.Is(err, ErrAuth) {
			t.Fatalf("challenge prompt budget did not stop at %d: %v", maxChallengePrompts, err)
		}
	}
}

func TestOpenURLAndCapabilityAdvertisement(t *testing.T) {
	noopChallenge := func(context.Context, Challenge) (string, error) { return "", nil }
	noopWeb := func(context.Context, string) error { return nil }
	for _, tc := range []struct {
		name string
		opts Interaction
		want string
	}{
		{"none", Interaction{}, ""},
		{"crtext", Interaction{Challenge: noopChallenge}, "IV_SSO=crtext\n"},
		{"webauth-openurl", Interaction{WebAuth: noopWeb}, "IV_SSO=webauth,openurl\n"},
		{"all", Interaction{Challenge: noopChallenge, WebAuth: noopWeb}, "IV_SSO=crtext,webauth,openurl\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.opts.peerInfo(); got != tc.want {
				t.Fatalf("peerInfo = %q, want %q", got, tc.want)
			}
		})
	}

	var got string
	calls := 0
	url := "https://login.example.test/saml?state=a:b"
	p := pendingAuth{ctx: t.Context(), Interaction: Interaction{
		WebAuth: func(_ context.Context, address string) error {
			calls++
			got = address
			return nil
		},
	}}
	if handled, _, err := p.handle(t.Context(), []byte("INFO_PRE,OPEN_URL:"+url)); !handled || err != nil ||
		calls != 1 || got != url || !p.webUsed {
		t.Fatalf("OPEN_URL handoff = %v, %v, calls=%d url=%q", handled, err, calls, got)
	}
	if handled, _, err := p.handle(t.Context(), []byte("INFO_PRE,OPEN_URL:"+url)); !handled || !errors.Is(err, ErrAuth) || calls != 1 {
		t.Fatalf("repeated OPEN_URL = %v, %v, calls=%d", handled, err, calls)
	}
	for _, message := range []string{
		"INFO_PRE,OPEN_URL:http://login.example.test/start",
		"INFO_PRE,OPEN_URL:https://user@login.example.test/start",
		"INFO_PRE,OPEN_URL:https://login.example.test/start#fragment",
		"INFO_PRE,OPEN_URL:https://login.example.test:" + strings.Repeat("9", 1100),
		"INFO_PRE,OPEN_URL:https://login.example.test/bad\x01path",
	} {
		p := pendingAuth{ctx: t.Context(), Interaction: Interaction{
			WebAuth: func(context.Context, string) error {
				t.Error("malformed OPEN_URL reached callback")
				return nil
			},
		}}
		if handled, _, err := p.handle(t.Context(), []byte(message)); !handled || !errors.Is(err, ErrAuth) || p.webUsed {
			t.Fatalf("malformed OPEN_URL %q = %v, %v", message, handled, err)
		}
	}
	p = pendingAuth{Interaction: Interaction{WebAuth: noopWeb}}
	if handled, _, err := p.handle(t.Context(), []byte("INFO_PRE,OPEN_URL:"+url)); !handled || !errors.Is(err, ErrAuth) {
		t.Fatalf("OPEN_URL without AUTH_PENDING = %v, %v", handled, err)
	}
	p = pendingAuth{ctx: t.Context()}
	if handled, _, err := p.handle(t.Context(), []byte("INFO_PRE,OPEN_URL:"+url)); !handled || !errors.Is(err, ErrAuth) {
		t.Fatalf("OPEN_URL without handler = %v, %v", handled, err)
	}
	p = pendingAuth{ctx: t.Context(), Interaction: Interaction{
		WebAuth: func(context.Context, string) error { return errors.New("private-web-secret") },
	}}
	if handled, _, err := p.handle(t.Context(), []byte("INFO_PRE,OPEN_URL:"+url)); !handled ||
		!errors.Is(err, ErrAuth) || strings.Contains(err.Error(), "private") {
		t.Fatalf("OPEN_URL callback failure = %v, %v", handled, err)
	}

	// The standalone capability bit is only advertised when configured.
	for _, tc := range []struct {
		opts Options
		want string
	}{
		{Options{}, "10"},
		{Options{AdvertiseAuthTemp: true}, "266"},
		{Options{AdvertiseAuthTemp: true, AdvertiseDNS: true, PushPolicy: tunnel.PushPolicy{DNS: tunnel.PushAccept}}, "2378"},
	} {
		var wire bytes.Buffer
		if err := writeKeyMethodOptions(&wire, "udp", "", []string{"AES-256-GCM"}, Credentials{}, tc.opts, nil); err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(wire.Bytes(), []byte("IV_PROTO="+tc.want+"\n")) {
			t.Fatalf("expected IV_PROTO=%s", tc.want)
		}
	}
}

func TestNoInteractCachedRetryScopesPromptsAndToken(t *testing.T) {
	retry := NewAuthRetryState(true)
	defer retry.Clear()
	calls := 0
	interaction := Interaction{
		Credentials: func(context.Context) (Credentials, error) {
			calls++
			return Credentials{Username: "original", Password: "fixture"}, nil
		},
		Challenge: func(context.Context, Challenge) (string, error) { t.Fatal("new challenge on retry"); return "", nil },
		WebAuth:   func(context.Context, string) error { t.Fatal("new handoff on retry"); return nil },
	}
	for i := 0; i < 2; i++ {
		auth := NewAuthentication(Credentials{})
		cred, err := auth.forHandshake(t.Context(), interaction, retry)
		if err != nil || cred.Username != "original" || calls != 1 {
			t.Fatal("unexpected credential acquisition")
		}
		if i == 0 {
			continue
		}
		for _, msg := range []string{"CR_TEXT:R:prompt", "WEB_AUTH:external:https://login.example.test", "OPEN_URL:https://login.example.test"} {
			p := pendingAuth{ctx: t.Context(), retry: retry, Interaction: interaction}
			if handled, _, err := p.handle(t.Context(), []byte("INFO_PRE,"+msg)); !handled || !errors.Is(err, ErrAuth) {
				t.Fatal("new interaction accepted")
			}
		}
		auth.set([]byte("token"), "")
		if got, err := auth.forHandshake(t.Context(), interaction, nil); err != nil || got.Username != "original" || got.Password != "token" || calls != 1 {
			t.Fatal("cached retry lost its token username")
		}
	}
}

func TestDynamicChallengeLifetime(t *testing.T) {
	for _, delay := range []string{"handoff", "dial", "callback"} {
		t.Run(delay, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ch, _ := parseDynamicChallenge("CRV1:R:state:Y3Ix:Prompt")
				retry := NewAuthRetryState(false)
				defer retry.Clear()
				if delay == "handoff" {
					time.Sleep(MaxPendingTimeout)
					if retry.SetChallenge(ch) {
						t.Fatal("stale challenge accepted")
					}
					return
				}
				if !retry.SetChallenge(ch) {
					t.Fatal("fresh challenge refused")
				}
				if delay == "dial" {
					time.Sleep(MaxPendingTimeout)
				}
				cred, err := NewAuthentication(Credentials{}).forHandshake(t.Context(), Interaction{Challenge: func(context.Context, Challenge) (string, error) {
					if delay != "callback" {
						t.Fatal("expired prompt shown")
					}
					time.Sleep(MaxPendingTimeout)
					return "123", nil
				}}, retry)
				if !errors.Is(err, ErrAuth) || cred != (Credentials{}) || retry.challenge != nil {
					t.Fatal("expired challenge retained or serialized")
				}
			})
		})
	}
}

func TestInteractiveSequenceBudgets(t *testing.T) {
	for _, web := range []bool{false, true} {
		state := NewAuthRetryState(false)
		count := 0
		interaction := Interaction{WebAuth: func(context.Context, string) error { count++; return nil },
			StaticChallenge: &Challenge{Prompt: "fixture"}, Challenge: func(context.Context, Challenge) (string, error) { count++; return "1", nil }}
		for range 2 {
			count = 0
			for i := 0; i <= maxChallengePrompts; i++ {
				var err error
				if web {
					p := pendingAuth{ctx: t.Context(), Interaction: interaction, retry: state}
					err = p.openURL("https://login.example.test/start")
				} else {
					_, err = NewAuthentication(Credentials{Username: "user", Password: "pass"}).forHandshake(t.Context(), interaction, state)
				}
				if (err != nil) != (i == maxChallengePrompts) {
					t.Fatalf("prompt %d: %v", i, err)
				}
			}
			if count != maxChallengePrompts {
				t.Fatal("prompt budget bypass")
			}
			state.Clear()
		}
	}
}

func TestNoInteractInputTimeout(t *testing.T) {
	for _, provider := range []bool{true, false} {
		calls := 0
		interaction := Interaction{}
		if provider {
			interaction.Credentials = func(context.Context) (Credentials, error) { calls++; return Credentials{}, context.DeadlineExceeded }
		} else {
			interaction.StaticChallenge = &Challenge{Prompt: "OTP"}
			interaction.Challenge = func(context.Context, Challenge) (string, error) { calls++; return "", context.DeadlineExceeded }
		}
		state := NewAuthRetryState(true)
		for _, want := range []error{context.DeadlineExceeded, ErrAuth} {
			auth := NewAuthentication(Credentials{Username: "original", Password: "fixture"})
			if _, err := auth.forHandshake(t.Context(), interaction, state); !errors.Is(err, want) || calls != 1 {
				t.Fatalf("provider=%v: calls=%d, err=%v, want %v", provider, calls, err, want)
			}
		}
		state.Clear()
	}
}

func TestStaticChallengePreservesTokenMetadata(t *testing.T) {
	auth := NewAuthentication(Credentials{Username: "original", Password: "fixture"})
	defer auth.Clear()
	auth.set(nil, "token-name")
	interaction := Interaction{StaticChallenge: &Challenge{Prompt: "OTP"}, Challenge: func(context.Context, Challenge) (string, error) { return "answer", nil }}
	if got, err := auth.forHandshake(t.Context(), interaction, nil); err != nil || got.Username != "original" {
		t.Fatal("static rekey failed")
	}
	auth.set([]byte("token"), "")
	if got, err := auth.forHandshake(t.Context(), interaction, nil); err != nil || got.Username != "token-name" || got.Password != "token" {
		t.Fatal("lost explicit token metadata")
	}
}
