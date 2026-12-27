package profile

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestStaticChallengeAndAuthRetryProfilePolicy(t *testing.T) {
	pki := testkit.NewPKI(t)
	mat := inlinePKI(pki)
	challenge := func(context.Context, client.Challenge) (string, error) { return "123456", nil }
	creds := &client.Credentials{Username: "fixture", Password: "synthetic"}
	options := Options{Credentials: creds, Authentication: client.Authentication{Challenge: challenge}}

	for _, tc := range []struct {
		name, directives string
		mode             client.AuthRetryMode
		echo             bool
	}{
		{"default", "auth-user-pass\nstatic-challenge \"Enter OTP\" 0\n", client.AuthRetryNone, false},
		{"interact-echo", "auth-user-pass\nauth-retry interact\nstatic-challenge \"Enter: OTP\" 1\n", client.AuthRetryInteract, true},
		{"nointeract", "auth-user-pass\nauth-retry nointeract\nstatic-challenge \"Enter OTP\" 0\n", client.AuthRetryNoInteract, false},
		{"explicit-none", "auth-user-pass\nauth-retry none\nstatic-challenge \"Enter OTP\" 1\n", client.AuthRetryNone, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := testProfile + tc.directives + mat
			cfg, warnings, err := Parse(strings.NewReader(source), options)
			if err != nil || len(warnings) != 0 {
				t.Fatalf("Parse = %v, warnings %v", err, warnings)
			}
			sc := cfg.Authentication.StaticChallenge
			if sc == nil || sc.Prompt == "" || sc.Echo != tc.echo || cfg.Retry.AuthRetry != tc.mode ||
				cfg.Endpoints[0].ClassicKM2 || cfg.Credentials == nil || cfg.Credentials.Password != creds.Password {
				t.Fatalf("parsed static/auth-retry config = sc=%+v mode=%v creds=%+v", sc, cfg.Retry.AuthRetry, cfg.Credentials)
			}
			c, err := client.New(cfg)
			if err != nil {
				t.Fatalf("client.New = %v", err)
			}
			c.Close()
			report, err := InspectWithOptions(strings.NewReader(source), options)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range []int{4, 5, 6} {
				if line > 4+strings.Count(tc.directives, "\n") {
					continue
				}
				if slices.ContainsFunc(report.Entries, func(entry CapabilityEntry) bool {
					return entry.Line == line && entry.Capability != Supported
				}) {
					t.Fatalf("Inspect rejected valid line %d: %+v", line, report.Entries)
				}
			}
		})
	}

	t.Run("provider-credentials", func(t *testing.T) {
		provider := func(context.Context) (client.Credentials, error) {
			return client.Credentials{Username: "fixture", Password: "synthetic"}, nil
		}
		opts := Options{Authentication: client.Authentication{Credentials: provider, Challenge: challenge}}
		source := testProfile + "auth-user-pass\nstatic-challenge \"Enter OTP\" 0\n" + mat
		cfg, _, err := Parse(strings.NewReader(source), opts)
		if err != nil || cfg.Authentication.Credentials == nil || cfg.Authentication.StaticChallenge == nil {
			t.Fatalf("provider static challenge parse = %v, auth=%+v", err, cfg.Authentication)
		}
		c, err := client.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	})

	for _, tc := range []struct {
		name, body, directive string
		code                  Code
		line                  int
	}{
		{"missing-auth-user-pass", "static-challenge \"Enter OTP\" 0\n", "static-challenge", CodeConflict, 4},
		{"missing-callback", "auth-user-pass\nstatic-challenge \"Enter OTP\" 0\n", "static-challenge", CodeConflict, 5},
		{"bad-echo", "auth-user-pass\nstatic-challenge \"Enter OTP\" 2\n", "static-challenge", CodeValue, 5},
		{"empty-prompt", "auth-user-pass\nstatic-challenge \"\" 0\n", "static-challenge", CodeValue, 5},
		{"oversized-prompt", "auth-user-pass\nstatic-challenge \"" + strings.Repeat("p", 1001) + "\" 0\n", "static-challenge", CodeValue, 5},
		{"duplicate-static", "auth-user-pass\nstatic-challenge \"One\" 0\nstatic-challenge \"Two\" 0\n", "static-challenge", CodeConflict, 6},
		{"no-cache-retry", "auth-user-pass\nauth-nocache\nauth-retry nointeract\n", "auth-nocache", CodeConflict, 5},
		{"duplicate-retry", "auth-user-pass\nauth-retry interact\nauth-retry nointeract\n", "auth-retry", CodeConflict, 6},
		{"bad-retry", "auth-user-pass\nauth-retry sometimes\n", "auth-retry", CodeValue, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := options
			if tc.name == "no-cache-retry" {
				opts.Credentials = nil
				opts.Authentication.Credentials = func(context.Context) (client.Credentials, error) { return *creds, nil }
			}
			if tc.name == "missing-callback" {
				opts.Authentication.Challenge = nil
			}
			source := testProfile + tc.body + mat
			_, _, err := Parse(strings.NewReader(source), opts)
			var diag *Diagnostic
			if !errors.As(err, &diag) || diag.Code != tc.code || diag.Directive != tc.directive || diag.Line != tc.line {
				t.Fatalf("Parse error = %v; want %s (%s) at line %d", err, tc.code, tc.directive, tc.line)
			}
			report, inspectErr := InspectWithOptions(strings.NewReader(source), opts)
			if inspectErr != nil {
				t.Fatal(inspectErr)
			}
			if !slices.ContainsFunc(report.Entries, func(entry CapabilityEntry) bool {
				return entry.Line == tc.line && entry.Directive == tc.directive && entry.Code == tc.code &&
					(entry.Capability == Rejected || entry.Capability == PolicyDisabled)
			}) {
				t.Fatalf("Inspect report missing %s at line %d: %+v", tc.code, tc.line, report.Entries)
			}
		})
	}

	t.Run("direct-static-option-conflict", func(t *testing.T) {
		opts := options
		opts.Authentication.StaticChallenge = &client.Challenge{Prompt: "Caller OTP"}
		source := testProfile + "auth-user-pass\nstatic-challenge \"Profile OTP\" 0\n" + mat
		_, _, err := Parse(strings.NewReader(source), opts)
		var diag *Diagnostic
		if !errors.As(err, &diag) || diag.Code != CodeConflict || diag.Directive != "static-challenge" {
			t.Fatalf("caller/profile static challenge conflict = %v", err)
		}
	})

	t.Run("fixed-data-v1-interaction-conflict", func(t *testing.T) {
		opts := options
		opts.AllowPasswordOnly = true
		opts.Credentials = nil
		opts.Authentication.Credentials = func(context.Context) (client.Credentials, error) {
			return client.Credentials{Username: "fixture", Password: "synthetic"}, nil
		}
		source := "client\ndev tun\nremote vpn.example.test\nremote-cert-tls server\n" +
			"verify-x509-name vpn.example.test name\nauth-user-pass\nstatic-challenge \"Enter OTP\" 0\n" +
			"compat-fixed-aead-v1 AES-256-GCM\n" + mat
		_, _, err := Parse(strings.NewReader(source), opts)
		var diag *Diagnostic
		if !errors.As(err, &diag) || diag.Code != CodeConflict || diag.Directive != "compat-fixed-aead-v1" {
			t.Fatalf("fixed DATA_V1 static challenge conflict = %v", err)
		}
	})
}
