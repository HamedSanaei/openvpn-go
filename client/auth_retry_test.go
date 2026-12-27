package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type authRetryResolver func(context.Context, string, string) ([]netip.Addr, error)

func (r authRetryResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return r(ctx, network, host)
}

func authRetryTestClient(t *testing.T, endpoints []Endpoint, policy RetryPolicy, resolver Resolver, dialer transport.Dialer) *Client {
	t.Helper()
	c, err := New(Config{Endpoints: endpoints, Retry: policy, Resolver: resolver, Dialer: dialer})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestAuthRetryModesAndBudgets(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mode    AuthRetryMode
		message string
		dials   int
	}{
		{"none-terminal", AuthRetryNone, "AUTH_FAILED,private reason", 1},
		{"malformed-challenge", AuthRetryInteract, "AUTH_FAILED,CRV1:bad", 1},
		{"invalid-utf8", AuthRetryInteract, "AUTH_FAILED,\xff", 1},
		{"oversize", AuthRetryInteract, "AUTH_FAILED," + strings.Repeat("z", 4096), 1},
		{"ordinary-prefix", AuthRetryInteract, "AUTH_FAILED,TEMPORARY issue", maxAuthRetries + 1},
		{"malformed-hint", AuthRetryInteract, "AUTH_FAILED,TEMP[backoff -1]", 1},
		{"opaque-peer", AuthRetryInteract, "AUTH_FAILED,TEMP[advance no]", 1},
		{"missing-handler", AuthRetryInteract, "AUTH_FAILED,CRV1:R:state:Y3Ix:Prompt", 1},
		{"interact-bounded", AuthRetryInteract, "AUTH_FAILED,private reason", maxAuthRetries + 1},
		{"nointeract-bounded", AuthRetryNoInteract, "AUTH_FAILED,private reason", maxAuthRetries + 1},
		{"interact-token-expired", AuthRetryInteract, "AUTH_FAILED,SESSION:private-token", maxAuthRetries + 1},
		{"nointeract-token-expired", AuthRetryNoInteract, "AUTH_FAILED,SESSION:private-token", maxAuthRetries + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dials := 0
				c := authRetryTestClient(t, fallbackEndpoints[:1], RetryPolicy{
					MaxAttempts: UnlimitedAttempts, AuthRetry: tc.mode,
					InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
				}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
					dials++
					local, peer := testkit.PacketPipe(0, 64)
					t.Cleanup(func() { peer.Close() })
					return local, nil
				}))
				failure := tlscontrol.ParseAuthFailure([]byte(tc.message))
				c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) {
					return nil, setControlError(failure)
				}
				err := c.Connect(t.Context())
				assertCode(t, err, CodeAuthentication)
				if dials != tc.dials || c.Stats().Attempts != uint64(tc.dials) {
					t.Fatalf("dials=%d attempts=%d, want %d", dials, c.Stats().Attempts, tc.dials)
				}
				if strings.Contains(err.Error(), "private") {
					t.Fatalf("authentication error leaked peer text: %v", err)
				}
				reports := c.AttemptReports(0)
				if len(reports) != tc.dials {
					t.Fatalf("attempt reports = %d, want %d", len(reports), tc.dials)
				}
				for i, report := range reports {
					if report.Code != CodeAuthentication || report.Stage != StageAuthentication {
						t.Fatalf("report %d = %+v", i, report)
					}
					if i > 0 && report.RetryReason != CodeAuthentication {
						t.Fatalf("report %d retry reason = %q", i, report.RetryReason)
					}
				}
				if c.State() != StateIdle {
					t.Fatalf("terminal auth failure left state %s", c.State())
				}
			})
		})
	}
	t.Run("finite-network-budget", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dials := 0
			c := authRetryTestClient(t, fallbackEndpoints[:1], RetryPolicy{
				MaxAttempts: 2, AuthRetry: AuthRetryInteract,
				InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
			}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				dials++
				local, peer := testkit.PacketPipe(0, 64)
				t.Cleanup(func() { peer.Close() })
				return local, nil
			}))
			failure := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,reason"))
			c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) {
				return nil, setControlError(failure)
			}
			assertCode(t, c.Connect(t.Context()), CodeAuthentication)
			if dials != 2 || c.Stats().Attempts != 2 {
				t.Fatalf("local attempt limit bypassed: dials=%d attempts=%d", dials, c.Stats().Attempts)
			}
		})
	})
}

func TestAuthRetryTemporaryHintPolicy(t *testing.T) {
	t.Run("backoff-never-shortened", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var dialTimes []time.Time
			c := authRetryTestClient(t, []Endpoint{{Network: "udp", Host: "192.0.2.1", Port: 1194}}, RetryPolicy{
				MaxAttempts: UnlimitedAttempts, AuthRetry: AuthRetryInteract,
				InitialBackoff: time.Second, MaxBackoff: 2 * time.Minute,
			}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				dialTimes = append(dialTimes, time.Now())
				local, peer := testkit.PacketPipe(0, 64)
				t.Cleanup(func() { peer.Close() })
				return local, nil
			}))
			hint := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,TEMP[backoff 42,advance no]: busy"))
			calls := 0
			c.handshakes[0] = func(ctx context.Context, ep Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
				calls++
				if calls == 1 {
					return nil, setControlError(hint)
				}
				return acceptTestSession(ctx, ep, raw)
			}
			if err := c.Connect(t.Context()); err != nil {
				t.Fatal(err)
			}
			if calls != 2 || len(dialTimes) != 2 || dialTimes[1].Sub(dialTimes[0]) < 42*time.Second {
				t.Fatalf("backoff shortened: calls=%d times=%v", calls, dialTimes)
			}
			reports := c.AttemptReports(0)
			if len(reports) != 2 || reports[1].RetryAfter < 42*time.Second {
				t.Fatalf("retry report omitted server backoff: %+v", reports)
			}
		})
	})
	t.Run("backoff-exceeds-local-maximum", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			dials := 0
			c := authRetryTestClient(t, fallbackEndpoints[:1], RetryPolicy{
				MaxAttempts: UnlimitedAttempts, AuthRetry: AuthRetryInteract,
				InitialBackoff: time.Millisecond, MaxBackoff: 30 * time.Second,
			}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
				dials++
				local, peer := testkit.PacketPipe(0, 64)
				t.Cleanup(func() { peer.Close() })
				return local, nil
			}))
			hint := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,TEMP[backoff 42,advance no]: busy"))
			c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) {
				return nil, setControlError(hint)
			}
			assertCode(t, c.Connect(t.Context()), CodeAuthentication)
			if dials != 1 {
				t.Fatalf("server hint bypassed local maximum: dials=%d", dials)
			}
		})
	})
	t.Run("challenge-nointeract-does-not-dial", func(t *testing.T) {
		dials := 0
		c := authRetryTestClient(t, fallbackEndpoints[:1], RetryPolicy{
			AuthRetry: AuthRetryNoInteract,
		}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
			dials++
			local, peer := testkit.PacketPipe(0, 64)
			t.Cleanup(func() { peer.Close() })
			return local, nil
		}))
		challenge := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,CRV1:R:state-1:Y3Ix:Prompt"))
		c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) {
			return nil, setControlError(challenge)
		}
		assertCode(t, c.Connect(t.Context()), CodeAuthentication)
		if dials != 1 || c.Stats().Attempts != 1 {
			t.Fatalf("nointeract requested required challenge response: dials=%d", dials)
		}
	})
}

func TestAuthRetryTemporaryAdvance(t *testing.T) {
	resolver := authRetryResolver(func(_ context.Context, _, host string) ([]netip.Addr, error) {
		switch host {
		case "first.example.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, nil
		case "second.example.test":
			return []netip.Addr{netip.MustParseAddr("192.0.2.9")}, nil
		default:
			return nil, errors.New("unexpected host")
		}
	})
	endpoints := []Endpoint{
		{Host: "first.example.test", Network: "tcp", Port: 443},
		{Host: "second.example.test", Network: "tcp", Port: 443},
	}
	for _, tc := range []struct {
		name    string
		flags   string
		want    []string
		endSeen []string
	}{
		{"advance-no", "advance no", []string{"192.0.2.1:443", "192.0.2.1:443"}, []string{"first.example.test", "first.example.test"}},
		{"advance-address", "advance addr", []string{"192.0.2.1:443", "192.0.2.2:443"}, []string{"first.example.test", "first.example.test"}},
		{"advance-remote", "advance remote", []string{"192.0.2.1:443", "192.0.2.9:443"}, []string{"first.example.test", "second.example.test"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var addresses, hosts []string
				c := authRetryTestClient(t, endpoints, RetryPolicy{
					MaxAttempts: UnlimitedAttempts, AuthRetry: AuthRetryInteract,
					InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
				}, resolver, testkit.DialerFunc(func(_ context.Context, _, address string) (transport.PacketConn, error) {
					addresses = append(addresses, address)
					local, peer := testkit.PacketPipe(0, 64)
					t.Cleanup(func() { peer.Close() })
					return local, nil
				}))
				hint := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,TEMP[" + tc.flags + "]: move"))
				for i := range c.handshakes {
					c.handshakes[i] = func(ctx context.Context, ep Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
						hosts = append(hosts, ep.Host)
						if len(addresses) == 1 {
							return nil, setControlError(hint)
						}
						return acceptTestSession(ctx, ep, raw)
					}
				}
				if err := c.Connect(t.Context()); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(addresses, tc.want) || !slices.Equal(hosts, tc.endSeen) {
					t.Fatalf("advance %q dialed addresses %v hosts %v; want %v %v", tc.flags, addresses, hosts, tc.want, tc.endSeen)
				}
			})
		})
	}
}

func TestAuthRetryChallengeEndpointIsolationAndRedaction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var addresses []string
		c := authRetryTestClient(t, []Endpoint{
			{Host: "192.0.2.1", Network: "tcp", Port: 443},
			{Host: "192.0.2.2", Network: "tcp", Port: 443},
		}, RetryPolicy{
			MaxAttempts: UnlimitedAttempts, AuthRetry: AuthRetryInteract,
			InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
		}, nil, testkit.DialerFunc(func(_ context.Context, _, address string) (transport.PacketConn, error) {
			addresses = append(addresses, address)
			local, peer := testkit.PacketPipe(0, 64)
			t.Cleanup(func() { peer.Close() })
			return local, nil
		}))
		c.config.Authentication.Challenge = func(context.Context, Challenge) (string, error) { return "answer", nil }
		challenge := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,CRV1:R,E:state-1:Y3Ix:secret prompt"))
		c.handshakes[1] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) {
			t.Fatal("challenge retry was sent to an unrelated endpoint")
			return nil, nil
		}
		attempts := 0
		c.handshakes[0] = func(ctx context.Context, ep Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
			attempts++
			if attempts == 1 {
				return nil, setControlError(challenge)
			}
			return acceptTestSession(ctx, ep, raw)
		}
		if err := c.Connect(t.Context()); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(addresses, []string{"192.0.2.1:443", "192.0.2.1:443"}) || attempts != 2 {
			t.Fatalf("challenge retry dialed %v attempts=%d", addresses, attempts)
		}
	})
}

func TestAuthRetryFailureRedactionAndNoSecretInReports(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const secret = "private-auth-marker"
		c := authRetryTestClient(t, []Endpoint{{Network: "udp", Host: "192.0.2.1", Port: 1194}}, RetryPolicy{
			MaxAttempts: UnlimitedAttempts, AuthRetry: AuthRetryInteract,
			InitialBackoff: time.Millisecond, MaxBackoff: 2 * time.Second,
		}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
			local, peer := testkit.PacketPipe(0, 64)
			t.Cleanup(func() { peer.Close() })
			return local, nil
		}))
		failure := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,TEMP[backoff 1,advance no]: " + secret))
		c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) {
			return nil, setControlError(failure)
		}
		err := c.Connect(t.Context())
		assertCode(t, err, CodeAuthentication)
		if strings.Contains(err.Error(), secret) {
			t.Fatalf("error leaked peer text: %v", err)
		}
		raw, marshalErr := json.Marshal(struct {
			Events   []Event
			Reports  []AttemptReport
			Snapshot Stats
		}{c.Events(0), c.AttemptReports(0), c.Stats()})
		if marshalErr != nil || strings.Contains(string(raw), secret) {
			t.Fatalf("observability leaked peer text: %s, %v", raw, marshalErr)
		}
		reports := c.AttemptReports(0)
		if len(reports) != maxAuthRetries+1 {
			t.Fatalf("auth retry count = %d, want %d", len(reports), maxAuthRetries+1)
		}
		for i, report := range reports[1:] {
			if report.RetryAfter < time.Second {
				t.Fatalf("TEMP backoff missing from report %d: %+v", i+1, report)
			}
		}
	})
}

func TestAuthRetryCancellationAndClose(t *testing.T) {
	for _, closeClient := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "close"}[closeClient], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				dials := 0
				c := authRetryTestClient(t, []Endpoint{{Network: "udp", Host: "192.0.2.1", Port: 1194}}, RetryPolicy{
					MaxAttempts: UnlimitedAttempts, AuthRetry: AuthRetryInteract,
					InitialBackoff: time.Minute, MaxBackoff: time.Minute,
				}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
					dials++
					local, peer := testkit.PacketPipe(0, 64)
					t.Cleanup(func() { peer.Close() })
					return local, nil
				}))
				hint := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,TEMP[backoff 42,advance no]: busy"))
				c.handshakes[0] = func(context.Context, Endpoint, transport.PacketConn) (tunnel.PacketConn, error) {
					return nil, setControlError(hint)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				done := make(chan error, 1)
				go func() { done <- c.Connect(ctx) }()
				synctest.Wait()
				if c.State() != StateBackoff {
					t.Fatalf("state = %s, want backoff", c.State())
				}
				if closeClient {
					if err := c.Close(); err != nil {
						t.Fatal(err)
					}
					assertCode(t, <-done, CodeClosed)
				} else {
					cancel()
					assertCode(t, <-done, CodeCanceled)
				}
				if dials != 1 {
					t.Fatalf("auth retry continued after %s: dials=%d", map[bool]string{false: "cancel", true: "close"}[closeClient], dials)
				}
			})
		})
	}
}

func TestAuthRetryRuntimeRecovery(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mode      AuthRetryMode
		recover   bool
		code      ErrorCode
		wantDials int
	}{
		{"none-terminal", AuthRetryNone, false, CodeAuthentication, 1},
		{"interact-recovery", AuthRetryInteract, true, CodeCanceled, 2},
		{"nointeract-recovery", AuthRetryNoInteract, true, CodeCanceled, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				authErr := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,reason"))
				ended := make(chan struct{})
				var dials int
				var oldTransport transport.PacketConn
				c := authRetryTestClient(t, fallbackEndpoints[:1], RetryPolicy{
					MaxAttempts: UnlimitedAttempts, AuthRetry: tc.mode,
					InitialBackoff: time.Millisecond, MaxBackoff: time.Millisecond,
				}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
					dials++
					local, peer := testkit.PacketPipe(0, 64)
					t.Cleanup(func() { peer.Close() })
					if dials == 1 {
						oldTransport = local
						return local, nil
					}
					return local, nil
				}))
				c.handshakes[0] = func(_ context.Context, _ Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
					if dials == 1 {
						return handoffTestLink{metadataLink: metadataLink{PacketConn: raw, done: ended}, cause: authErr}, nil
					}
					return metadataLink{PacketConn: raw, done: make(chan struct{})}, nil
				}
				device, app := testkit.PacketPipe(0, 64)
				defer app.Close()
				defer device.Close()
				if err := c.Connect(t.Context()); err != nil {
					t.Fatal(err)
				}
				oldTransport.Close()
				close(ended)
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				configured := 0
				err := c.RunConfigured(ctx, device, func(context.Context, TunnelGeneration) (func(), error) {
					configured++
					cancel()
					return nil, nil
				})
				assertCode(t, err, tc.code)
				if configured != map[bool]int{false: 0, true: 1}[tc.recover] || dials != tc.wantDials {
					t.Fatalf("configured=%d dials=%d, want %d/%d", configured, dials, map[bool]int{false: 0, true: 1}[tc.recover], tc.wantDials)
				}
			})
		})
	}
}

func TestAuthRetryValidationAndStaticChallenge(t *testing.T) {
	_, err := New(Config{Endpoints: fallbackEndpoints[:1], Retry: RetryPolicy{AuthRetry: AuthRetryMode(3)}})
	assertCode(t, err, CodeConfig)

	prompt := "Enter OTP"
	callback := func(context.Context, Challenge) (string, error) {
		t.Fatal("configuration invoked the challenge callback")
		return "", nil
	}
	creds := &Credentials{Username: "user", Password: "password"}
	for _, tc := range []struct {
		name  string
		creds *Credentials
		auth  Authentication
		ok    bool
	}{
		{"missing-callback", creds, Authentication{StaticChallenge: &Challenge{Prompt: prompt}}, false},
		{"missing-credentials", nil, Authentication{StaticChallenge: &Challenge{Prompt: prompt}, Challenge: callback}, false},
		{"invalid-prompt", creds, Authentication{StaticChallenge: &Challenge{Prompt: ""}, Challenge: callback}, false},
		{"valid", creds, Authentication{StaticChallenge: &Challenge{Prompt: prompt, Echo: true}, Challenge: callback}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{Endpoints: fallbackEndpoints[:1], Credentials: tc.creds, Authentication: tc.auth,
				Dialer: testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
					t.Fatal("configuration dialed the network")
					return nil, nil
				})}
			client, err := New(cfg)
			if tc.ok {
				if err != nil {
					t.Fatalf("New(valid static challenge) = %v", err)
				}
				client.Close()
			} else {
				assertCode(t, err, CodeConfig)
			}
		})
	}
}

func TestPinnedRetryAfterReorderAndRecovery(t *testing.T) {
	for _, mode := range []string{"no", "addr"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var addresses []string
				first, second := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
				lookups := 0
				resolver := authRetryResolver(func(context.Context, string, string) ([]netip.Addr, error) {
					lookups++
					if lookups > 1 && mode == "no" {
						return []netip.Addr{first}, nil
					}
					return []netip.Addr{first, second}, nil
				})
				c := authRetryTestClient(t, fallbackEndpoints[:2], RetryPolicy{MaxAttempts: 2, AuthRetry: AuthRetryInteract}, resolver,
					testkit.DialerFunc(func(_ context.Context, _, address string) (transport.PacketConn, error) {
						addresses = append(addresses, address)
						local, peer := testkit.PacketPipe(0, 64)
						t.Cleanup(func() { peer.Close() })
						return local, nil
					}))
				c.order[0], c.order[1] = 1, 0
				c.handshakes[0] = acceptTestSession
				c.handshakes[1] = func(ctx context.Context, ep Endpoint, raw transport.PacketConn) (tunnel.PacketConn, error) {
					if len(addresses) == 1 {
						return nil, setControlError(tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,TEMP[advance no]")))
					}
					return acceptTestSession(ctx, ep, raw)
				}
				if err := c.Connect(t.Context()); err != nil {
					t.Fatal(err)
				}
				if !slices.Equal(addresses, []string{"192.0.2.1:982", "192.0.2.1:982"}) || lookups != 1 {
					t.Fatalf("shuffled retry %v, lookups %d", addresses, lookups)
				}
				err := tlscontrol.ParseAuthFailure([]byte("AUTH_FAILED,TEMP[advance " + mode + "]"))
				failure, _ := errors.AsType[*tlscontrol.AuthFailure](err)
				previous := candidateCursor{host: second.String(), peer: second, position: 1}
				c.active.link.Close()
				c.active = nil
				if _, err := c.recoverSession(t.Context(), 0, previous, forwardingError{fromSession: true, err: &Error{Code: CodeAuthentication}, authFailure: failure}); err != nil {
					t.Fatal(err)
				}
				want := "192.0.2.2:982"
				if mode == "addr" {
					want = "192.0.2.1:982"
				}
				if got := addresses[2]; got != want {
					t.Fatalf("recovery used %s want %s", got, want)
				}
			})
		})
	}
}

func TestInteractiveDefaultSharesPromptBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := authRetryTestClient(t, fallbackEndpoints[:1], RetryPolicy{MaxAttempts: UnlimitedAttempts}, nil, testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) {
			local, peer := testkit.PacketPipe(0, 64)
			t.Cleanup(func() { peer.Close() })
			return local, nil
		}))
		c.config.Authentication.Challenge = func(context.Context, Challenge) (string, error) { return "", nil }
		var initial *tlscontrol.AuthRetryState
		c.handshakes[0] = func(ctx context.Context, _ Endpoint, _ transport.PacketConn) (tunnel.PacketConn, error) {
			s, _ := ctx.Value(authRetryContextKey{}).(*tlscontrol.AuthRetryState)
			if s == nil {
				t.Fatal("no prompt budget")
			}
			if initial == nil {
				initial = s
				return nil, &Error{Code: CodeNetwork}
			}
			if initial != s {
				t.Fatal("network retry reset prompt budget")
			}
			return nil, &Error{Code: CodeAuthentication}
		}
		assertCode(t, c.Connect(t.Context()), CodeAuthentication)
		if c.Stats().Attempts != 2 {
			t.Fatal("unexpected attempts")
		}
	})
}
