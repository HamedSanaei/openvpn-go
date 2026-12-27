package tlscontrol

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestPullFilterTokenRefresh(t *testing.T) {
	const token = "auth-token new-token"
	const user = "auth-token-user bmV3LXVzZXI="
	for _, tc := range []struct {
		name, prefix, fields string
		action               tunnel.PushAction
	}{
		{"reject-token", "auth-token ", user + "," + token, tunnel.PushReject},
		{"ignore-token", "auth-token ", user + "," + token, tunnel.PushIgnore},
		{"reject-user", "auth-token-user", token + "," + user, tunnel.PushReject},
		{"ignore-user", "auth-token-user", token + "," + user, tunnel.PushIgnore},
		{"first-accept", "auth-token", token + "," + user, tunnel.PushAccept},
	} {
		t.Run(tc.name, func(t *testing.T) {
			policy := addPullRule(t, tunnel.PushPolicy{}, tc.action, tc.prefix)
			if tc.action == tunnel.PushAccept {
				policy = addPullRule(t, policy, tunnel.PushReject, "auth-token")
			}
			auth := NewAuthentication(Credentials{})
			defer auth.Clear()
			auth.set([]byte("prior-token"), "prior-user")
			// HALT terminates the reader only if the entire refresh succeeds.
			commands := "PUSH_REPLY," + tc.fields + "\x00HALT\x00"
			link := &Link{auth: auth, pushPolicy: policy, reader: bufio.NewReader(strings.NewReader(commands))}
			wantErr := ErrNegotiation
			want := Credentials{Username: "prior-user", Password: "prior-token"}
			if tc.action == tunnel.PushAccept {
				wantErr = ErrPeerStopped
				want = Credentials{Username: "new-user", Password: "new-token"}
			}
			if err := link.ReadUntilClosed(); err != wantErr || link.RetireControl() != wantErr {
				t.Fatalf("refresh decision = %v, want %v", err, wantErr)
			}
			if got, err := auth.forHandshake(t.Context(), Interaction{}, nil); err != nil || got != want {
				t.Fatal("unexpected credentials after token refresh")
			}
		})
	}
}

func TestAuthenticatedControlAuthorityAtRetirement(t *testing.T) {
	pki := testkit.NewPKI(t)
	serverKey, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	clientConfig, err := ClientConfig(pki.CA, pki.Client.Certificate, pki.Client.PrivateKey, false, false)
	if err != nil {
		t.Fatal(err)
	}
	clientConfig.ServerName = testkit.TestServerName
	for _, tc := range []struct {
		name, command string
		want          error
	}{
		{"halt", "HALT,private detail", ErrPeerStopped},
		{"auth", "AUTH_FAILED,private detail", ErrAuth},
		{"restart", "RESTART,[N]private detail", ErrPeerRestartSame},
	} {
		for _, retired := range []bool{false, true} {
			name := tc.name + "/before"
			if retired {
				name = tc.name + "/after"
			}
			t.Run(name, func(t *testing.T) {
				local, remote := net.Pipe()
				defer local.Close()
				defer remote.Close()
				deadline := time.Now().Add(2 * time.Second)
				local.SetDeadline(deadline)
				remote.SetDeadline(deadline)
				client := tls.Client(local, clientConfig)
				peer := tls.Server(remote, &tls.Config{Certificates: []tls.Certificate{serverKey}})
				link := &Link{reader: bufio.NewReader(client)}
				if retired && link.RetireControl() != nil {
					t.Fatal("new link has a terminal decision")
				}
				peerResult := make(chan error, 1)
				go func() {
					_, err := peer.Write([]byte(tc.command + "\x00"))
					peerResult <- err
				}()
				want := tc.want
				if retired {
					want = nil
				}
				if got := link.ReadUntilClosed(); !sameControlError(got, want) {
					t.Fatalf("authenticated control read = %v, want %v", got, want)
				}
				if err := <-peerResult; err != nil {
					t.Fatal(err)
				}
				if got := link.RetireControl(); !sameControlError(got, want) {
					t.Fatalf("decision at promotion = %v, want %v", got, want)
				}
			})
		}
	}
}

func sameControlError(got, want error) bool {
	if want == nil {
		return got == nil
	}
	return errors.Is(got, want)
}
