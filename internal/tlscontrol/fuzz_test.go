package tlscontrol

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"unicode/utf8"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func FuzzControlPush(f *testing.F) {
	const valid = "PUSH_REPLY,peer-id 5,key-derivation tls-ekm,cipher AES-256-GCM"
	const classic = "PUSH_REPLY,peer-id 5,cipher AES-192-GCM,protocol-flags cc-exit"
	const classicFallback = "PUSH_REPLY,peer-id 5,ping 3"
	const crv1 = "AUTH_FAILED,CRV1:R,E:state-1:Y3Ix:Enter: token: PIN"
	const temp = "AUTH_FAILED,TEMP[backoff 42,advance no]: No free IP addresses"
	const openURL = "INFO_PRE,OPEN_URL:https://login.example.test/start?state=one"
	for _, seed := range []string{
		"", valid, valid + ",compress lz4", valid + ",compress stub", valid + ",compress stub-v2", valid + ",ping-exit 1", valid + ",ping-restart 2",
		valid + ",ifconfig-ipv6 fd42::7/64,route 192.0.2.1 default net_gateway,redirect-private local,block-outside-dns",
		valid + ",route 192.0.2.1,route 192.0.2.1 default net_gateway",
		valid + ",route 192.0.2.1,route 10.0.1.2,push-continuation 2\x00PUSH_REPLY,dhcp-option DNS 10.0.1.1,push-continuation 1",
		"PUSH_REPLY,key-derivation tls-ekm,push-continuation 2\x00PUSH_REPLY,peer-id 5,cipher AES-256-GCM,push-continuation 1",
		classic, classicFallback,
		"PUSH_REPLY,peer-id 5,key-derivation tls-ekm,cipher AES-256-GCM",
		crv1, temp, openURL, "AUTH_FAILED,TEMP[backoff -1]: bad", "AUTH_FAILED,CRV1:bad",
	} {
		f.Add([]byte(seed))
	}
	filtered := addPullRule(f, tunnel.PushPolicy{}, tunnel.PushIgnore, "route")
	filtered = addPullRule(f, filtered, tunnel.PushReject, "dhcp-option")
	f.Fuzz(func(t *testing.T, input []byte) {
		if len(input) > 2*maxCommand {
			return
		}
		for _, policy := range []tunnel.PushPolicy{{}, filtered} {
			modern := pushState{allowed: []string{"AES-256-GCM"}, policy: policy}
			defer func() { clear(modern.token) }()
			for message := range bytes.SplitSeq(input, []byte{0}) {
				complete, err := modern.add(message)
				if err != nil {
					if complete {
						t.Fatal("failed push was marked complete")
					}
					break
				}
				if complete {
					if modern.Cipher != "AES-256-GCM" || !modern.exporter || !modern.havePeer ||
						modern.PeerID >= 0xffffff || modern.parts > 16 || modern.total > maxCommand {
						t.Fatal("completed push bypassed negotiation constraints")
					}
					if len(modern.routes)+len(modern.excluded) > 128 ||
						modern.Tunnel.BlockOutsideDNS && modern.Tunnel.Redirect.BypassDNS {
						t.Fatal("completed push bypassed tunnel metadata constraints")
					}
					if policy == filtered && (len(modern.Tunnel.Routes()) != 0 || len(modern.Tunnel.ExcludedRoutes()) != 0 || len(modern.legacyDNS) != 0) {
						t.Fatal("completed push bypassed a pull filter")
					}
					break
				}
			}
		}

		for _, mode := range []Framing{LZOStub, Stub, StubV2} {
			stub := pushState{allowed: []string{"AES-256-GCM"}, framing: mode}
			_, _ = stub.add(input)
			clear(stub.token)
		}

		classicOffers := []string{"AES-256-GCM", "AES-192-GCM", "AES-128-GCM"}
		classicState := pushState{
			allowed: classicOffers, classicKM2: true, dataCipherFallback: "AES-256-GCM",
			peerOptionCipher: "AES-256-GCM", peerOptionCipherState: 1, allowExit: true,
		}
		defer func() { clear(classicState.token) }()
		for message := range bytes.SplitSeq(input, []byte{0}) {
			complete, err := classicState.add(message)
			if err != nil {
				if complete {
					t.Fatal("failed classic push was marked complete")
				}
				return
			}
			if complete {
				if classicState.Derivation != "classic_km2" || classicState.DataV1 || classicState.exporter ||
					classicState.Cipher == "" || !slices.Contains(classicOffers, classicState.Cipher) ||
					!classicState.havePeer || classicState.PeerID >= 0xffffff ||
					classicState.parts > 16 || classicState.total > maxCommand {
					t.Fatal("completed classic push bypassed negotiation constraints")
				}
				return
			}
		}
		for message := range bytes.SplitSeq(input, []byte{0}) {
			if err := parseAuthFailure(message); err != nil {
				if err.Error() != ErrAuth.Error() {
					t.Fatal("authentication failure exposed peer text")
				}
				if failure, ok := err.(*AuthFailure); ok {
					if len(message) > maxKeyString || !utf8.Valid(message) ||
						bytes.HasPrefix(message, []byte("AUTH_FAILED,TEMP[")) && failure.Temp == nil ||
						bytes.HasPrefix(message, []byte("AUTH_FAILED,CRV1:")) && failure.Challenge == nil {
						t.Fatal("malformed response became retryable")
					}
					if failure.Challenge != nil {
						c := failure.Challenge
						if len(c.Prompt) == 0 || len(c.Prompt) > maxChallengeText ||
							len(c.stateID) == 0 || len(c.stateID) > maxChallengeState ||
							c.username == "" || !validKeyString(c.username) || !validKeyString(c.Prompt) {
							t.Fatal("parsed CRV1 challenge bypassed field bounds")
						}
					}
					if failure.Temp != nil {
						if failure.Temp.Advance > AuthAdvanceRemote || failure.Temp.Backoff < 0 {
							t.Fatal("parsed TEMP hint bypassed bounds")
						}
					}
				}
			}
			for _, candidate := range [][]byte{message, append([]byte("INFO_PRE,"), message...)} {
				webCalls := 0
				pending := pendingAuth{ctx: t.Context(), Interaction: Interaction{
					WebAuth: func(context.Context, string) error {
						webCalls++
						return nil
					},
				}}
				_, response, _ := pending.handle(t.Context(), candidate)
				if len(response) != 0 || webCalls > 1 {
					t.Fatal("pending authentication parser bypassed bounds")
				}
			}
		}
	})
}
