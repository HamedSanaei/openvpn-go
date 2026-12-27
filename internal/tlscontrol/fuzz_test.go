package tlscontrol

import (
	"bytes"
	"slices"
	"testing"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func FuzzControlPush(f *testing.F) {
	const valid = "PUSH_REPLY,peer-id 5,key-derivation tls-ekm,cipher AES-256-GCM"
	const classic = "PUSH_REPLY,peer-id 5,cipher AES-192-GCM,protocol-flags cc-exit"
	const classicFallback = "PUSH_REPLY,peer-id 5,ping 3"
	for _, seed := range []string{
		"", valid, valid + ",compress lz4", valid + ",ping-exit 1", valid + ",ping-restart 2",
		valid + ",route 192.0.2.1,route 10.0.1.2,push-continuation 2\x00PUSH_REPLY,dhcp-option DNS 10.0.1.1,push-continuation 1",
		"PUSH_REPLY,key-derivation tls-ekm,push-continuation 2\x00PUSH_REPLY,peer-id 5,cipher AES-256-GCM,push-continuation 1",
		classic, classicFallback,
		"PUSH_REPLY,peer-id 5,key-derivation tls-ekm,cipher AES-256-GCM",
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
					if policy == filtered && (len(modern.Tunnel.Routes()) != 0 || len(modern.legacyDNS) != 0) {
						t.Fatal("completed push bypassed a pull filter")
					}
					break
				}
			}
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
	})
}
