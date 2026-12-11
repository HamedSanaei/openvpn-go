package session

import (
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
)

func activationKeys(t *testing.T, seed byte) crypt.DataKeys {
	t.Helper()
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		raw := make([]byte, size)
		for i := range raw {
			raw[i] = seed
		}
		return raw, nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func senderKeys(keys crypt.DataKeys) crypt.DataKeys {
	keys.Send, keys.Receive = keys.Receive, keys.Send
	return keys
}

func TestAuthenticatedPeerKeyActivationOnDroppedPayload(t *testing.T) {
	keys := activationKeys(t, 1)
	receiver, err := data.NewChannel(0, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := data.NewChannel(0, true, senderKeys(keys))
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{
		channel: receiver, inbound: make(chan []byte, 1), packetMTU: 1280,
		info:  tlscontrol.Negotiation{PingTimeout: time.Second},
		opts:  Options{MaxPacketSize: 1400, TunnelMTU: 1280, RekeyInterval: time.Hour},
		keyID: 0, awaitingPeerKey: true,
	}
	s.recordRekey(RekeyResult{KeyID: 0, Started: time.Now()})

	frame, err := sender.Seal([]byte{42})
	if err != nil {
		t.Fatal(err)
	}
	before := s.lastRecv
	if err := s.receive(frame); err != nil {
		t.Fatal(err)
	}
	if s.awaitingPeerKey {
		t.Fatal("authenticated current-key frame did not finish peer-key handoff")
	}
	if !s.RekeyResults()[0].PeerDataReceived {
		t.Fatal("authenticated current-key frame did not report peer-key activation")
	}
	if !s.lastRecv.Equal(before) || len(s.inbound) != 0 {
		t.Fatal("invalid inner payload changed liveness or was delivered")
	}
}

func TestPromotedCurrentInvalidPayloadActivatesReplacement(t *testing.T) {
	old, next := activationKeys(t, 3), activationKeys(t, 4)
	receiver, err := data.NewChannel(0, true, old)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := data.NewChannel(0, true, senderKeys(old))
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Minute)
	if err := receiver.Promote(1, next, expiry); err != nil {
		t.Fatal(err)
	}
	if err := sender.Promote(1, senderKeys(next), expiry); err != nil {
		t.Fatal(err)
	}
	s := &Session{
		channel: receiver, inbound: make(chan []byte, 1), packetMTU: 1280,
		info:  tlscontrol.Negotiation{PingTimeout: time.Second},
		opts:  Options{MaxPacketSize: 1400, TunnelMTU: 1280, RekeyInterval: time.Hour},
		keyID: 1, awaitingPeerKey: true,
	}
	s.recordRekey(RekeyResult{KeyID: 1, Started: time.Now()})

	frame, err := sender.Seal([]byte{42})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.receive(frame); err != nil {
		t.Fatal(err)
	}
	if s.awaitingPeerKey || !s.RekeyResults()[0].PeerDataReceived || !s.lastRecv.IsZero() || len(s.inbound) != 0 {
		t.Fatal("promoted current invalid payload did not report activation while remaining undelivered")
	}
	if err := s.receive(frame); err == nil || !s.RekeyResults()[0].PeerDataReceived || !s.lastRecv.IsZero() || len(s.inbound) != 0 {
		t.Fatal("replayed current frame changed activation or liveness")
	}
}

func TestRetiringKeyAndUnauthenticatedPayloadDoNotActivateCurrentKey(t *testing.T) {
	old, next := activationKeys(t, 1), activationKeys(t, 2)
	receiver, err := data.NewChannel(0, true, old)
	if err != nil {
		t.Fatal(err)
	}
	sender, err := data.NewChannel(0, true, senderKeys(old))
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Minute)
	if err := receiver.Promote(1, next, expiry); err != nil {
		t.Fatal(err)
	}
	s := &Session{
		channel: receiver, inbound: make(chan []byte, 1), packetMTU: 1280,
		info:  tlscontrol.Negotiation{PingTimeout: time.Second},
		opts:  Options{MaxPacketSize: 1400, TunnelMTU: 1280, RekeyInterval: time.Hour},
		keyID: 1, awaitingPeerKey: true,
	}
	s.recordRekey(RekeyResult{KeyID: 1, Started: time.Now()})

	frame, err := sender.Seal([]byte(data.Keepalive))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.receive(frame); err != nil {
		t.Fatal(err)
	}
	if !s.awaitingPeerKey || s.RekeyResults()[0].PeerDataReceived {
		t.Fatal("retiring-key traffic activated the replacement")
	}

	forged := append([]byte(nil), frame...)
	forged[len(forged)-1] ^= 1
	before := s.lastRecv
	if err := s.receive(forged); err == nil {
		t.Fatal("unauthenticated frame was accepted")
	}
	if !s.awaitingPeerKey || s.RekeyResults()[0].PeerDataReceived || !s.lastRecv.Equal(before) {
		t.Fatal("unauthenticated frame changed activation or liveness")
	}
}
