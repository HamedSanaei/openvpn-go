package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
)

func testStaticKeyV1(t *testing.T) []byte {
	t.Helper()
	raw := make([]byte, staticSize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	buf.WriteString("-----BEGIN OpenVPN Static key V1-----\n")
	encoded := hex.EncodeToString(raw)
	for i := 0; i < len(encoded); i += 32 {
		buf.WriteString(encoded[i : i+32])
		buf.WriteByte('\n')
	}
	buf.WriteString("-----END OpenVPN Static key V1-----\n")
	return buf.Bytes()
}

func TestServerProtectionValidation(t *testing.T) {
	staticKey := testStaticKeyV1(t)
	serverV2, clientV2, err := GenerateTLSCryptV2Keys([]byte("unit-meta"))
	if err != nil {
		t.Fatal(err)
	}

	// Valid modes.
	for _, tc := range []struct {
		name   string
		mode   Mode
		dir    Direction
		digest string
		key    []byte
	}{
		{"plain", Plain, Bidirectional, "", nil},
		{"tls_auth_bidir_default", TLSAuth, Bidirectional, "", staticKey},
		{"tls_auth_dir0_sha256", TLSAuth, Direction0, "SHA256", staticKey},
		{"tls_auth_dir1_sha512", TLSAuth, Direction1, "SHA512", staticKey},
		{"tls_crypt", TLSCrypt, Bidirectional, "", staticKey},
		{"tls_crypt_v2", TLSCryptV2, Bidirectional, "", serverV2},
	} {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			sp, err := NewServerProtection(tc.mode, tc.dir, tc.digest, tc.key)
			if err != nil {
				t.Fatalf("NewServerProtection = %v", err)
			}
			if sp.Mode() != tc.mode {
				t.Fatalf("mode = %v, want %v", sp.Mode(), tc.mode)
			}
			if chunk, err := sp.ControlChunkSize(1500); err != nil || chunk <= 0 {
				t.Fatalf("ControlChunkSize = %d, %v", chunk, err)
			}
			sp.Clear()
		})
	}

	// Invalid modes and mismatched keys.
	for _, tc := range []struct {
		name   string
		mode   Mode
		dir    Direction
		digest string
		key    []byte
	}{
		{"plain_with_key", Plain, Bidirectional, "", staticKey},
		{"plain_with_dir", Plain, Direction0, "", nil},
		{"tls_auth_bad_digest", TLSAuth, Direction0, "MD5", staticKey},
		{"tls_crypt_with_dir", TLSCrypt, Direction0, "", staticKey},
		{"tls_crypt_with_digest", TLSCrypt, Bidirectional, "SHA256", staticKey},
		{"tls_crypt_v2_client_key_rejected", TLSCryptV2, Bidirectional, "", clientV2},
		{"tls_crypt_v2_static_key_rejected", TLSCryptV2, Bidirectional, "", staticKey},
		{"tls_crypt_v2_with_dir", TLSCryptV2, Direction0, "", serverV2},
		{"oversized_key", TLSAuth, Direction0, "SHA256", bytes.Repeat([]byte("a"), 17*1024)},
		{"unknown_mode", Mode(99), Bidirectional, "", nil},
	} {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			if _, err := NewServerProtection(tc.mode, tc.dir, tc.digest, tc.key); !errors.Is(err, ErrProtection) {
				t.Fatalf("expected ErrProtection, got %v", err)
			}
		})
	}
}

func TestServerProtectionOpenInitialAndCookieRoundTrip(t *testing.T) {
	staticKey := testStaticKeyV1(t)
	serverV2, clientV2, err := GenerateTLSCryptV2Keys([]byte("meta-42"))
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name       string
		serverMode Mode
		serverDir  Direction
		clientDir  Direction
		digest     string
		serverKey  []byte
		clientKey  []byte
		opcode     wire.Opcode
		resendWKC  bool
	}{
		{"plain", Plain, Bidirectional, Bidirectional, "", nil, nil, wire.ClientReset, false},
		{"tls_auth", TLSAuth, Direction0, Direction1, "SHA256", staticKey, staticKey, wire.ClientReset, false},
		{"tls_crypt", TLSCrypt, Bidirectional, Bidirectional, "", staticKey, staticKey, wire.ClientReset, false},
		{"tls_crypt_v2", TLSCryptV2, Bidirectional, Bidirectional, "", serverV2, clientV2, wire.ClientV3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sp, err := NewServerProtection(tc.serverMode, tc.serverDir, tc.digest, tc.serverKey)
			if err != nil {
				t.Fatal(err)
			}
			defer sp.Clear()
			cp, err := NewProtection(tc.serverMode, tc.clientDir, tc.digest, tc.clientKey)
			if err != nil {
				t.Fatal(err)
			}
			cc := newCodec(cp, 1700000000)
			clientSID := wire.SessionID{1, 2, 3, 4, 5, 6, 7, 8}
			pkt, err := cc.seal(wire.ControlPacket{
				Header: wire.Header{Opcode: tc.opcode, KeyID: 0},
				Sender: clientSID,
				ID:     0,
			})
			if err != nil {
				t.Fatal(err)
			}
			got, counter, _, sessionProt, err := sp.OpenInitial(pkt)
			if err != nil {
				t.Fatalf("OpenInitial = %v", err)
			}
			if got.Opcode != tc.opcode || got.Sender != clientSID || got.ID != 0 {
				t.Fatalf("unexpected opened packet: %+v", got)
			}
			if tc.serverMode == TLSCryptV2 && !SupportsEarlyNegotiation(counter) {
				t.Fatalf("expected early negotiation marker in counter %#x", counter)
			}

			// Tampered packet must fail closed for all protected modes.
			if tc.serverMode != Plain {
				tampered := bytes.Clone(pkt)
				tampered[len(tampered)-3] ^= 0xff
				if _, _, _, _, err := sp.OpenInitial(tampered); err == nil {
					t.Fatal("tampered packet accepted")
				}
			}

			// Stateless ServerReset cookie challenge round-trip with client codec.
			serverSID := wire.SessionID{9, 8, 7, 6, 5, 4, 3, 2}
			reply, err := SealStatelessServerReset(sessionProt, serverSID, clientSID, 1700000000, tc.resendWKC)
			if err != nil {
				t.Fatal(err)
			}
			openedReply, replyCounter, _, err := cc.open(reply)
			if err != nil {
				t.Fatalf("client open stateless reply = %v", err)
			}
			if openedReply.Opcode != wire.ServerReset || openedReply.Sender != serverSID ||
				openedReply.ACKCount != 1 || openedReply.ACKTarget != clientSID {
				t.Fatalf("unexpected reply: %+v", openedReply)
			}
			if tc.serverMode != Plain && replyCounter != 1 {
				t.Fatalf("reply counter = %d, want 1", replyCounter)
			}
			if tc.resendWKC {
				resend, ok := resendWrappedKey(openedReply.Payload)
				if !ok || !resend {
					t.Fatalf("resendWrappedKey = %v, %v", resend, ok)
				}
			}
		})
	}
}

func TestServerMuxProtectedRekeyClientAndServerInitiated(t *testing.T) {
	serverV2, clientV2, err := GenerateTLSCryptV2Keys(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, serverInit := range []bool{false, true} {
		name := "client_init"
		if serverInit {
			name = "server_init"
		}
		t.Run(name, func(t *testing.T) {
			clientConn, serverConn := testkit.PacketPipe(32, 1500)
			defer clientConn.Close()
			defer serverConn.Close()

			sp, err := NewServerProtection(TLSCryptV2, Bidirectional, "", serverV2)
			if err != nil {
				t.Fatal(err)
			}
			defer sp.Clear()
			cp, err := NewProtection(TLSCryptV2, Bidirectional, "", clientV2)
			if err != nil {
				t.Fatal(err)
			}

			sMux, err := NewServerMuxWithProtection(serverConn, sp, 1500, true, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer sMux.Close()
			cMux, err := NewMux(clientConn, cp, 1500, true, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer cMux.Close()

			cStream, err := cMux.StartInitial()
			if err != nil {
				t.Fatal(err)
			}
			sStream, err := sMux.AcceptInitial(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if err := cStream.WaitReady(t.Context()); err != nil {
				t.Fatal(err)
			}
			cMux.Expect(cStream, 1)
			sMux.Expect(sStream, 1)
			cStream.Close()
			sStream.Close()

			// Run soft-reset on key ID 1.
			var cRekey, sRekey *Stream
			if serverInit {
				sRekey, err = sMux.StartServerRekey(1, Reset{})
				if err != nil {
					t.Fatal(err)
				}
				first := <-cMux.Resets()
				cRekey, err = cMux.StartRekey(1, first)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				cRekey, err = cMux.StartRekey(1, Reset{})
				if err != nil {
					t.Fatal(err)
				}
				first := <-sMux.Resets()
				sRekey, err = sMux.StartServerRekey(1, first)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer cRekey.Close()
			defer sRekey.Close()

			ctx := context.Background()
			if err := cRekey.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			if err := sRekey.WaitReady(ctx); err != nil {
				t.Fatal(err)
			}
			msg := []byte("rekey-payload-ok")
			if _, err := cRekey.Conn().Write(msg); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, len(msg))
			if _, err := sRekey.Conn().Read(buf); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(buf, msg) {
				t.Fatalf("got %q, want %q", buf, msg)
			}
		})
	}
}
