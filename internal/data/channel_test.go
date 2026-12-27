package data

import (
	"bytes"
	"crypto/fips140"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
)

func TestParseDataV2Header(t *testing.T) {
	valid := make([]byte, Overhead+1)
	binary.BigEndian.PutUint32(valid, uint32(wire.DataV2)<<27|0x123456)
	valid[0] = valid[0]&^7 | 5
	binary.BigEndian.PutUint32(valid[4:], 0xdeadbeef)
	peerID, keyID, packetID, ok := ParseDataV2Header(valid)
	if !ok || peerID != 0x123456 || keyID != 5 || packetID != 0xdeadbeef {
		t.Fatalf("ParseDataV2Header(valid) = %x, %d, %d, %t", peerID, keyID, packetID, ok)
	}
	for _, packet := range [][]byte{
		nil,
		valid[:Overhead],
		append([]byte{byte(wire.DataV1) << 3}, valid[1:]...),
		append([]byte{byte(wire.ClientReset) << 3}, valid[1:]...),
	} {
		if _, _, _, ok := ParseDataV2Header(packet); ok {
			t.Fatalf("ParseDataV2Header(%x) unexpectedly accepted", packet)
		}
	}
}

func TestIndependentExporterAndDataVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures []struct {
		Version   string
		Cipher    string
		Exporter  string
		PeerID    uint32 `json:"peer_id"`
		Plaintext string
		C2S       string
		S2C       string
	}
	if err := json.Unmarshal(raw, &fixtures); err != nil || len(fixtures) != 8 {
		t.Fatalf("read fixture set: %d vectors, %v", len(fixtures), err)
	}
	for _, vector := range fixtures {
		t.Run(vector.Version+"/"+vector.Cipher, func(t *testing.T) {
			keys, err := crypt.ExportDataKeys(func(label string, context []byte, n int) ([]byte, error) {
				if label != "EXPORTER-OpenVPN-datakeys" || context != nil || n != 256 {
					t.Fatalf("exporter arguments = %q, %x, %d", label, context, n)
				}
				return decodeHex(t, vector.Exporter), nil
			}, vector.Cipher)
			if err != nil {
				t.Fatal(err)
			}
			plain := decodeHex(t, vector.Plaintext)
			for _, role := range []struct {
				name       string
				keys       crypt.DataKeys
				send, recv string
			}{
				{"client", keys, vector.C2S, vector.S2C},
				{"server", keys.Peer(), vector.S2C, vector.C2S},
			} {
				t.Run(role.name, func(t *testing.T) {
					channel, err := NewChannel(vector.PeerID, true, role.keys)
					if err != nil {
						t.Fatal(err)
					}
					got, err := channel.Seal(plain)
					if err != nil || !bytes.Equal(got, decodeHex(t, role.send)) {
						t.Fatalf("outbound vector mismatch: %v", err)
					}
					now := time.Now()
					reject(t, channel, got, now) // Reflected traffic must not consume receive ID 1.
					inbound := decodeHex(t, role.recv)
					got, err = channel.Open(inbound, now)
					if err != nil || !bytes.Equal(got, plain) {
						t.Fatalf("inbound vector mismatch: %v", err)
					}
					reject(t, channel, inbound, now)
				})
			}
		})
	}
}

func TestTamperTruncationAndReplay(t *testing.T) {
	for _, cipher := range []string{crypt.AES128GCM, crypt.AES192GCM, crypt.AES256GCM, crypt.ChaCha20Poly1305} {
		t.Run(cipher, func(t *testing.T) {
			sender, receiver := pair(t, true, cipher, 7)
			valid := seal(t, sender)
			for _, i := range []int{0, 2, 4, 8, Overhead} {
				tampered := bytes.Clone(valid)
				tampered[i] ^= 1
				reject(t, receiver, tampered, time.Now())
			}
			for i := range len(valid) {
				reject(t, receiver, valid[:i], time.Now())
			}
			for _, id := range []uint32{0, 100_000} {
				forged := bytes.Clone(valid)
				binary.BigEndian.PutUint32(forged[4:], id)
				reject(t, receiver, forged, time.Now())
			}
			if _, err := receiver.Open(valid, time.Now()); err != nil {
				t.Fatalf("forgery changed the replay state: %v", err)
			}
			reject(t, receiver, valid, time.Now())
		})
	}
}

func TestPreviousTransmitHandoff(t *testing.T) {
	for _, activation := range []string{"authenticated peer traffic", "deadline", "old key limit"} {
		t.Run(activation, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, peer := pair(t, false, crypt.AES256GCM, 1)
				if activation == "old key limit" {
					local.current.keys.PacketLimit = 2
				}
				check := func(wantKey byte, wantSequence uint32) {
					t.Helper()
					frame := seal(t, local)
					if key, sequence := frame[0]&7, binary.BigEndian.Uint32(frame[4:8]); key != wantKey || sequence != wantSequence {
						t.Fatalf("transmit key/sequence = %d/%d, want %d/%d", key, sequence, wantKey, wantSequence)
					}
					if _, err := peer.Open(frame, time.Now()); err != nil {
						t.Fatal(err)
					}
				}
				check(0, 1)
				now := time.Now()
				oldPeerPacket := seal(t, peer)
				rotate(t, local, peer, 1, 2, now.Add(time.Minute))
				local.HoldPreviousTransmit(now.Add(4 * time.Second))
				check(0, 2)
				if _, err := local.Open(oldPeerPacket, time.Now()); err != nil {
					t.Fatal(err)
				}
				switch activation {
				case "authenticated peer traffic":
					newPeerPacket := seal(t, peer)
					invalid := bytes.Clone(newPeerPacket)
					invalid[len(invalid)-1] ^= 1
					reject(t, local, invalid, time.Now())
					check(0, 3)
					if _, err := local.Open(newPeerPacket, time.Now()); err != nil {
						t.Fatal(err)
					}
				case "deadline":
					time.Sleep(4 * time.Second)
				}
				check(1, 1)
				check(1, 2)
			})
		})
	}
}

func TestFixedAEADAuthenticatesDataV2AndRejectsReplay(t *testing.T) {
	if fips140.Enabled() {
		t.Skip("fixed AEAD is disabled in FIPS mode")
	}
	for _, name := range []string{crypt.AES128GCM, crypt.AES192GCM, crypt.AES256GCM} {
		t.Run(name, func(t *testing.T) {
			material := crypt.ClassicMaterial{Premaster: [48]byte{1}, ClientRandom2: [32]byte{2}, ServerRandom2: [32]byte{3}}
			keys, err := crypt.ClassicDataKeys(name, &material, [8]byte{4}, [8]byte{5})
			if err != nil {
				t.Fatal(err)
			}
			sender, err := NewChannel(7, true, keys)
			if err != nil {
				t.Fatal(err)
			}
			receiver, err := NewChannel(7, true, keys.Peer())
			if err != nil {
				t.Fatal(err)
			}
			valid := seal(t, sender)
			legacy := bytes.Clone(valid)
			legacy[0] = byte(wire.DataV1)<<3 | (legacy[0] & 7)
			reject(t, receiver, legacy, time.Now())
			for _, index := range []int{0, 8, Overhead} {
				tampered := bytes.Clone(valid)
				tampered[index] ^= 1
				reject(t, receiver, tampered, time.Now())
			}
			if _, err := receiver.Open(valid, time.Now()); err != nil {
				t.Fatalf("valid packet after tampering: %v", err)
			}
			reject(t, receiver, valid, time.Now())
		})
	}
}

func TestDataReplayWindow(t *testing.T) {
	now := time.Unix(100, 0)
	for _, udp := range []bool{false, true} {
		sender, receiver := pair(t, udp, crypt.AES256GCM, 8)
		first, second := seal(t, sender), seal(t, sender)
		if _, err := receiver.Open(second, now); err != nil {
			t.Fatal(err)
		}
		if _, err := receiver.Open(first, now.Add(time.Second)); (err == nil) != udp {
			t.Fatalf("reordering: udp=%v error=%v", udp, err)
		}
		reject(t, receiver, second, now)
	}

	sender, receiver := pair(t, true, crypt.AES256GCM, 8)
	first, second, third := seal(t, sender), seal(t, sender), seal(t, sender)
	for _, item := range []struct {
		raw []byte
		at  time.Time
	}{{second, now}, {third, now.Add(14 * time.Second)}} {
		if _, err := receiver.Open(item.raw, item.at); err != nil {
			t.Fatal(err)
		}
	}
	reject(t, receiver, first, now.Add(16*time.Second))
	sender.current.sent = 100
	if _, err := receiver.Open(seal(t, sender), now.Add(17*time.Second)); err != nil {
		t.Fatal(err)
	}
	reject(t, receiver, third, now.Add(17*time.Second))
}

func TestRekeyOverlapExpiryAndRollover(t *testing.T) {
	now := time.Unix(100, 0)
	sender, receiver := pair(t, true, crypt.AES256GCM, 1)
	previous, expiring := seal(t, sender), seal(t, sender)
	rotate(t, sender, receiver, 1, 2, now.Add(2*time.Second))
	if _, err := receiver.Open(previous, now.Add(time.Second)); err != nil {
		t.Fatalf("old key during allowed overlap: %v", err)
	}
	reject(t, receiver, expiring, now.Add(2*time.Second))
	firstIDOne := seal(t, sender)
	if _, err := receiver.Open(firstIDOne, now.Add(3*time.Second)); err != nil {
		t.Fatal(err)
	}
	for i := uint8(2); i <= 7; i++ {
		rotate(t, sender, receiver, i, i+1, now.Add(5*time.Second))
		if _, err := receiver.Open(seal(t, sender), now); err != nil {
			t.Fatal(err)
		}
	}
	rotate(t, sender, receiver, 1, 9, now.Add(5*time.Second))
	reject(t, receiver, firstIDOne, now)
	if _, err := receiver.Open(seal(t, sender), now); err != nil {
		t.Fatalf("new key with reused ID: %v", err)
	}
}

func TestSendLimitNeverWraps(t *testing.T) {
	for _, cipher := range []string{crypt.AES192GCM, crypt.AES256GCM, crypt.ChaCha20Poly1305} {
		sender, _ := pair(t, true, cipher, 4)
		last := sender.current.keys.PacketLimit
		sender.current.sent = last - 1
		if !sender.RekeyDue() {
			t.Fatal("usage limit did not request rekey")
		}
		if got := binary.BigEndian.Uint32(seal(t, sender)[4:]); got != last {
			t.Fatalf("final packet ID = %d; want %d", got, last)
		}
		if _, err := sender.Seal([]byte{1}); !errors.Is(err, ErrKeyLimit) {
			t.Fatalf("packet ID wrapped: %v", err)
		}
	}
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func testKeys(t testing.TB, cipher string, seed byte) crypt.DataKeys {
	t.Helper()
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, n int) ([]byte, error) {
		b := make([]byte, n)
		for i := range b {
			b[i] = seed + byte(i)
		}
		return b, nil
	}, cipher)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func pair(t *testing.T, udp bool, cipher string, seed byte) (*Channel, *Channel) {
	t.Helper()
	keys := testKeys(t, cipher, seed)
	tx, err := NewChannel(7, udp, keys)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewChannel(7, udp, keys.Peer())
	if err != nil {
		t.Fatal(err)
	}
	return tx, rx
}

func rotate(t *testing.T, tx, rx *Channel, generation, seed byte, expiry time.Time) {
	t.Helper()
	keys := testKeys(t, crypt.AES256GCM, seed)
	if err := tx.Promote(generation, keys, expiry); err != nil {
		t.Fatal(err)
	}
	if err := rx.Promote(generation, keys.Peer(), expiry); err != nil {
		t.Fatal(err)
	}
}

func seal(t *testing.T, ch *Channel) []byte {
	t.Helper()
	packet, err := ch.Seal([]byte{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	return packet
}

func reject(t *testing.T, ch *Channel, packet []byte, now time.Time) {
	t.Helper()
	if _, err := ch.Open(packet, now); err == nil {
		t.Fatalf("unexpected acceptance of packet %x", packet)
	}
}
