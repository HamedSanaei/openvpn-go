package data

import (
	"bytes"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
)

func TestRekeyThresholds(t *testing.T) {
	for _, tc := range []struct {
		name           string
		bytes, packets uint64
	}{
		{"bytes", 12, 0},
		{"packets", 0, 3},
		{"bytes-first", 11, 4},
		{"packets-first", 13, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			local, peer := pair(t, true, crypt.AES256GCM, 1)
			local.SetRekeyThresholds(tc.bytes, tc.packets)
			now := time.Now()
			// Packet 1 is lost. A gap in the authenticated high-water
			// mark still matters to hard limits, but adds no soft usage.
			seal(t, peer)
			second, third := seal(t, peer), seal(t, peer)
			forged := bytes.Clone(second)
			forged[len(forged)-1] ^= 1
			reject(t, local, forged, now)
			if _, err := local.Open(third, now); err != nil {
				t.Fatal(err)
			}
			reject(t, local, third, now)
			if _, _, err := local.OpenOwned(second, now); err != nil {
				t.Fatal(err)
			}
			if local.KeyUsage().Received != 3 || local.RekeyDue() {
				t.Fatal("invalid, missing or replayed packets advanced the trigger")
			}
			seal(t, local)
			if !local.RekeyDue() {
				t.Fatal("three packets and twelve bytes did not request a rekey")
			}
			// Keep forwarding during admission and exchange.
			seal(t, local)
			if !local.RekeyDue() || peer.RekeyDue() {
				t.Fatal("trigger was lost or leaked to the peer")
			}
		})
	}
}

func TestRekeyThresholdsResetOnRollover(t *testing.T) {
	local, peer := pair(t, true, crypt.AES256GCM, 1)
	local.SetRekeyThresholds(8, 2)
	now := time.Now()
	for i, id := range []uint8{1, 2, 3, 4, 5, 6, 7, 1} {
		seal(t, local)
		seal(t, local)
		if !local.RekeyDue() {
			t.Fatalf("generation %d missed threshold", i)
		}
		late := seal(t, peer)
		rotate(t, local, peer, id, byte(i+2), now.Add(time.Minute))
		local.HoldPreviousTransmit(now.Add(time.Minute))
		if _, err := local.Open(late, now); err != nil {
			t.Fatal(err)
		}
		if local.RekeyDue() || local.current.bytes != 0 || local.current.opened != 0 {
			t.Fatal("retiring traffic charged to the new key")
		}
		if got := seal(t, local)[0] & 7; got != id || local.RekeyDue() {
			t.Fatalf("transmit key %d, want fresh key %d below threshold", got, id)
		}
	}
}

func BenchmarkRekeyThresholds(b *testing.B) {
	for _, mode := range []string{"disabled", "enabled"} {
		b.Run(mode, func(b *testing.B) {
			keys := testKeys(b, crypt.AES256GCM, 17)
			tx, _ := NewChannel(7, true, keys)
			rx, _ := NewChannel(7, true, keys.Peer())
			if mode == "enabled" {
				tx.SetRekeyThresholds(1<<34, 1<<23)
				rx.SetRekeyThresholds(1<<34, 1<<23)
			}
			payload := make([]byte, 1400)
			frame := make([]byte, 0, len(payload)+Overhead)
			now := time.Unix(1700, 0)
			b.SetBytes(int64(len(payload)))
			b.ReportAllocs()
			for b.Loop() {
				packet, err := tx.SealInto(frame, payload)
				if err != nil || tx.RekeyDueWithHeadroom(4096, 4096) {
					b.Fatalf("unexpected transmit limit or error: %v", err)
				}
				if _, _, err := rx.OpenOwned(packet, now); err != nil || rx.RekeyDue() {
					b.Fatalf("unexpected receive limit or error: %v", err)
				}
			}
		})
	}
}
