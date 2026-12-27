package data

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/crypt"
)

func TestDataReplayPolicyBounds(t *testing.T) {
	for _, p := range []ReplayPolicy{
		{Packets: -1}, {Packets: 65}, {Packets: math.MaxInt},
		{MaxAge: -time.Second}, {MaxAge: time.Nanosecond},
		{MaxAge: 1500 * time.Millisecond}, {MaxAge: 16 * time.Second},
	} {
		for _, udp := range []bool{true, false} {
			if ch, err := NewChannelWithReplay(0, udp, crypt.DataKeys{}, false, p); ch != nil || !errors.Is(err, ErrPacket) {
				t.Fatalf("accepted invalid policy %+v for udp=%v", p, udp)
			}
		}
	}
}

func TestDataReplayPolicyBoundaries(t *testing.T) {
	now := time.Unix(100, 0)
	for _, tc := range []struct {
		name   string
		policy ReplayPolicy
		window int
		age    time.Duration
	}{
		{"defaults", ReplayPolicy{}, 64, 15 * time.Second},
		{"explicit", ReplayPolicy{Packets: 64, MaxAge: 15 * time.Second}, 64, 15 * time.Second},
		{"age-only", ReplayPolicy{MaxAge: time.Second}, 64, time.Second},
		{"size-only", ReplayPolicy{Packets: 5}, 5, 15 * time.Second},
		{"both", ReplayPolicy{Packets: 4, MaxAge: 3 * time.Second}, 4, 3 * time.Second},
		{"strict", ReplayPolicy{Packets: 1}, 1, 15 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			keys := testKeys(t, crypt.AES256GCM, 9)
			tx, err := NewChannel(7, true, keys)
			if err != nil {
				t.Fatal(err)
			}
			// Cross the ring boundary. Frame i has ID 64+i.
			tx.current.sent = 63
			frames := make([][]byte, tc.window+2)
			for i := range frames {
				frames[i] = seal(t, tx)
			}
			for _, udp := range []bool{true, false} {
				rx, err := NewChannelWithReplay(7, udp, keys.Peer(), false, tc.policy)
				if err != nil {
					t.Fatal(err)
				}
				high := frames[tc.window]
				if _, err := rx.Open(high, now); err != nil {
					t.Fatal(err)
				}
				reject(t, rx, high, now)
				reject(t, rx, frames[0], now) // distance == window
				if _, err := rx.Open(frames[1], now.Add(tc.age)); (err == nil) != (udp && tc.window > 1) {
					t.Fatalf("last in-window ID at deadline, udp=%v: %v", udp, err)
				}
				reject(t, rx, frames[1], now.Add(tc.age))
				if _, err := rx.Open(frames[tc.window+1], now.Add(tc.age)); err != nil {
					t.Fatal(err)
				}
				if tc.window > 1 {
					// Advancing the window must not renew an existing hole.
					reject(t, rx, frames[2], now.Add(tc.age+time.Nanosecond))
				}
			}
		})
	}
}

func TestDataReplayAuthenticatedCommit(t *testing.T) {
	now := time.Unix(100, 0)
	for _, legacy := range []bool{false, true} {
		keys := testKeys(t, crypt.AES256GCM, 5)
		tx, err := NewChannelForFormat(0, true, keys, legacy)
		if err != nil {
			t.Fatal(err)
		}
		rx, err := NewChannelWithReplay(0, true, keys.Peer(), legacy, ReplayPolicy{Packets: 3, MaxAge: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		first, second, third := seal(t, tx), seal(t, tx), seal(t, tx)
		if _, err := rx.Open(second, now); err != nil {
			t.Fatal(err)
		}
		before := rx.current.replay
		offset := 4
		if legacy {
			offset = 1
		}
		forgedHigh := bytes.Clone(third)
		binary.BigEndian.PutUint32(forgedHigh[offset:], keys.PacketLimit)
		forgedGap := bytes.Clone(first)
		forgedGap[len(forgedGap)-1] ^= 1
		for _, frame := range [][]byte{forgedHigh, forgedGap} {
			if plain, _, err := rx.OpenOwned(frame, now); !errors.Is(err, ErrPacket) || plain != nil || rx.current.replay != before {
				t.Fatal("invalid tag changed the replay window or released plaintext")
			}
		}
		for _, frame := range [][]byte{first, third} {
			if _, err := rx.Open(frame, now); err != nil {
				t.Fatal(err)
			}
			reject(t, rx, frame, now)
		}
	}
}

func TestDataReplayCounterDoesNotWrap(t *testing.T) {
	now := time.Unix(100, 0)
	p := ReplayPolicy{Packets: 3, MaxAge: time.Second}
	var r replay
	if r.admissible(0, p, now) {
		t.Fatal("accepted initial zero ID")
	}
	r.commit(math.MaxUint32, p, now)
	for _, id := range []uint32{0, 1, math.MaxUint32 - 3, math.MaxUint32} {
		if r.admissible(id, p, now) {
			t.Fatalf("accepted ID %d after maximum", id)
		}
	}
	if !r.admissible(math.MaxUint32-2, p, now) {
		t.Fatal("lost in-window gap at maximum")
	}
}

func TestDataReplayIndependentGenerations(t *testing.T) {
	now := time.Unix(100, 0)
	keys := testKeys(t, crypt.AES256GCM, 1)
	tx, err := NewChannel(7, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	rx, err := NewChannelWithReplay(7, true, keys.Peer(), false, ReplayPolicy{Packets: 3, MaxAge: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	old := [][]byte{seal(t, tx), seal(t, tx), seal(t, tx), seal(t, tx)}
	if _, err := rx.Open(old[3], now); err != nil {
		t.Fatal(err)
	}
	rotate(t, tx, rx, 1, 2, now.Add(10*time.Second))
	current := [][]byte{seal(t, tx), seal(t, tx), seal(t, tx), seal(t, tx)}
	if _, err := rx.Open(current[3], now); err != nil {
		t.Fatal(err)
	}
	for _, frames := range [][][]byte{old, current} {
		reject(t, rx, frames[0], now)
		if _, err := rx.Open(frames[1], now); err != nil {
			t.Fatal(err)
		}
		reject(t, rx, frames[1], now)
	}
	for _, frames := range [][][]byte{old, current} {
		reject(t, rx, frames[2], now.Add(2*time.Second))
	}
}

func TestDataReplayConcurrentSessions(t *testing.T) {
	now := time.Unix(100, 0)
	var wg sync.WaitGroup
	for i := range 128 {
		keys := testKeys(t, crypt.AES256GCM, byte(i))
		tx, err := NewChannel(7, true, keys)
		if err != nil {
			t.Fatal(err)
		}
		p := ReplayPolicy{Packets: 1 + i%64}
		rx, err := NewChannelWithReplay(7, true, keys.Peer(), false, p)
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			for range 64 {
				first, err := tx.Seal([]byte{1})
				if err != nil {
					t.Error(err)
					return
				}
				second, err := tx.Seal([]byte{2})
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := rx.Open(second, now); err != nil {
					t.Error(err)
					return
				}
				if _, err := rx.Open(first, now); (err == nil) != (p.Packets > 1) {
					t.Errorf("session %d got %v for reordered packet", i, err)
					return
				}
				if _, err := rx.Open(second, now); err == nil {
					t.Errorf("session %d accepted duplicate", i)
					return
				}
			}
		})
	}
	wg.Wait()
}
