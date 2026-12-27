package session

import (
	"math"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
)

func TestSessionExpiry(t *testing.T) {
	start := time.Unix(100, 0)
	at := func(s int) time.Time { return start.Add(time.Duration(s) * time.Second) }
	if newSessionExpiry(start, &Options{}, &tlscontrol.Negotiation{}) != nil {
		t.Fatal("unexpected default policy")
	}
	for _, limits := range [][2]time.Duration{{6, 9}, {9, 6}, {6, 0}, {0, 6}} {
		e := newSessionExpiry(start, &Options{SessionTimeout: limits[0] * time.Second, InactiveTimeout: 3 * time.Second}, &tlscontrol.Negotiation{SessionTimeout: limits[1] * time.Second})
		e.activity(at(2), 1)
		e.activity(at(4), 1)
		if e.expired(at(5)) || !e.expired(at(6)) {
			t.Errorf("absolute deadline moved: %v", limits)
		}
	}
	e := newSessionExpiry(start, &Options{InactiveTimeout: 5 * time.Second, InactiveBytes: 6}, &tlscontrol.Negotiation{InactiveTimeout: 3 * time.Second, InactiveBytes: 3})
	e.activity(at(1), 2)
	e.activity(at(2), 1)
	e.activity(at(4), 2)
	// The peer's timer reset at t=2, but the local threshold is still one byte short.
	if e.expired(at(4)) || !e.expired(at(5)) {
		t.Fatal("partial activity prolonged the interval")
	}
	e.activity(at(5), 1000)
	if !e.expired(at(5)) {
		t.Fatal("late traffic revived an expired session")
	}
	e = newSessionExpiry(start, &Options{InactiveTimeout: 3 * time.Second, InactiveBytes: 4}, &tlscontrol.Negotiation{})
	e.activity(at(1), 1)
	e.activity(at(2), 4)
	e.activity(at(4), 3)
	if e.expired(at(4)) || !e.expired(at(5)) {
		t.Fatal("overflow bytes carried into next interval")
	}
	e = newSessionExpiry(start, &Options{InactiveTimeout: time.Second, InactiveBytes: math.MaxUint64}, &tlscontrol.Negotiation{})
	e.activity(start, math.MaxInt)
	if !e.expired(at(1)) {
		t.Fatal("large threshold wrapped")
	}
}
