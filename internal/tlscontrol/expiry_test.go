package tlscontrol

import (
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestSessionTimersPush(t *testing.T) {
	const prefix = "PUSH_REPLY,peer-id 5,key-derivation tls-ekm,cipher AES-256-GCM,"
	for _, option := range []string{"inactive 1 2 3", "inactive 1 -1", "inactive 0 3", "session-timeout 1 3", "session-timeout -2", "session-timeout 4294967296", "inactive 2,inactive 2", "session-timeout 0,session-timeout 1"} {
		p := pushState{allowed: []string{"AES-256-GCM"}}
		if _, err := p.add([]byte(prefix + option)); err == nil {
			t.Errorf("accepted %s", option)
		}
	}
	p := pushState{allowed: []string{"AES-256-GCM"}}
	if done, err := p.add([]byte(prefix + "inactive 3 40000000000,session-timeout 8")); !done || err != nil || p.InactiveTimeout != 3*time.Second || p.InactiveBytes != 40000000000 || p.SessionTimeout != 8*time.Second {
		t.Fatalf("timers: %v", err)
	}
	p = pushState{allowed: []string{"AES-256-GCM"}, policy: addPullRule(t, tunnel.PushPolicy{}, tunnel.PushIgnore, "inactive")}
	if done, err := p.add([]byte(prefix + "inactive 10,session-timeout 0")); !done || err != nil || p.InactiveTimeout != 0 || p.SessionTimeout != 0 {
		t.Fatalf("filter/disabled timers: %v", err)
	}
}

func TestPushTimerWidthsAndEscapedSeparators(t *testing.T) {
	p := pushState{allowed: []string{"AES-256-GCM"}}
	ok, err := p.add([]byte(pushBase + ",ping 65535,ping-restart 65535,session-timeout 4294967295,inactive 4294967295 18446744073709551615"))
	if !ok || err != nil || p.PingInterval != 65535*time.Second || p.PingTimeout != 65535*time.Second ||
		p.SessionTimeout != 4294967295*time.Second || p.InactiveTimeout != 4294967295*time.Second || p.InactiveBytes != ^uint64(0) {
		t.Fatalf("timer boundary lost precision: %v", err)
	}
	for _, option := range []string{"ping 65536", "ping-exit 0.5", "ping-restart 65536", "inactive 0.5", "inactive 4294967296", "session-timeout 1.9",
		"inactive 2 18446744073709551616", "ping 1\\,route 10.1.0.1", "route 10.2.0.1\\,ping 1", "route \"10.1.0.1,route 10.2.0.2\""} {
		candidate := pushState{allowed: []string{"AES-256-GCM"}}
		if done, err := candidate.add([]byte(pushBase + "," + option)); done || err != ErrNegotiation {
			t.Errorf("accepted %q: %v", option, err)
		}
	}
}
