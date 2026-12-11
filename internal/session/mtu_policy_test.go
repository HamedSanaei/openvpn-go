package session

import "testing"

func TestEffectiveTunnelMTUDefaultPolicy(t *testing.T) {
	for _, test := range []struct {
		name       string
		frameMTU   int
		configured bool
		pushed     int
		want       int
	}{
		{"implicit_default", 16360, false, 0, 1500},
		{"explicit_large", 16360, true, 0, 16360},
		{"peer_larger_than_default", 16360, false, 1600, 1600},
		{"peer_smaller", 16360, true, 1400, 1400},
		{"frame_below_default", 1200, false, 0, 1200},
		{"explicit_below_default", 1200, true, 0, 1200},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := effectiveTunnelMTU(test.frameMTU, test.configured, test.pushed); got != test.want {
				t.Fatalf("effective MTU = %d, want %d", got, test.want)
			}
		})
	}
}
