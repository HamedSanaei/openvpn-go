package client

import "testing"

func TestEndpointFramingValidation(t *testing.T) {
	for _, e := range []Endpoint{
		{Network: "tcp4", FragmentSize: 600},
		{FragmentSize: -1}, {FragmentSize: 255}, {FragmentSize: 65508},
		{FragmentSize: 600, ExpressVPNFragmentSize: 600},
		{FragmentSize: 600, FixedAEAD: "AES-128-GCM"},
		{FragmentSize: 600, ClassicKM2: true},
		{StubFraming: "lz4"}, {StubFraming: "comp-lzo no"},
		{StubFraming: StubFramingV1, UncompressedLZO: true},
		{StubFraming: StubFramingV2, ExpressVPNFragmentSize: 600},
		{StubFraming: StubFramingV2, ClassicKM2: true},
		{StubFraming: StubFramingV1, FixedAEAD: "AES-256-GCM"},
	} {
		e.Host = "vpn.example.test"
		if _, err := e.Validated(); err == nil {
			t.Fatalf("invalid endpoint accepted: %+v", e)
		}
	}
	for _, e := range []Endpoint{{Network: "udp6", FragmentSize: 600}, {Network: "tcp", StubFraming: StubFramingV2}} {
		e.Host = "vpn.example.test"
		if _, err := e.Validated(); err != nil {
			t.Fatal(err)
		}
		if _, err := New(Config{Endpoints: []Endpoint{e}}); err == nil {
			t.Fatal("accepted framing without TLS")
		}
	}
}
