//go:build linux

package interop_test

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
)

func BenchmarkLoadReplyAccounting(b *testing.B) {
	echo := netip.MustParseAddrPort("10.77.0.1:26619")
	peer, source := echo.Addr().As4(), [4]byte{10, 77, 0, 2}
	reply := loadTestReply(peer, source, echo, 1, 0, 64)
	pending := make(map[uint64]pendingLoadPacket, 1)
	var traffic loadTraffic
	b.SetBytes(64)
	b.ReportAllocs()
	for index := 0; b.Loop(); index++ {
		id := uint64(index + 1)
		binary.BigEndian.PutUint64(reply[32:40], id)
		pending[id] = pendingLoadPacket{sentAt: time.Unix(1, 0), size: 64,
			deadline: time.Unix(2, 0), source: source}
		if matched, ok := recordLoadReply(reply, len(reply), 1, peer, echo, pending, &traffic, time.Unix(1, 1)); !ok || matched != id {
			b.Fatalf("reply accounting = (%d, %t)", matched, ok)
		}
	}
}

func BenchmarkDropSnapshot(b *testing.B) {
	stats := client.Stats{}
	b.ReportAllocs()
	for b.Loop() {
		if _, schema, err := loadDropSnapshot(stats); err != nil || schema != 1 {
			b.Fatalf("drop snapshot = (schema=%d, err=%v)", schema, err)
		}
	}
}
