package client

import (
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/session"
	"github.com/hamedsanaei/openvpn-go/transport"
)

type dropStatsConn struct {
	transport.PacketConn
	drops session.DropStats
}

func (c *dropStatsConn) DropStats() session.DropStats { return c.drops }

func TestReceiveDropStatsAccumulateAcrossGenerations(t *testing.T) {
	c := new(Client)
	for i := uint64(1); i <= 2; i++ {
		active := &connection{
			generation: i, started: time.Now(),
			link: &dropStatsConn{drops: session.DropStats{
				InvalidPayloadDrops: i, OversizedPayloadDrops: i + 1,
				IPv6PolicyDrops: i + 2, FragmentRejectedDrops: i + 3,
				FragmentExpiredDrops: i + 4, FragmentOverflowDrops: i + 5,
			}},
		}
		c.finishGeneration(active, CodeNetwork)
	}
	stats := c.Stats()
	if stats.InvalidPayloadDrops != 3 || stats.OversizedPayloadDrops != 5 ||
		stats.IPv6PolicyDrops != 7 || stats.FragmentRejectedDrops != 9 ||
		stats.FragmentExpiredDrops != 11 || stats.FragmentOverflowDrops != 13 {
		t.Fatalf("aggregated receive drops = %+v", stats)
	}
}
