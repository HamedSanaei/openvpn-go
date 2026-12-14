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
	early uint64
}

func (c *dropStatsConn) DropStats() session.DropStats { return c.drops }
func (c *dropStatsConn) EarlyRekeyDrops() uint64      { return c.early }

func TestReceiveDropStatsActiveClosingAndRetired(t *testing.T) {
	c := new(Client)
	active := &connection{
		generation: 1, started: time.Now(),
		link: &dropStatsConn{drops: session.DropStats{InvalidPayloadDrops: 3, ControlLaneOverflow: 5}, early: 7},
	}
	c.active = active
	if stats := c.Stats(); stats.InvalidPayloadDrops != 3 || stats.ControlLaneOverflow != 5 ||
		stats.EarlyRekeyDrops != 7 {
		t.Fatalf("active snapshot = %+v", stats)
	}
	c.active = nil
	c.closing = active
	if stats := c.Stats(); stats.InvalidPayloadDrops != 3 || stats.ControlLaneOverflow != 5 ||
		stats.EarlyRekeyDrops != 7 {
		t.Fatalf("closing snapshot = %+v", stats)
	}
	c.finishGeneration(active, CodeNetwork)
	if stats := c.Stats(); stats.InvalidPayloadDrops != 3 || stats.ControlLaneOverflow != 5 ||
		stats.EarlyRekeyDrops != 7 {
		t.Fatalf("retired snapshot = %+v", stats)
	}
}

func TestReceiveDropStatsAccumulateAcrossGenerations(t *testing.T) {
	c := new(Client)
	for i := uint64(1); i <= 2; i++ {
		active := &connection{
			generation: i, started: time.Now(),
			link: &dropStatsConn{drops: session.DropStats{
				InvalidPayloadDrops: i, OversizedPayloadDrops: i + 1,
				IPv6PolicyDrops: i + 2, FragmentRejectedDrops: i + 3,
				FragmentExpiredDrops: i + 4, FragmentOverflowDrops: i + 5,
				ControlLaneOverflow: i + 6, TransportShortBuffer: i + 7,
				TransportOversize: i + 8, TransportEmpty: i + 9,
				MalformedHeader: i + 10, UnexpectedDataFormat: i + 11,
			}, early: i},
		}
		c.finishGeneration(active, CodeNetwork)
	}
	stats := c.Stats()
	if stats.InvalidPayloadDrops != 3 || stats.OversizedPayloadDrops != 5 ||
		stats.IPv6PolicyDrops != 7 || stats.FragmentRejectedDrops != 9 ||
		stats.FragmentExpiredDrops != 11 || stats.FragmentOverflowDrops != 13 ||
		stats.ControlLaneOverflow != 15 || stats.TransportShortBuffer != 17 ||
		stats.TransportOversize != 19 || stats.TransportEmpty != 21 ||
		stats.MalformedHeader != 23 || stats.UnexpectedDataFormat != 25 || stats.EarlyRekeyDrops != 3 {
		t.Fatalf("aggregated receive drops = %+v", stats)
	}
}
