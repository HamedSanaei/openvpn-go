package control

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
)

type dropTestRead struct {
	data []byte
	err  error
}

type dropTestConn struct {
	reads  chan dropTestRead
	closed chan struct{}
	once   sync.Once
}

func newDropTestConn() *dropTestConn {
	return &dropTestConn{reads: make(chan dropTestRead, 16), closed: make(chan struct{})}
}

func (c *dropTestConn) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	select {
	case read := <-c.reads:
		if read.err != nil {
			return 0, read.err
		}
		return copy(dst, read.data), nil
	case <-c.closed:
		return 0, net.ErrClosed
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (c *dropTestConn) WritePacket(context.Context, []byte) error { return nil }

func (c *dropTestConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

func waitDropCount(t *testing.T, mux *Mux, get func(DropStats) uint64, want uint64) {
	t.Helper()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if get(mux.DropStats()) == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("drop counters did not reach %d: %+v", want, mux.DropStats())
}

func TestMuxDropReasonsAndRecovery(t *testing.T) {
	raw := newDropTestConn()
	mux, err := NewMux(raw, Protection{}, 512, true, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	raw.reads <- dropTestRead{err: io.ErrShortBuffer}
	raw.reads <- dropTestRead{err: transport.ErrPacketTooLarge}
	raw.reads <- dropTestRead{err: transport.ErrEmptyPacket}
	raw.reads <- dropTestRead{data: []byte{0}}
	raw.reads <- dropTestRead{data: []byte{byte(wire.DataV1) << 3}}
	waitDropCount(t, mux, func(stats DropStats) uint64 {
		return stats.TransportShortBuffer + stats.TransportOversize + stats.TransportEmpty +
			stats.MalformedHeader + stats.UnexpectedDataFormat
	}, 5)
	stats := mux.DropStats()
	if stats.TransportShortBuffer != 1 || stats.TransportOversize != 1 || stats.TransportEmpty != 1 ||
		stats.MalformedHeader != 1 || stats.UnexpectedDataFormat != 1 {
		t.Fatalf("drop reasons = %+v", stats)
	}

	valid := []byte{byte(wire.DataV2) << 3, 0, 0, 0, 1, 2, 3, 4}
	raw.reads <- dropTestRead{data: valid}
	select {
	case got := <-mux.Data():
		if !bytes.Equal(got, valid) {
			t.Fatalf("valid data changed: %x", got)
		}
	case <-time.After(time.Second):
		t.Fatal("mux did not recover for valid data")
	}
	before := mux.DropStats()
	raw.reads <- dropTestRead{data: valid}
	select {
	case <-mux.Data():
	case <-time.After(time.Second):
		t.Fatal("mux did not recover for a second valid data packet")
	}
	if mux.DropStats() != before {
		t.Fatal("normal data changed rejection counters")
	}
}

func BenchmarkControlLaneOverflowCounter(b *testing.B) {
	mux := &Mux{udp: true, ctx: context.Background()}
	lane := &lane{mux: mux, input: make(chan []byte, 1), closed: make(chan struct{})}
	lane.deliver([]byte{1})
	b.ReportAllocs()
	for b.Loop() {
		lane.deliver([]byte{2})
	}
}

func TestMuxTCPTerminalErrorBehaviorUnchanged(t *testing.T) {
	raw := newDropTestConn()
	mux, err := NewMux(raw, Protection{}, 512, false, 1)
	if err != nil {
		t.Fatal(err)
	}
	raw.reads <- dropTestRead{err: errors.New("terminal transport error")}
	select {
	case <-mux.Done():
	case <-time.After(time.Second):
		t.Fatal("TCP terminal transport error did not stop the mux")
	}
	if mux.DropStats() != (DropStats{}) {
		t.Fatalf("TCP terminal error was counted as a UDP discard: %+v", mux.DropStats())
	}
	mux.Close()
}

func TestControlLaneOverflowCounter(t *testing.T) {
	mux := &Mux{udp: true, ctx: context.Background()}
	lane := &lane{mux: mux, input: make(chan []byte, 1), closed: make(chan struct{})}
	lane.deliver([]byte{1})
	lane.deliver([]byte{2})
	if got := mux.DropStats().ControlLaneOverflow; got != 1 {
		t.Fatalf("control lane overflow = %d, want 1", got)
	}
	<-lane.input
	lane.deliver([]byte{3})
	if len(lane.input) != 1 || mux.DropStats().ControlLaneOverflow != 1 {
		t.Fatal("control lane did not recover after overflow")
	}
}
