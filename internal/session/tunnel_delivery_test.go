package session

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"testing/synctest"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

// deliverReady is a test-only experiment. The reader owns at most eight
// authenticated queue entries until the scalar sink returns. Never wait
// for a second packet. Clear even the unwritten suffix on partial failure.
func deliverReady(ctx context.Context, s *Session, dst tunnel.PacketConn, limit int) (int, error) {
	var packets [8][]byte
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	select {
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.done:
		return 0, s.terminalError()
	case packets[0] = <-s.inbound:
	}
	n := 1
	defer func() {
		for _, p := range packets[:n] {
			clear(p)
		}
	}()
drain:
	for n < min(limit, len(packets)) {
		select {
		case packets[n] = <-s.inbound:
			n++
		default:
			break drain
		}
	}
	for i, p := range packets[:n] {
		if s.ctx.Err() != nil {
			return i, net.ErrClosed
		}
		if err := ctx.Err(); err != nil {
			return i, err
		}
		if err := dst.WritePacket(ctx, p); err != nil {
			return i, err
		}
	}
	return n, nil
}

type deliverySink struct {
	tunnel.PacketConn
	want  [][]byte
	count int
}

func (d *deliverySink) WritePacket(ctx context.Context, p []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if d.count >= len(d.want) || !bytes.Equal(p, d.want[d.count]) {
		return tunnel.ErrInvalidPacket
	}
	d.count++
	return nil
}

// BenchmarkTunnelDelivery includes peer sealing, authenticated UDP receive,
// and an ordered scalar sink. Borrowing one isolates the effect of removing
// the copy from the effect of dequeuing several packets at once.
func BenchmarkTunnelDelivery(b *testing.B) {
	const burst = 32
	for _, ready := range []int{1, burst} {
		for _, path := range []struct {
			name  string
			width int
		}{{"single", 0}, {"borrow1", 1}, {"borrow8", 8}} {
			b.Run(fmt.Sprintf("ready%d/%s", ready, path.name), func(b *testing.B) {
				s, peer := receiveFixture(b, true, burst)
				dst := &deliverySink{}
				var size int64
				sizes := [...]int{64, 256, 1400, 1400}
				for i := range burst {
					packet := make([]byte, sizes[i%len(sizes)])
					packet[0], packet[20] = 0x45, byte(i)
					binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
					dst.want = append(dst.want, packet)
					size += int64(len(packet))
				}
				ctx := b.Context()
				buf := make([]byte, s.packetMTU)
				defer clear(buf)
				width := path.width
				b.SetBytes(size)
				b.ReportAllocs()
				for b.Loop() {
					dst.count = 0
					for i, p := range dst.want {
						frame, err := peer.Seal(p)
						if err != nil {
							b.Fatal(err)
						}
						if err := s.receive(frame); err != nil {
							b.Fatal(err)
						}
						if (i+1)%ready != 0 {
							continue
						}
						for len(s.inbound) > 0 {
							if width > 0 {
								if _, err := deliverReady(ctx, s, dst, width); err != nil {
									b.Fatal(err)
								}
								continue
							}
							n, err := s.ReadPacket(ctx, buf)
							if err != nil {
								b.Fatal(err)
							}
							if err := dst.WritePacket(ctx, buf[:n]); err != nil {
								b.Fatal(err)
							}
						}
					}
					if dst.count != burst {
						b.Fatalf("delivered %d of %d", dst.count, burst)
					}
				}
			})
		}
	}
}

func TestTunnelDeliveryPartialRead(t *testing.T) {
	s, peer := receiveFixture(t, true, 8)
	p := make([]byte, 64)
	p[0], p[3] = 0x45, byte(len(p))
	dst := &deliverySink{want: [][]byte{p, p}}
	for _, plain := range [][]byte{p, p[:40], p} {
		frame, err := peer.Seal(plain)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.receive(frame); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.inbound) != 2 || s.invalidPayloadDrops.Load() != 1 {
		t.Fatal("malformed authenticated payload was not dropped exactly once")
	}
	if n, err := deliverReady(t.Context(), s, dst, 8); err != nil || n != 2 || dst.count != 2 {
		t.Fatalf("partial batch: delivered %d, %v", n, err)
	}
}

func TestTunnelDeliveryBackpressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := receiveFixture(t, true, 9)
		dst, reader := testkit.PacketPipe(1, 64)
		defer dst.Close()
		var packets [9][]byte
		for i := range packets {
			packets[i] = []byte{byte(i + 1)}
			s.inbound <- packets[i]
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			if n, err := deliverReady(ctx, s, dst, 8); n != 1 || err != context.Canceled {
				t.Errorf("delivered %d, %v", n, err)
			}
		}()
		synctest.Wait()
		cancel()
		synctest.Wait()
		if len(s.inbound) != 1 || packets[8][0] != 9 {
			t.Fatal("read beyond the batch limit")
		}
		for _, p := range packets[:8] {
			if p[0] != 0 {
				t.Fatal("retained queued plaintext")
			}
		}
		var buf [1]byte
		if n, err := reader.ReadPacket(t.Context(), buf[:]); err != nil || n != 1 || buf[0] != 1 {
			t.Fatalf("accepted prefix: %d, %v, %v", n, err, buf)
		}
	})
}

func TestTunnelDeliveryReadCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := receiveFixture(t, true, 8)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		go func() {
			if n, err := deliverReady(ctx, s, &deliverySink{}, 8); n != 0 || err != context.Canceled {
				t.Errorf("empty read: %d, %v", n, err)
			}
		}()
		synctest.Wait()
		cancel()
	})
}
