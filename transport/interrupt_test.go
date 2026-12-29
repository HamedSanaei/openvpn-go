package transport

import (
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

type deadlineFaultConn struct {
	net.Conn
	entered chan struct{}
	closes  atomic.Int32
}

func (c *deadlineFaultConn) Read(p []byte) (int, error) {
	close(c.entered)
	return c.Conn.Read(p)
}

func (c *deadlineFaultConn) Write(p []byte) (int, error) {
	close(c.entered)
	return c.Conn.Write(p)
}

func (c *deadlineFaultConn) SetReadDeadline(when time.Time) error {
	if !when.IsZero() {
		return errors.New("deadline unavailable")
	}
	return c.Conn.SetReadDeadline(when)
}

func (c *deadlineFaultConn) SetWriteDeadline(when time.Time) error {
	if !when.IsZero() {
		return errors.New("deadline unavailable")
	}
	return c.Conn.SetWriteDeadline(when)
}

func (c *deadlineFaultConn) Close() error {
	c.closes.Add(1)
	return c.Conn.Close()
}

func TestDeadlineFallbackPreservesInitiatingContext(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		for _, op := range []string{"read", "write"} {
			for _, trigger := range []string{"cancel", "deadline", "peer-close"} {
				t.Run(network+"/"+op+"/"+trigger, func(t *testing.T) {
					synctest.Test(t, func(t *testing.T) {
						raw, peer := net.Pipe()
						defer peer.Close()
						wire := &deadlineFaultConn{Conn: raw, entered: make(chan struct{})}
						s := newSocket(wire, 64)
						var conn PacketConn = &tcpConn{socket: s}
						if network == "udp" {
							conn = &udpConn{socket: s}
						}
						defer conn.Close()
						ctx, cancel := context.WithCancel(t.Context())
						defer cancel()
						var want error = context.Canceled
						if trigger == "deadline" {
							var stop context.CancelFunc
							ctx, stop = context.WithTimeout(ctx, time.Second)
							defer stop()
							want = context.DeadlineExceeded
						}
						result := make(chan error, 1)
						go func() {
							if op == "write" {
								result <- conn.WritePacket(ctx, []byte{42})
							} else {
								_, err := conn.ReadPacket(ctx, make([]byte, 64))
								result <- err
							}
						}()
						<-wire.entered
						switch trigger {
						case "cancel":
							cancel()
						case "peer-close":
							peer.Close()
							want = io.EOF
							if op == "write" {
								want = io.ErrClosedPipe
							}
						}
						if err := <-result; !errors.Is(err, want) {
							t.Fatalf("operation lost its initiating cause: %v", err)
						}
						if trigger != "peer-close" {
							if err := conn.WritePacket(t.Context(), []byte{1}); !errors.Is(err, net.ErrClosed) || wire.closes.Load() != 1 {
								t.Fatalf("forced socket closure was reusable: %v", err)
							}
						}
					})
				})
			}
		}
	}
}

func TestSocketInterruptWatchReuseAndLifecycle(t *testing.T) {
	t.Run("idle_cancel_and_context_switch", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			raw, peer := net.Pipe()
			defer peer.Close()
			conn := &udpConn{socket: newSocket(raw, 64)}
			defer conn.Close()

			// Complete one write under ctx1, then cancel ctx1 while idle.
			ctx1, cancel1 := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() {
				var buf [64]byte
				_, err := peer.Read(buf[:])
				done <- err
			}()
			if err := conn.WritePacket(ctx1, []byte("one")); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			cancel1()
			synctest.Wait()

			// A subsequent write under a fresh ctx2 must succeed cleanly and
			// must not be interrupted by ctx1's prior cancellation.
			ctx2, cancel2 := context.WithCancel(t.Context())
			defer cancel2()
			go func() {
				var buf [64]byte
				_, err := peer.Read(buf[:])
				done <- err
			}()
			if err := conn.WritePacket(ctx2, []byte("two")); err != nil {
				t.Fatalf("write after idle cancel failed: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}

			// Switch to ctx3 while ctx2 is still live; canceling ctx2 afterward
			// must not interrupt an active operation under ctx3.
			ctx3, cancel3 := context.WithCancel(t.Context())
			defer cancel3()
			blocked := make(chan error, 1)
			go func() {
				blocked <- conn.WritePacket(ctx3, []byte("three"))
			}()
			synctest.Wait()
			cancel2()
			synctest.Wait()
			select {
			case err := <-blocked:
				t.Fatalf("previous context canceled active ctx3 write: %v", err)
			default:
			}
			cancel3()
			if err := <-blocked; !errors.Is(err, context.Canceled) {
				t.Fatalf("ctx3 cancel = %v, want context.Canceled", err)
			}
		})
	})

	t.Run("steady_state_zero_alloc_read_write", func(t *testing.T) {
		for _, network := range []string{"udp4", "tcp4"} {
			t.Run(network, func(t *testing.T) {
				var addr string
				if network == "udp4" {
					u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
					if err != nil {
						t.Fatal(err)
					}
					defer u.Close()
					addr = u.LocalAddr().String()
					go func() {
						var buf [256]byte
						for {
							n, from, err := u.ReadFromUDPAddrPort(buf[:])
							if err != nil {
								return
							}
							if _, err := u.WriteToUDPAddrPort(buf[:n], from); err != nil {
								return
							}
						}
					}()
				} else {
					l, err := net.Listen("tcp4", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					defer l.Close()
					addr = l.Addr().String()
					go func() {
						if c, err := l.Accept(); err == nil {
							defer c.Close()
							_, _ = io.Copy(c, c)
						}
					}()
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				c, err := (SocketDialer{MaxPacketSize: 256}).DialPacket(ctx, network, addr)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				payload := []byte("0123456789abcdef")
				dst := make([]byte, 256)
				// Warm initial buffers and watcher registration.
				if err := c.WritePacket(ctx, payload); err != nil {
					t.Fatal(err)
				}
				if n, err := c.ReadPacket(ctx, dst); err != nil || n != len(payload) {
					t.Fatalf("warmup read = (%d, %v)", n, err)
				}
				allocs := testing.AllocsPerRun(50, func() {
					if err := c.WritePacket(ctx, payload); err != nil {
						t.Fatal(err)
					}
					if n, err := c.ReadPacket(ctx, dst); err != nil || n != len(payload) {
						t.Fatalf("echo read = (%d, %v)", n, err)
					}
				})
				if allocs != 0 {
					t.Fatalf("%s cancellable steady-state round trip allocated %.2f times/op, want 0", network, allocs)
				}
			})
		}
	})
}
