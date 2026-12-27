package transport

import (
	"errors"
	"io"
	"net"
	"testing"
	"testing/synctest"
)

type interruptedFrameConn struct {
	net.Conn
	n      int
	err    error
	writes int
}

func (c *interruptedFrameConn) Write([]byte) (int, error) {
	c.writes++
	if c.writes > 1 {
		return 0, io.ErrClosedPipe
	}
	return c.n, c.err
}

func TestTCPInterruptedFrameWrite(t *testing.T) {
	for _, tc := range []struct {
		name      string
		n         int
		err, want error
	}{
		{"prefix", 1, io.ErrClosedPipe, io.ErrClosedPipe},
		{"payload", 3, io.ErrClosedPipe, io.ErrClosedPipe},
		{"no progress", 0, nil, io.ErrShortWrite},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := newPipe(t)
			broken := &interruptedFrameConn{Conn: raw, n: tc.n, err: tc.err}
			conn, err := NewStreamPacketConn(broken, 8)
			if err != nil {
				t.Fatal(err)
			}
			if err := conn.WritePacket(t.Context(), []byte{1, 2}); !errors.Is(err, tc.want) {
				t.Fatalf("interrupted write = %v, want %v", err, tc.want)
			}
			if err := conn.WritePacket(t.Context(), []byte{3}); !errors.Is(err, net.ErrClosed) || broken.writes != 1 {
				t.Fatalf("stream reused after interrupted write: err=%v writes=%d", err, broken.writes)
			}
		})
	}
}

func TestTCPTruncatedDiscard(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		raw, peer := newPipe(t)
		conn, err := NewStreamPacketConn(raw, 8)
		if err != nil {
			t.Fatal(err)
		}
		// A short destination normally drains the rest of the frame. A
		// truncated drain cannot leave the stream aligned for another read.
		go func() {
			defer peer.Close()
			for _, part := range [][]byte{{0}, {4, 1}, {2}} {
				if _, err := peer.Write(part); err != nil {
					t.Error(err)
					return
				}
			}
		}()
		if n, err := conn.ReadPacket(t.Context(), make([]byte, 1)); n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("truncated drain = %d, %v", n, err)
		}
		if _, err := conn.ReadPacket(t.Context(), nil); !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read after truncation = %v", err)
		}
	})
}
