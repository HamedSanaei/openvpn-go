package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
)

type tcpConn struct {
	*socket
	frame  []byte
	header [2]byte // Owned by socket.read gate.
}

// NewStreamPacketConn wraps an accepted TCP connection with the same
// length-framed packet adapter used for outbound connections. Successful
// construction transfers ownership of conn to the returned PacketConn.
func NewStreamPacketConn(conn net.Conn, limit int) (PacketConn, error) {
	if conn == nil {
		return nil, ErrInvalidConnection
	}
	if value := reflect.ValueOf(conn); value.Kind() == reflect.Pointer && value.IsNil() {
		return nil, ErrInvalidConnection
	}
	if limit < 0 || limit > MaxPacketSize {
		return nil, ErrInvalidPacketLimit
	}
	if limit == 0 {
		limit = DefaultPacketSize
	}
	return &tcpConn{socket: newSocket(conn, limit)}, nil
}

func (c *tcpConn) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	op, err := c.start(ctx, &c.read)
	if err != nil {
		return 0, err
	}
	defer op.finish()

	n, err := io.ReadFull(c.conn, c.header[:])
	if err != nil {
		err = op.ioError(ctx, err)
		if n > 0 || !isContextError(err) {
			c.Close()
		}
		return 0, err
	}

	length := int(binary.BigEndian.Uint16(c.header[:]))
	if err := c.checkSize(length); err != nil {
		c.Close()
		return 0, err
	}
	if length > len(dst) {
		if _, err := io.CopyN(io.Discard, c.conn, int64(length)); err != nil {
			err = op.ioError(ctx, truncatedFrame(err))
			c.Close()
			return 0, err
		}
		return 0, io.ErrShortBuffer
	}
	if _, err := io.ReadFull(c.conn, dst[:length]); err != nil {
		err = op.ioError(ctx, truncatedFrame(err))
		c.Close()
		return 0, err
	}
	return length, nil
}

func (c *tcpConn) WritePacket(ctx context.Context, packet []byte) error {
	if err := c.checkSize(len(packet)); err != nil {
		return err
	}
	op, err := c.start(ctx, &c.write)
	if err != nil {
		return err
	}
	defer op.finish()

	if c.frame == nil {
		c.frame = make([]byte, 2+c.limit)
	}
	binary.BigEndian.PutUint16(c.frame, uint16(len(packet)))
	copy(c.frame[2:], packet)
	frame := c.frame[:2+len(packet)]

	sent := 0
	for sent < len(frame) {
		n, err := c.conn.Write(frame[sent:])
		sent += n
		if err != nil {
			err = op.ioError(ctx, err)
			if sent > 0 || !isContextError(err) {
				c.Close()
			}
			return err
		}
		if n == 0 {
			c.Close()
			return io.ErrShortWrite
		}
	}
	return nil
}

func isContextError(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func truncatedFrame(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
