//go:build linux

package tun

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
	"golang.org/x/sys/unix"
)

const pollInterval = 50 * time.Millisecond

// Device is an exclusively owned, nonpersistent Layer 3 Linux TUN adapter.
// It implements tunnel.PacketConn. A zero Device is not usable; obtain one
// through Open. The caller owns the device and must Close it after
// Server.Start returns and all borrowed operations have finished.
type Device struct {
	fd     int
	name   string
	mtu    int
	buffer []byte
	life   context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	cond      *sync.Cond
	closing   bool
	ops       int
	closeOnce sync.Once
	closeErr  error
}

var _ tunnel.PacketConn = (*Device)(nil)

// Open creates a fresh exclusive Layer 3 TUN interface. It never attaches to
// an existing interface and never makes the interface persistent. The caller
// provisions addresses, MTU, link state, routes, DNS, forwarding and cleanup
// of any separately created host resources.
func Open(cfg Config) (*Device, error) {
	cfg, err := cfg.normalize()
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	req, err := unix.NewIfreq(cfg.Name)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: %v", ErrConfig, err)
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, req); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("create tun %q: %w", cfg.Name, err)
	}
	actual := req.Name()
	if actual != cfg.Name {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("%w: kernel created interface name %q for requested %q", ErrConfig, actual, cfg.Name)
	}
	life, cancel := context.WithCancel(context.Background())
	d := &Device{
		fd: fd, name: actual, mtu: cfg.MTU, buffer: make([]byte, transport.MaxPacketSize+1),
		life: life, cancel: cancel,
	}
	d.cond = sync.NewCond(&d.mu)
	return d, nil
}

// Name reports the created interface name.
func (d *Device) Name() string { return d.name }

func (d *Device) begin(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing || d.fd < 0 {
		return net.ErrClosed
	}
	d.ops++
	return nil
}

func (d *Device) end() {
	d.mu.Lock()
	d.ops--
	if d.closing && d.ops == 0 {
		d.cond.Broadcast()
	}
	d.mu.Unlock()
}

func (d *Device) ready(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-d.life.Done():
		return net.ErrClosed
	default:
		return nil
	}
}

func (d *Device) wait(ctx context.Context, events int16) error {
	for {
		if err := d.ready(ctx); err != nil {
			return err
		}
		timeout := pollInterval
		if deadline, ok := ctx.Deadline(); ok {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return context.DeadlineExceeded
			}
			if remaining < timeout {
				timeout = remaining
			}
		}
		ms := int(timeout / time.Millisecond)
		if ms < 1 {
			ms = 1
		}
		fds := []unix.PollFd{{Fd: int32(d.fd), Events: events}}
		n, err := unix.Poll(fds, ms)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		if n == 0 {
			continue
		}
		if revents := fds[0].Revents; revents&unix.POLLNVAL != 0 {
			return unix.EBADF
		}
		return nil
	}
}

// ReadPacket reads one complete Layer 3 packet. A packet larger than dst or
// the configured MTU is consumed and discarded, returning io.ErrShortBuffer;
// the next valid packet can be read normally.
func (d *Device) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if err := d.begin(ctx); err != nil {
		return 0, err
	}
	defer d.end()
	for {
		if err := d.ready(ctx); err != nil {
			return 0, err
		}
		n, err := unix.Read(d.fd, d.buffer)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				if err := d.wait(ctx, unix.POLLIN); err != nil {
					return 0, err
				}
				continue
			}
			return 0, err
		}
		if n == 0 {
			return 0, io.ErrNoProgress
		}
		if n > d.mtu || n > len(dst) {
			clear(d.buffer[:n])
			return 0, io.ErrShortBuffer
		}
		copy(dst, d.buffer[:n])
		clear(d.buffer[:n])
		return n, nil
	}
}

// WritePacket writes one complete Layer 3 packet. Empty, malformed and
// oversized packets are rejected before any device I/O. A short successful
// write is reported as io.ErrShortWrite and the remainder is never written.
func (d *Device) WritePacket(ctx context.Context, packet []byte) error {
	if err := d.begin(ctx); err != nil {
		return err
	}
	defer d.end()
	if len(packet) == 0 {
		return tunnel.ErrInvalidPacket
	}
	if len(packet) > d.mtu {
		return tunnel.ErrMTUExceeded
	}
	if !validIPPacket(packet) {
		return tunnel.ErrInvalidPacket
	}
	for {
		if err := d.ready(ctx); err != nil {
			return err
		}
		n, err := unix.Write(d.fd, packet)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				if err := d.wait(ctx, unix.POLLOUT); err != nil {
					return err
				}
				continue
			}
			return err
		}
		return packetWriteResult(n, len(packet), nil)
	}
}

func packetWriteResult(n, want int, err error) error {
	if err != nil {
		return err
	}
	if n != want {
		return io.ErrShortWrite
	}
	return nil
}

// Close stops new operations, cancels device lifetime, waits for active
// operations and closes the owned descriptor once. Repeated and concurrent
// calls are safe.
func (d *Device) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closing = true
		d.cancel()
		for d.ops > 0 {
			d.cond.Wait()
		}
		fd := d.fd
		d.fd = -1
		d.mu.Unlock()
		if fd >= 0 {
			d.closeErr = unix.Close(fd)
		}
	})
	return d.closeErr
}
