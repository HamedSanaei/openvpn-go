//go:build linux

package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
	"golang.org/x/sys/unix"
)

func newSocketPairDevice(t *testing.T, mtu int) (*Device, int) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	life, cancel := context.WithCancel(context.Background())
	d := &Device{
		fd: pair[0], name: "test0", mtu: mtu,
		buffer: make([]byte, transport.MaxPacketSize+1),
		life:   life, cancel: cancel,
	}
	d.cond = sync.NewCond(&d.mu)
	t.Cleanup(func() {
		_ = d.Close()
		_ = unix.Close(pair[1])
	})
	return d, pair[1]
}

func validIPv4(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], uint16(size))
	return p
}

func validIPv6(size int) []byte {
	p := make([]byte, size)
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(size-40))
	return p
}

func pollFD(t *testing.T, fd int, events int16) {
	t.Helper()
	fds := []unix.PollFd{{Fd: int32(fd), Events: events}}
	n, err := unix.Poll(fds, 1000)
	if err != nil || n == 0 {
		t.Fatalf("poll fd %d: n=%d err=%v", fd, n, err)
	}
}

func readPeer(t *testing.T, fd int, dst []byte) int {
	t.Helper()
	pollFD(t, fd, unix.POLLIN)
	n, err := unix.Read(fd, dst)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func writePeer(t *testing.T, fd int, packet []byte) {
	t.Helper()
	if n, err := unix.Write(fd, packet); err != nil || n != len(packet) {
		t.Fatalf("peer write = %d, %v", n, err)
	}
}

func TestPacketBoundariesAndNoRetention(t *testing.T) {
	d, peer := newSocketPairDevice(t, 100)
	for _, packet := range [][]byte{validIPv4(64), validIPv6(80)} {
		if err := d.WritePacket(t.Context(), packet); err != nil {
			t.Fatalf("write %d-byte packet: %v", len(packet), err)
		}
		buf := make([]byte, transport.MaxPacketSize)
		n := readPeer(t, peer, buf)
		if n != len(packet) || string(buf[:n]) != string(packet) {
			t.Fatalf("written packet = %d bytes, want %d", n, len(packet))
		}
	}
	for _, tc := range []struct {
		name string
		data []byte
		err  error
	}{
		{"empty", nil, tunnel.ErrInvalidPacket},
		{"oversized", validIPv4(101), tunnel.ErrMTUExceeded},
		{"malformed_version", append([]byte{0x70}, make([]byte, 19)...), tunnel.ErrInvalidPacket},
		{"truncated_ipv4", validIPv4(64)[:19], tunnel.ErrInvalidPacket},
		{"short_ipv4_ihl", func() []byte {
			p := validIPv4(64)
			p[0] = 0x44
			return p
		}(), tunnel.ErrInvalidPacket},
		{"ipv4_ihl_past_total_length", func() []byte {
			p := validIPv4(20)
			p[0] = 0x4f
			return p
		}(), tunnel.ErrInvalidPacket},
		{"wrong_ipv4_length", func() []byte {
			p := validIPv4(64)
			binary.BigEndian.PutUint16(p[2:4], 65)
			return p
		}(), tunnel.ErrInvalidPacket},
		{"wrong_ipv6_length", func() []byte {
			p := validIPv6(60)
			binary.BigEndian.PutUint16(p[4:6], 1)
			return p
		}(), tunnel.ErrInvalidPacket},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := d.WritePacket(t.Context(), tc.data); !errors.Is(err, tc.err) {
				t.Fatalf("WritePacket error = %v, want %v", err, tc.err)
			}
		})
	}

	readPacket := func(packet []byte) error {
		buf := make([]byte, len(packet))
		n, err := d.ReadPacket(t.Context(), buf)
		if err == nil && (n != len(packet) || string(buf[:n]) != string(packet)) {
			t.Fatalf("read packet = %d bytes, want %d", n, len(packet))
		}
		return err
	}
	for _, packet := range [][]byte{validIPv4(64), validIPv6(80)} {
		writePeer(t, peer, packet)
		if err := readPacket(packet); err != nil {
			t.Fatalf("read valid packet: %v", err)
		}
	}

	// Short caller buffer discards one whole packet; the next packet reads.
	short := validIPv4(64)
	writePeer(t, peer, short)
	dst := make([]byte, 20)
	if _, err := d.ReadPacket(t.Context(), dst); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("short destination error = %v, want io.ErrShortBuffer", err)
	}
	next := validIPv4(32)
	writePeer(t, peer, next)
	if err := readPacket(next); err != nil {
		t.Fatalf("packet after short-buffer discard: %v", err)
	}

	// A packet above the adapter MTU is discarded as short-buffer on read.
	writePeer(t, peer, validIPv4(101))
	if _, err := d.ReadPacket(t.Context(), make([]byte, 200)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("oversized inbound packet error = %v, want io.ErrShortBuffer", err)
	}
	writePeer(t, peer, next)
	if err := readPacket(next); err != nil {
		t.Fatalf("packet after oversized discard: %v", err)
	}

	// Caller-owned slice is copied before return; packet bytes are not retained.
	packet := validIPv4(48)
	if err := d.WritePacket(t.Context(), packet); err != nil {
		t.Fatal(err)
	}
	clear(packet)
	buf := make([]byte, 64)
	n := readPeer(t, peer, buf)
	if !data.IsIP(buf[:n]) || buf[0] != 0x45 {
		t.Fatalf("written packet retained caller slice: %x", buf[:n])
	}
	dst = make([]byte, 48)
	writePeer(t, peer, validIPv4(48))
	if _, err := d.ReadPacket(t.Context(), dst); err != nil {
		t.Fatal(err)
	}
	for _, b := range d.buffer[:48] {
		if b != 0 {
			t.Fatal("internal read buffer retained packet bytes after copy")
		}
	}
}

func TestPacketWriteResultShortWrite(t *testing.T) {
	if err := packetWriteResult(3, 5, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write result = %v, want io.ErrShortWrite", err)
	}
	if err := packetWriteResult(5, 5, nil); err != nil {
		t.Fatalf("complete write result = %v", err)
	}
	terminal := errors.New("terminal")
	if err := packetWriteResult(5, 5, terminal); !errors.Is(err, terminal) {
		t.Fatalf("write error result = %v, want terminal", err)
	}
}

func TestPacketContextCancellationAndClose(t *testing.T) {
	d, peer := newSocketPairDevice(t, 1500)
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := d.ReadPacket(canceled, make([]byte, 64)); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled read = %v", err)
	}
	short, stop := context.WithTimeout(t.Context(), 60*time.Millisecond)
	defer stop()
	start := time.Now()
	if _, err := d.ReadPacket(short, make([]byte, 64)); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("deadline read = %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("deadline read took %s", elapsed)
	}

	// Close while a blocked read is active returns promptly and unblocks it.
	readDone := make(chan error, 1)
	go func() {
		_, err := d.ReadPacket(context.Background(), make([]byte, 64))
		readDone <- err
	}()
	deadline := time.Now().Add(time.Second)
	for {
		d.mu.Lock()
		active := d.ops
		d.mu.Unlock()
		if active == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("read operation did not register")
		}
		time.Sleep(time.Millisecond)
	}
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-readDone:
		if !errors.Is(err, net.ErrClosed) {
			t.Fatalf("read unblocked by Close = %v, want net.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked read did not return promptly on Close")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("repeated Close: %v", err)
	}
	if _, err := d.ReadPacket(t.Context(), make([]byte, 64)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after Close = %v", err)
	}
	if err := d.WritePacket(t.Context(), validIPv4(20)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("write after Close = %v", err)
	}
	_ = peer
}

func TestConcurrentCloseAndPacketOperations(t *testing.T) {
	d, peer := newSocketPairDevice(t, 1500)
	var ops sync.WaitGroup
	ops.Add(2)
	pkt := validIPv4(64)
	go func() {
		defer ops.Done()
		for {
			if err := d.WritePacket(context.Background(), pkt); err != nil {
				return
			}
		}
	}()
	go func() {
		defer ops.Done()
		for {
			if _, err := d.ReadPacket(context.Background(), make([]byte, 64)); err != nil {
				return
			}
		}
	}()
	var closes sync.WaitGroup
	for range 8 {
		closes.Add(1)
		go func() {
			defer closes.Done()
			_ = d.Close()
		}()
	}
	closesDone := make(chan struct{})
	go func() { closes.Wait(); close(closesDone) }()
	select {
	case <-closesDone:
	case <-time.After(2 * time.Second):
		t.Fatal("concurrent Close calls did not return promptly")
	}
	done := make(chan struct{})
	go func() { ops.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("packet operations did not exit after concurrent Close")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("final Close: %v", err)
	}
	if _, err := d.ReadPacket(t.Context(), make([]byte, 64)); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after concurrent Close = %v", err)
	}
	_ = peer
}

func TestLinuxTUNPacketConn(t *testing.T) {
	if os.Getenv("OPENVPN_TUN_TEST") != "1" {
		t.Skip("set OPENVPN_TUN_TEST=1 in a privileged Linux namespace to run real TUN tests")
	}
	name := fmt.Sprintf("ovt%d", os.Getpid())
	if len(name) > 15 {
		name = name[:15]
	}
	d, err := Open(Config{Name: name, MTU: 1500})
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) || errors.Is(err, unix.ENOENT) {
			t.Skipf("Linux TUN privilege or device unavailable: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if duplicate, err := Open(Config{Name: name, MTU: 1500}); err == nil {
		_ = duplicate.Close()
		t.Fatal("opened an already owned TUN interface")
	}
	loBefore, err := net.InterfaceByName("lo")
	if err != nil {
		_ = d.Close()
		t.Fatalf("sentinel loopback unavailable: %v", err)
	}
	if _, err := net.InterfaceByName(name); err != nil {
		_ = d.Close()
		t.Fatalf("created TUN interface not visible: %v", err)
	}
	if d.Name() != name {
		t.Fatalf("name = %q, want %q", d.Name(), name)
	}
	runIP := func(args ...string) {
		t.Helper()
		if output, err := exec.CommandContext(t.Context(), "ip", args...).CombinedOutput(); err != nil {
			_ = d.Close()
			t.Fatalf("ip %v: %v: %s", args, err, output)
		}
	}
	runIP("link", "set", "dev", name, "mtu", "1500", "up")
	runIP("addr", "add", "10.49.0.1/24", "dev", name)
	runIP("-6", "addr", "add", "fd49::1/64", "dev", name, "nodad")
	runIP("route", "add", "10.77.0.0/24", "dev", name)
	runIP("-6", "route", "add", "fd77::/64", "dev", name)
	if err := d.WritePacket(t.Context(), validIPv4(64)); err != nil {
		_ = d.Close()
		t.Fatalf("TUN IPv4 write: %v", err)
	}
	if err := d.WritePacket(t.Context(), validIPv6(80)); err != nil {
		_ = d.Close()
		t.Fatalf("TUN IPv6 write: %v", err)
	}
	udp4, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(10, 49, 0, 1), Port: 0})
	if err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	defer udp4.Close()
	if _, err := udp4.WriteToUDP([]byte("read4"), &net.UDPAddr{IP: net.IPv4(10, 77, 0, 1), Port: 9}); err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	buf := make([]byte, 2048)
	readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
	for {
		n, err := d.ReadPacket(readCtx, buf)
		if err != nil {
			readCancel()
			_ = d.Close()
			t.Fatalf("TUN IPv4 read: %v", err)
		}
		if n >= 28 && buf[0]>>4 == 4 && buf[9] == 17 && bytes.Equal(buf[28:n], []byte("read4")) {
			break
		}
	}
	readCancel()
	udp6, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.ParseIP("fd49::1"), Port: 0})
	if err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	defer udp6.Close()
	if _, err := udp6.WriteToUDP([]byte("read6"), &net.UDPAddr{IP: net.ParseIP("fd77::1"), Port: 9}); err != nil {
		_ = d.Close()
		t.Fatal(err)
	}
	readCtx, readCancel = context.WithTimeout(t.Context(), 2*time.Second)
	for {
		n, err := d.ReadPacket(readCtx, buf)
		if err != nil {
			readCancel()
			_ = d.Close()
			t.Fatalf("TUN IPv6 read: %v", err)
		}
		if n >= 48 && buf[0]>>4 == 6 && bytes.Equal(buf[48:n], []byte("read6")) {
			break
		}
	}
	readCancel()
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := net.InterfaceByName(name); err != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("TUN interface %q persisted after Close", name)
		}
		time.Sleep(10 * time.Millisecond)
	}
	loAfter, err := net.InterfaceByName("lo")
	if err != nil || loAfter.Index != loBefore.Index {
		t.Fatalf("unrelated loopback interface changed: before=%+v after=%+v err=%v", loBefore, loAfter, err)
	}
}
