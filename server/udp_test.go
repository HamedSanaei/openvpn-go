package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

type packetConnResult struct {
	data []byte
	from net.Addr
	err  error
}

type scriptedPacketConn struct {
	mu          sync.Mutex
	reads       chan packetConnResult
	writes      chan packetConnResult
	deadline    time.Time
	closed      chan struct{}
	closeOnce   sync.Once
	writeResult *packetConnResult
}

func newScriptedPacketConn() *scriptedPacketConn {
	return &scriptedPacketConn{
		reads: make(chan packetConnResult, 4), writes: make(chan packetConnResult, 4),
		closed: make(chan struct{}),
	}
}

func (c *scriptedPacketConn) ReadFrom(dst []byte) (int, net.Addr, error) {
	select {
	case result := <-c.reads:
		if result.err != nil {
			return 0, nil, result.err
		}
		return copy(dst, result.data), result.from, nil
	case <-c.closed:
		return 0, nil, net.ErrClosed
	}
}

func (c *scriptedPacketConn) WriteTo(packet []byte, remote net.Addr) (int, error) {
	c.mu.Lock()
	result := c.writeResult
	c.mu.Unlock()
	if result != nil {
		return int(result.data[0]), result.err
	}
	select {
	case response := <-c.writes:
		return int(response.data[0]), response.err
	case <-c.closed:
		return 0, net.ErrClosed
	}
}

func (c *scriptedPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *scriptedPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194}
}

func (c *scriptedPacketConn) SetDeadline(deadline time.Time) error {
	return c.SetWriteDeadline(deadline)
}

func (c *scriptedPacketConn) SetReadDeadline(time.Time) error { return nil }

func (c *scriptedPacketConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.deadline = deadline
	c.mu.Unlock()
	return nil
}

func TestUDPDispatcherDiscardsWrapperTruncationAndReportsTerminalErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	socket := newScriptedPacketConn()
	dispatcher := newUDPDispatcher(ctx, socket, transport.DefaultPacketSize)
	dispatcher.start()
	socket.reads <- packetConnResult{err: io.ErrShortBuffer}
	terminal := errors.New("terminal socket error")
	socket.reads <- packetConnResult{err: terminal}
	select {
	case err := <-dispatcher.errs:
		if !errors.Is(err, terminal) {
			t.Fatalf("dispatcher error = %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("terminal ReadFrom error was not reported")
	}
	socket.Close()
	cancel()
	<-dispatcher.done
}

func TestUDPPeerChecksShortWriteAndReturnsWriteErrors(t *testing.T) {
	socket := newScriptedPacketConn()
	defer socket.Close()
	dispatcher := newUDPDispatcher(t.Context(), socket, transport.DefaultPacketSize)
	peer := newUDPPeer(dispatcher, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1194})
	defer peer.Close()
	socket.writeResult = &packetConnResult{data: []byte{2}, err: nil}
	if err := peer.WritePacket(t.Context(), []byte("abc")); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short WriteTo error = %v", err)
	}
	terminal := errors.New("terminal write error")
	socket.writeResult = &packetConnResult{data: []byte{0}, err: terminal}
	if err := peer.WritePacket(t.Context(), []byte("abc")); !errors.Is(err, terminal) {
		t.Fatalf("WriteTo error = %v", err)
	}
}

func TestNativeUDPOversizedDatagramsDoNotTerminateAdmissionOrSession(t *testing.T) {
	pki := testPKI(t)
	cfg := testServerConfig(t, pki)
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server, err := NewUDP(cfg, socket)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	serverDevice, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	defer serverDevice.Close()
	defer serverApp.Close()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() { _ = server.Start(ctx, serverDevice) }()
	serverAddr := socket.LocalAddr()
	attacker, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer attacker.Close()
	oversized := make([]byte, 20_000)
	if _, err := attacker.WriteTo(oversized, serverAddr); err != nil {
		t.Fatal(err)
	}

	c, err := client.New(testClientConfig(pki, "udp", uint16(serverAddr.(*net.UDPAddr).Port)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Connect(t.Context()); err != nil {
		t.Fatalf("valid candidate after oversized datagram: %v", err)
	}
	clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
	defer clientDevice.Close()
	defer clientApp.Close()
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	go func() { _ = c.Run(runCtx, clientDevice) }()

	buf := make([]byte, 2048)
	for i, payload := range []string{"before", "after"} {
		if i == 1 {
			if _, err := attacker.WriteTo(oversized, serverAddr); err != nil {
				t.Fatal(err)
			}
		}
		if err := clientApp.WritePacket(t.Context(), ipv4Packet("10.49.0.2", "10.49.0.1", []byte(payload))); err != nil {
			t.Fatal(err)
		}
		readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
		n, err := serverApp.ReadPacket(readCtx, buf)
		readCancel()
		if err != nil || string(buf[20:n]) != payload {
			t.Fatalf("valid packet %q failed after oversized datagram: %v", payload, err)
		}
	}
}
