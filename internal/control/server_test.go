package control

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func plainPacket(t *testing.T, packet wire.ControlPacket) []byte {
	t.Helper()
	prefix, err := packet.AppendPrefix(nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := packet.AppendBody(nil)
	if err != nil {
		t.Fatal(err)
	}
	return append(prefix, body...)
}

func readControl(t *testing.T, ctx context.Context, conn transport.PacketConn) wire.ControlPacket {
	t.Helper()
	buffer := make([]byte, 4096)
	n, err := conn.ReadPacket(ctx, buffer)
	if err != nil {
		t.Fatal(err)
	}
	header, err := wire.ParseHeader(buffer[:n])
	if err != nil {
		t.Fatal(err)
	}
	packet, err := wire.ParseControl(buffer[:wire.PrefixSize], buffer[wire.PrefixSize:n])
	if err != nil {
		t.Fatal(err)
	}
	packet.Header = header
	return packet
}

func TestServerMuxRejectsWrongInitialResetsThenBindsDuplicate(t *testing.T) {
	local, remote := testkit.PacketPipe(16, transport.DefaultPacketSize)
	defer local.Close()
	defer remote.Close()
	mux, err := NewServerMux(local, 4096, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	clientID, serverID := wire.SessionID{1}, wire.SessionID{3}
	invalid := [][]byte{
		plainPacket(t, wire.ControlPacket{Header: wire.Header{Opcode: wire.ServerReset}, Sender: clientID, ID: 0}),
		plainPacket(t, wire.ControlPacket{Header: wire.Header{Opcode: wire.ClientReset}, Sender: wire.SessionID{}, ID: 0}),
		plainPacket(t, wire.ControlPacket{Header: wire.Header{Opcode: wire.ClientReset}, Sender: clientID, ID: 1}),
		plainPacket(t, wire.ControlPacket{Header: wire.Header{Opcode: wire.ClientReset}, Sender: clientID, ID: 0, ACKCount: 1, ACKs: [wire.MaxACKs]uint32{0}, ACKTarget: clientID}),
		plainPacket(t, wire.ControlPacket{Header: wire.Header{Opcode: wire.ClientReset, KeyID: 1}, Sender: clientID, ID: 0}),
		plainPacket(t, wire.ControlPacket{Header: wire.Header{Opcode: wire.ClientReset}, Sender: clientID, ID: 0, Payload: []byte{1}}),
		{byte(wire.ClientReset) << 3, 1, 2},
	}
	for _, packet := range invalid {
		if err := remote.WritePacket(t.Context(), packet); err != nil {
			t.Fatal(err)
		}
	}
	if stream, err := mux.AcceptInitial(ctx); !errors.Is(err, context.DeadlineExceeded) || stream != nil {
		t.Fatalf("invalid resets created a candidate: %v", err)
	}

	reset := plainPacket(t, wire.ControlPacket{Header: wire.Header{Opcode: wire.ClientReset}, Sender: clientID, ID: 0})
	if err := remote.WritePacket(t.Context(), reset); err != nil {
		t.Fatal(err)
	}
	stream, err := mux.AcceptInitial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	readCtx, readCancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer readCancel()
	response := readControl(t, readCtx, remote)
	if response.Opcode != wire.ServerReset || response.ID != 0 || response.Sender == (wire.SessionID{}) ||
		response.Sender == clientID || response.ACKCount != 1 || response.ACKs[0] != 0 ||
		response.ACKTarget != clientID || len(response.Payload) != 0 {
		t.Fatalf("server reset = %+v", response)
	}
	serverID = response.Sender

	// A retransmitted initial reset reuses the same server session binding.
	if err := remote.WritePacket(t.Context(), reset); err != nil {
		t.Fatal(err)
	}
	duplicate := readControl(t, readCtx, remote)
	if duplicate.Opcode != wire.ServerReset || duplicate.Sender != serverID || duplicate.ID != 0 ||
		duplicate.ACKCount != 1 || duplicate.ACKs[0] != 0 || duplicate.ACKTarget != clientID {
		t.Fatalf("duplicate reset response = %+v", duplicate)
	}

	// ACK the server reset, then deliver ordered control reliably once.
	if err := remote.WritePacket(t.Context(), plainPacket(t, wire.ControlPacket{
		Header: wire.Header{Opcode: wire.ACK}, Sender: clientID, ID: 0,
		ACKCount: 1, ACKs: [wire.MaxACKs]uint32{0}, ACKTarget: serverID,
	})); err != nil {
		t.Fatal(err)
	}
	if err := remote.WritePacket(t.Context(), plainPacket(t, wire.ControlPacket{
		Header: wire.Header{Opcode: wire.Control}, Sender: clientID, ID: 1,
		ACKCount: 1, ACKs: [wire.MaxACKs]uint32{0}, ACKTarget: serverID, Payload: []byte("hello"),
	})); err != nil {
		t.Fatal(err)
	}
	if err := stream.Conn().SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(stream.Conn(), got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello" {
		t.Fatalf("stream bytes = %q", got)
	}
}

func readControlContainingACK(t *testing.T, ctx context.Context, conn transport.PacketConn, id uint32) {
	t.Helper()
	for {
		packet := readControl(t, ctx, conn)
		if packet.Opcode != wire.ACK {
			continue
		}
		for _, ack := range packet.ACKs[:packet.ACKCount] {
			if ack == id {
				return
			}
		}
	}
}

func TestServerUDPReacksDeliveredControlAndPreservesOrder(t *testing.T) {
	local, remote := testkit.PacketPipe(32, transport.DefaultPacketSize)
	defer local.Close()
	defer remote.Close()
	mux, err := NewServerMux(local, 4096, true, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	clientID := wire.SessionID{1}
	if err := remote.WritePacket(t.Context(), plainPacket(t, wire.ControlPacket{
		Header: wire.Header{Opcode: wire.ClientReset}, Sender: clientID, ID: 0,
	})); err != nil {
		t.Fatal(err)
	}
	stream, err := mux.AcceptInitial(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	readCtx, readCancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer readCancel()
	reset := readControl(t, readCtx, remote)
	if reset.Opcode != wire.ServerReset {
		t.Fatalf("reset opcode = %d", reset.Opcode)
	}
	serverID := reset.Sender
	ackReset := plainPacket(t, wire.ControlPacket{
		Header: wire.Header{Opcode: wire.ACK}, Sender: clientID,
		ACKCount: 1, ACKs: [wire.MaxACKs]uint32{0}, ACKTarget: serverID,
	})
	if err := remote.WritePacket(t.Context(), ackReset); err != nil {
		t.Fatal(err)
	}

	sendControl := func(id uint32, payload string) {
		t.Helper()
		if err := remote.WritePacket(t.Context(), plainPacket(t, wire.ControlPacket{
			Header: wire.Header{Opcode: wire.Control}, Sender: clientID, ID: id,
			ACKCount: 1, ACKs: [wire.MaxACKs]uint32{0}, ACKTarget: serverID,
			Payload: []byte(payload),
		})); err != nil {
			t.Fatal(err)
		}
	}
	readStream := func(want string) {
		t.Helper()
		if err := stream.Conn().SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(stream.Conn(), got); err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Fatalf("stream bytes = %q, want %q", got, want)
		}
	}

	sendControl(1, "one")
	readStream("one")
	readCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	readControlContainingACK(t, readCtx, remote, 1) // simulate lost ACK
	cancel()

	// Retransmitted ID 1 is acknowledged again and not delivered twice.
	sendControl(1, "one")
	readCtx, cancel = context.WithTimeout(t.Context(), time.Second)
	readControlContainingACK(t, readCtx, remote, 1)
	cancel()

	// Out-of-order ID 3 waits until ID 2 arrives, then both deliver in order.
	sendControl(3, "three")
	readCtx, cancel = context.WithTimeout(t.Context(), time.Second)
	readControlContainingACK(t, readCtx, remote, 3)
	cancel()
	sendControl(2, "two")
	readStream("twothree")
	readCtx, cancel = context.WithTimeout(t.Context(), time.Second)
	readControlContainingACK(t, readCtx, remote, 2)
	cancel()

	// Wrong-session packets and IDs outside the window are dropped.
	other := wire.SessionID{9}
	if err := remote.WritePacket(t.Context(), plainPacket(t, wire.ControlPacket{
		Header: wire.Header{Opcode: wire.Control}, Sender: other, ID: 4,
		ACKCount: 1, ACKs: [wire.MaxACKs]uint32{0}, ACKTarget: serverID, Payload: []byte("wrong"),
	})); err != nil {
		t.Fatal(err)
	}
	if err := remote.WritePacket(t.Context(), plainPacket(t, wire.ControlPacket{
		Header: wire.Header{Opcode: wire.Control}, Sender: clientID, ID: 4 + windowSize,
		ACKCount: 1, ACKs: [wire.MaxACKs]uint32{0}, ACKTarget: serverID, Payload: []byte("future"),
	})); err != nil {
		t.Fatal(err)
	}
	sendControl(4, "four")
	readStream("four")
}

type countingPacketConn struct {
	transport.PacketConn
	closes atomic.Int32
}

func (c *countingPacketConn) Close() error {
	c.closes.Add(1)
	return c.PacketConn.Close()
}

func TestServerMuxOneShotInitialLifetimeAndRawOwnership(t *testing.T) {
	raw, remote := testkit.PacketPipe(16, transport.DefaultPacketSize)
	defer raw.Close()
	defer remote.Close()
	counted := &countingPacketConn{PacketConn: raw}
	mux, err := NewServerMux(counted, 4096, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	clientID := wire.SessionID{2}
	reset := plainPacket(t, wire.ControlPacket{Header: wire.Header{Opcode: wire.ClientReset}, Sender: clientID, ID: 0})
	if err := remote.WritePacket(t.Context(), reset); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	serverReset := readControl(t, ctx, remote)
	if serverReset.Opcode != wire.ServerReset {
		t.Fatalf("opcode = %d", serverReset.Opcode)
	}
	// Close before AcceptInitial claims the buffered stream. Mux owns and joins
	// that server stream without closing the caller-owned raw transport.
	mux.Close()
	if counted.closes.Load() != 0 {
		t.Fatalf("Mux.Close closed raw transport %d times", counted.closes.Load())
	}
	mux.mu.Lock()
	stream := mux.serverStream
	lane0 := mux.lanes[0]
	mux.mu.Unlock()
	if stream == nil || lane0 != nil {
		t.Fatal("server initial lane was not released")
	}
	select {
	case <-stream.done:
	default:
		t.Fatal("Mux.Close did not join unclaimed server stream")
	}
	if len(mux.initial) != 0 {
		t.Fatal("unclaimed stream remained buffered")
	}
	if stream, err := mux.AcceptInitial(t.Context()); err == nil || stream != nil {
		t.Fatalf("AcceptInitial after Close = %v", err)
	}

	raw2, remote2 := testkit.PacketPipe(16, transport.DefaultPacketSize)
	defer raw2.Close()
	defer remote2.Close()
	counted2 := &countingPacketConn{PacketConn: raw2}
	mux2, err := NewServerMux(counted2, 4096, false, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer mux2.Close()
	if err := remote2.WritePacket(t.Context(), reset); err != nil {
		t.Fatal(err)
	}
	stream2, err := mux2.AcceptInitial(ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream2.Close()
	// A retired initial lane cannot create a second server stream or response.
	if err := remote2.WritePacket(t.Context(), reset); err != nil {
		t.Fatal(err)
	}
	shortCtx, shortCancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer shortCancel()
	if next, err := mux2.AcceptInitial(shortCtx); !errors.Is(err, context.DeadlineExceeded) || next != nil {
		t.Fatalf("second initial stream = %v, %v", next, err)
	}
	if counted2.closes.Load() != 0 {
		t.Fatal("retired initial lane closed raw transport")
	}
}
