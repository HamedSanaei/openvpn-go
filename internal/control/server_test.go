package control

import (
	"context"
	"errors"
	"io"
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
