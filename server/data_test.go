package server

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

func TestServerRejectsInvalidTunnelTrafficWithoutClosingSession(t *testing.T) {
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			pki := testPKI(t)
			cfg := testServerConfig(t, pki)
			var server *Server
			var port uint16
			if network == "tcp" {
				listener, err := net.Listen("tcp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = uint16(listener.Addr().(*net.TCPAddr).Port)
				server, err = NewTCP(cfg, listener)
				if err != nil {
					t.Fatal(err)
				}
			} else {
				socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				port = uint16(socket.LocalAddr().(*net.UDPAddr).Port)
				server, err = NewUDP(cfg, socket)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer server.Close()
			serverDevice, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
			defer serverDevice.Close()
			defer serverApp.Close()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			go func() { _ = server.Start(ctx, serverDevice) }()

			c, err := client.New(testClientConfig(pki, network, port))
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if err := c.Connect(t.Context()); err != nil {
				t.Fatal(err)
			}
			clientDevice, clientApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
			defer clientDevice.Close()
			defer clientApp.Close()
			runCtx, runCancel := context.WithCancel(ctx)
			defer runCancel()
			go func() { _ = c.Run(runCtx, clientDevice) }()

			// Spoofed source and IPv6 payloads are authenticated by the
			// client session but rejected by the server before delivery.
			spoofed := ipv4Packet("10.49.0.99", "10.49.0.1", []byte("spoof"))
			if err := clientApp.WritePacket(t.Context(), spoofed); err != nil {
				t.Fatal(err)
			}
			ipv6 := make([]byte, 40)
			ipv6[0] = 0x60
			binary.BigEndian.PutUint16(ipv6[4:], 0)
			if err := clientApp.WritePacket(t.Context(), ipv6); err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, 2048)
			dropCtx, dropCancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
			if n, err := serverApp.ReadPacket(dropCtx, buf); err == nil {
				dropCancel()
				t.Fatalf("server delivered invalid packet %d bytes", n)
			}
			dropCancel()

			valid := ipv4Packet("10.49.0.2", "10.49.0.1", []byte("valid"))
			if err := clientApp.WritePacket(t.Context(), valid); err != nil {
				t.Fatal(err)
			}
			readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
			n, err := serverApp.ReadPacket(readCtx, buf)
			readCancel()
			if err != nil || string(buf[20:n]) != "valid" {
				t.Fatalf("valid packet after invalid traffic = %d %v", n, err)
			}

			// Outbound packets are delivered only when addressed to the
			// assigned client IPv4 address.
			wrong := ipv4Packet("10.49.0.1", "10.49.0.99", []byte("wrong-destination"))
			if err := serverApp.WritePacket(t.Context(), wrong); err != nil {
				t.Fatal(err)
			}
			if err := serverApp.WritePacket(t.Context(), ipv6); err != nil {
				t.Fatal(err)
			}
			dropCtx, dropCancel = context.WithTimeout(t.Context(), 150*time.Millisecond)
			if n, err := clientApp.ReadPacket(dropCtx, buf); err == nil {
				dropCancel()
				t.Fatalf("client received invalid server packet %d bytes", n)
			}
			dropCancel()
			reply := ipv4Packet("10.49.0.1", "10.49.0.2", []byte("reply"))
			if err := serverApp.WritePacket(t.Context(), reply); err != nil {
				t.Fatal(err)
			}
			readCtx, readCancel = context.WithTimeout(t.Context(), 2*time.Second)
			n, err = clientApp.ReadPacket(readCtx, buf)
			readCancel()
			if err != nil || string(buf[20:n]) != "reply" {
				t.Fatalf("valid reply after invalid traffic = %d %v", n, err)
			}
		})
	}
}
