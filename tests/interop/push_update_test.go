package interop_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/integrations/xray"
	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

// Use the reliable packet stream and standard TLS, but construct the peer's
// key-method fields and control commands independently of the server encoder.
func updatePeer(t *testing.T, ctx context.Context, stream *control.Stream, cert tls.Certificate) *tls.Conn {
	t.Helper()
	if err := stream.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	conn := tls.Server(stream.Conn(), &tls.Config{Certificates: []tls.Certificate{cert}, SessionTicketsDisabled: true})
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	var header [5 + 48 + 64]byte
	if _, err := io.ReadFull(conn, header[:]); err != nil || header[4] != 2 {
		t.Fatalf("key method: %v", err)
	}
	var field []byte
	for range 4 {
		var size uint16
		if err := binary.Read(conn, binary.BigEndian, &size); err != nil || size > 4096 {
			t.Fatalf("client field: %v", err)
		}
		field = make([]byte, size)
		if _, err := io.ReadFull(conn, field); err != nil {
			t.Fatal(err)
		}
	}
	// DATA_V2 + exporter + PUSH_UPDATE, independently of modern DNS bits.
	if !bytes.Contains(field, []byte("IV_PROTO=4106\n")) {
		t.Fatal("missing or unexpected peer capabilities")
	}
	reply := make([]byte, 69)
	reply[4] = 2
	const options = "V4,dev-type tun,key-method 2,tls-server\x00"
	reply = binary.BigEndian.AppendUint16(reply, uint16(len(options)))
	reply = append(reply, options...)
	reply = append(reply, make([]byte, 6)...)
	if _, err := conn.Write(reply); err != nil {
		t.Fatal(err)
	}
	return conn
}

func TestPushUpdateAuthenticatedRekeyAndDNS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		pki := testkit.NewPKI(t)
		cert, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
		if err != nil {
			t.Fatal(err)
		}
		local, remote := testkit.PacketPipe(16, 16384)
		defer remote.Close()
		mux, err := control.NewServerMux(remote, 16384, false, 16)
		if err != nil {
			t.Fatal(err)
		}
		defer mux.Close()
		device, app := testkit.PacketPipe(4, 1500)
		defer device.Close()
		cfg := client.Config{
			Endpoints: []client.Endpoint{{Host: "127.0.0.1", Network: "tcp", ServerName: testkit.TestServerName}},
			Dialer:    testkit.DialerFunc(func(context.Context, string, string) (transport.PacketConn, error) { return local, nil }),
			TLS:       &client.TLSConfig{CA: pki.CA, Certificate: pki.Client.Certificate, PrivateKey: pki.Client.PrivateKey},
			Retry:     client.RetryPolicy{DisableReconnect: true}, PushUpdate: true,
		}
		var generations []client.TunnelGeneration
		var rolled []uint64
		ack := make(chan struct{})
		socket, other := net.Pipe()
		defer other.Close()
		a, err := xray.NewConfigured(cfg, device, xray.Options{
			Configure: func(ctx context.Context, g client.TunnelGeneration) (func(), error) {
				if len(rolled) != len(generations) {
					t.Error("overlapping route generations")
				}
				generations = append(generations, g)
				restore := func() {
					if ctx.Err() == nil {
						t.Error("uncanceled generation at rollback")
					}
					rolled = append(rolled, g.Number)
				}
				if g.Number == 2 {
					select {
					case <-ack:
					case <-ctx.Done():
						return restore, ctx.Err()
					}
				}
				return restore, nil
			},
			DNSDialer: func(context.Context, string, netip.AddrPort) (net.Conn, error) { return socket, nil },
		})
		if err != nil {
			t.Fatal(err)
		}
		defer a.Close()
		result := make(chan error, 1)
		go func() { result <- a.Run(ctx) }()
		first, err := mux.AcceptInitial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer first.Close()
		peer := updatePeer(t, ctx, first, cert)
		var request [13]byte
		if _, err := io.ReadFull(peer, request[:]); err != nil || string(request[:]) != "PUSH_REQUEST\x00" {
			t.Fatalf("request: %v", err)
		}
		send := func(command string) {
			t.Helper()
			if _, err := peer.Write([]byte(command + "\x00")); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		send("PUSH_REPLY,peer-id 6,cipher AES-256-GCM,protocol-flags tls-ekm,ifconfig 10.8.0.2 255.255.255.0,tun-mtu 1360,route 10.9.0.1,dhcp-option DNS 10.8.0.3")
		mux.Expect(first, 1)
		id, dns, ok := a.ActiveDNS()
		if !ok || id != 1 || len(generations) != 1 || generations[0].Reason != client.TunnelInitial {
			t.Fatal("initial generation missing")
		}
		endpoint := dns.Servers[0].Addresses[0]
		old, err := a.DialDNS(ctx, id, "udp", endpoint)
		if err != nil {
			t.Fatal(err)
		}
		send("PUSH_UPDATE,route 10.10.0.7,dhcp-option DNS 10.8.0.3,dhcp-option DOMAIN updated.test")
		if _, _, ok := a.ActiveDNS(); ok || !slices.Equal(rolled, []uint64{1}) {
			t.Fatal("old DNS or route active during update")
		}
		if _, err := old.Write([]byte{1}); !errors.Is(err, xray.ErrDNSUnavailable) {
			t.Fatal("retired DNS socket usable")
		}
		if _, err := other.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("old socket still open")
		}
		packet := make([]byte, 20)
		packet[0], packet[3] = 0x45, 20
		if err := app.WritePacket(ctx, packet); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if len(mux.Data()) != 0 {
			t.Fatal("forwarded before update acknowledgement")
		}
		close(ack)
		synctest.Wait()
		if len(mux.Data()) != 1 {
			t.Fatal("forwarding failed to resume")
		}
		if _, err := a.DialDNS(ctx, id, "udp", endpoint); !errors.Is(err, xray.ErrDNSUnavailable) {
			t.Fatal("stale generation allowed same numeric server")
		}
		if current, config, ok := a.ActiveDNS(); !ok || current != 2 || config.Domain != "updated.test" {
			t.Fatal("updated DNS missing")
		}

		second, err := mux.StartServerRekey(1, control.Reset{})
		if err != nil {
			t.Fatal(err)
		}
		defer second.Close()
		peer = updatePeer(t, ctx, second, cert)
		synctest.Wait()
		if len(generations) != 2 || len(rolled) != 1 {
			t.Fatal("soft reset triggered setup")
		}
		send("PUSH_UPDATE,-dhcp-option")
		if len(generations) != 3 || len(rolled) != 2 {
			t.Fatal("post-rekey update missing")
		}
		for i, g := range generations {
			if g.Number != uint64(i+1) || g.Connection != 1 || i > 0 && g.Reason != client.TunnelPushUpdate ||
				g.Control.KeyID != uint8(i/2) || g.Control.MaxTunnelPacketSize != 1360 || g.Control.PeerID != 6 || g.Control.DataCipher != "AES-256-GCM" {
				t.Fatal("configuration changed key, packet budget or connection identity")
			}
			want := "10.10.0.7/32"
			if i == 0 {
				want = "10.9.0.1/32"
			}
			if routes := g.Control.Tunnel.Routes(); len(routes) != 1 || routes[0].Destination.String() != want {
				t.Fatal("rekey lost the route or mutated the old snapshot")
			}
		}
		if id, config, ok := a.ActiveDNS(); !ok || id != 3 || config.Domain != "" || len(config.Servers) != 0 {
			t.Fatal("stale DNS after removal")
		}
		send("PUSH_UPDATE,route 10.7.0.1,auth-token private-marker")
		failure := <-result
		if e, ok := errors.AsType[*client.Error](failure); !ok || e.Code != client.CodeProtocol || strings.Contains(failure.Error(), "private-marker") {
			t.Fatalf("invalid update failure: %v", failure)
		}
		if _, _, ok := a.ActiveDNS(); ok || len(generations) != 3 || !slices.Equal(rolled, []uint64{1, 2, 3}) {
			t.Fatal("partial update or leaked adapter state")
		}
	})
}
