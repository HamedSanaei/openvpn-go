package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

type rawClient struct {
	raw         transport.PacketConn
	mux         *control.Mux
	stream      *control.Stream
	tls         *tls.Conn
	reader      *bufio.Reader
	tlsConfig   *tls.Config
	local       wire.SessionID
	peer        wire.SessionID
	channel     *data.Channel
	peerID      uint32
	clientIP    string
	gatewayIP   string
	clientIPv6  string
	gatewayIPv6 string
}

func (c *rawClient) close() {
	if c.stream != nil {
		c.stream.Close()
	}
	if c.mux != nil {
		c.mux.Close()
	}
	if c.raw != nil {
		_ = c.raw.Close()
	}
}

func testCAPool(t *testing.T, pki testkit.PKI) *x509.CertPool {
	t.Helper()
	block, _ := pem.Decode(pki.CA)
	if block == nil {
		t.Fatal("invalid test CA")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func dialRawClient(t *testing.T, network string, port uint16, pki testkit.PKI) *rawClient {
	t.Helper()
	return dialRawClientWithIdentity(t, network, port, pki, pki.Client, false)
}

func dialRawClientWithIdentity(t *testing.T, network string, port uint16, pki testkit.PKI, identityData testkit.Identity, forceCertificate bool) *rawClient {
	t.Helper()
	client, err := dialRawClientAttempt(t, network, port, pki, identityData, forceCertificate)
	if err != nil {
		if client != nil {
			client.close()
		}
		t.Fatal(err)
	}
	return client
}

func dialRawClientAttempt(t *testing.T, network string, port uint16, pki testkit.PKI, identityData testkit.Identity, forceCertificate bool) (*rawClient, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tcp := network == "tcp"
	address := net.JoinHostPort("127.0.0.1", itoa(int(port)))
	var raw transport.PacketConn
	var err error
	if tcp {
		conn, dialErr := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
		if dialErr != nil {
			t.Fatal(dialErr)
		}
		raw, err = transport.NewStreamPacketConn(conn, transport.DefaultPacketSize)
		if err != nil {
			_ = conn.Close()
			t.Fatal(err)
		}
	} else {
		raw, err = (transport.SocketDialer{}).DialPacket(ctx, "udp4", address)
		if err != nil {
			t.Fatal(err)
		}
	}
	mux, err := control.NewMux(raw, control.Protection{}, transport.DefaultPacketSize, !tcp, 0)
	if err != nil {
		_ = raw.Close()
		t.Fatal(err)
	}
	stream, err := mux.StartInitial()
	if err != nil {
		mux.Close()
		_ = raw.Close()
		t.Fatal(err)
	}
	client := &rawClient{raw: raw, mux: mux, stream: stream}
	if err := stream.WaitReady(ctx); err != nil {
		client.close()
		t.Fatal(err)
	}
	client.local, client.peer = stream.KeyContext()
	identity, err := tls.X509KeyPair(identityData.Certificate, identityData.PrivateKey)
	if err != nil {
		client.close()
		t.Fatal(err)
	}
	tlsConfig := &tls.Config{
		RootCAs: testCAPool(t, pki), ServerName: testkit.TestServerName,
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
	}
	if forceCertificate {
		tlsConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &identity, nil
		}
	} else {
		tlsConfig.Certificates = []tls.Certificate{identity}
	}
	client.tlsConfig = tlsConfig.Clone()
	client.tls = tls.Client(stream.Conn(), tlsConfig)
	if err := client.tls.HandshakeContext(ctx); err != nil {
		return client, err
	}
	client.reader = bufio.NewReaderSize(client.tls, 4096)
	return client, nil
}

func writeRawKeyMethodRequest(t *testing.T, conn *tls.Conn, network, username, password string) {
	t.Helper()
	request := make([]byte, 5+48+32+32)
	request[4] = 2
	if _, err := rand.Read(request[5:]); err != nil {
		t.Fatal(err)
	}
	proto := "TCPv4_CLIENT"
	if network == "udp" {
		proto = "UDPv4"
	}
	options := "V4,dev-type tun,link-mtu 1555,tun-mtu 1500,proto " + proto +
		",cipher AES-256-GCM,auth SHA1,keysize 256,key-method 2,tls-client"
	for _, value := range []string{options, username, password, "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM\n"} {
		if value == "" {
			request = binary.BigEndian.AppendUint16(request, 0)
			continue
		}
		request = binary.BigEndian.AppendUint16(request, uint16(len(value)+1))
		request = append(request, value...)
		request = append(request, 0)
	}
	if _, err := conn.Write(request); err != nil {
		t.Fatal(err)
	}
}

func readRawKeyMethodReply(t *testing.T, reader *bufio.Reader) {
	t.Helper()
	header := make([]byte, 5+64)
	if _, err := io.ReadFull(reader, header); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(header[:5], []byte{0, 0, 0, 0, 2}) {
		t.Fatalf("server key method header = %x", header[:5])
	}
	for range 4 {
		var length [2]byte
		if _, err := io.ReadFull(reader, length[:]); err != nil {
			t.Fatal(err)
		}
		n := int(binary.BigEndian.Uint16(length[:]))
		if n > 4096 {
			t.Fatalf("server key method field length = %d", n)
		}
		if n != 0 {
			if _, err := io.CopyN(io.Discard, reader, int64(n)); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func (c *rawClient) sendKeyMethodWithCredentials(t *testing.T, network, username, password string) {
	t.Helper()
	writeRawKeyMethodRequest(t, c.tls, network, username, password)
	readRawKeyMethodReply(t, c.reader)
}

func (c *rawClient) sendKeyMethodAndPush(t *testing.T, network string) {
	t.Helper()
	c.sendKeyMethodAndPushWithCredentials(t, network, "", "")
}

func (c *rawClient) sendKeyMethodAndPushWithCredentials(t *testing.T, network, username, password string) {
	t.Helper()
	c.sendKeyMethodWithCredentials(t, network, username, password)
	if _, err := c.tls.Write([]byte("PUSH_REQUEST\x00")); err != nil {
		t.Fatal(err)
	}
	for {
		message, err := c.reader.ReadSlice(0)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.HasPrefix(message, []byte("PUSH_REPLY")) {
			for _, field := range strings.Split(string(bytes.TrimSuffix(message, []byte{0})), ",")[1:] {
				key, value, ok := strings.Cut(field, " ")
				if !ok {
					continue
				}
				switch key {
				case "peer-id":
					id, parseErr := strconv.ParseUint(value, 10, 32)
					if parseErr != nil {
						t.Fatalf("PUSH_REPLY peer-id %q: %v", value, parseErr)
					}
					c.peerID = uint32(id)
				case "ifconfig":
					fields := strings.Fields(value)
					if len(fields) != 0 {
						c.clientIP = fields[0]
					}
				case "ifconfig-ipv6":
					fields := strings.Fields(value)
					if len(fields) != 0 {
						if prefix, parseErr := netip.ParsePrefix(fields[0]); parseErr == nil {
							c.clientIPv6 = prefix.Addr().String()
						}
						if len(fields) > 1 {
							c.gatewayIPv6 = fields[1]
						}
					}
				case "route-gateway":
					c.gatewayIP = value
				case "route-ipv6-gateway":
					c.gatewayIPv6 = value
				}
			}
			state := c.tls.ConnectionState()
			keys, err := crypt.ExportDataKeys(state.ExportKeyingMaterial, crypt.AES256GCM)
			if err != nil {
				t.Fatal(err)
			}
			c.channel, err = data.NewChannel(c.peerID, network == "udp", keys)
			if err != nil {
				t.Fatal(err)
			}
			return
		}
	}
}

func (c *rawClient) startRekey(t *testing.T, network string) (*control.Stream, *tls.Conn, *bufio.Reader) {
	t.Helper()
	c.mux.Expect(c.stream, data.NextKeyID(c.channel.KeyID()))
	stream, err := c.mux.StartRekey(data.NextKeyID(c.channel.KeyID()), control.Reset{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	conn := tls.Client(stream.Conn(), c.tlsConfig.Clone())
	if err := conn.HandshakeContext(ctx); err != nil {
		stream.Close()
		t.Fatal(err)
	}
	return stream, conn, bufio.NewReaderSize(conn, 4096)
}

func (c *rawClient) nextGenerationKeys(t *testing.T, conn *tls.Conn) crypt.DataKeys {
	t.Helper()
	state := conn.ConnectionState()
	keys, err := crypt.ExportDataKeys(state.ExportKeyingMaterial, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func (c *rawClient) sendPacket(t *testing.T, packet []byte) {
	t.Helper()
	frame, err := c.channel.Seal(packet)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.raw.WritePacket(t.Context(), frame); err != nil {
		t.Fatal(err)
	}
}

func waitForTestCondition(t *testing.T, timeout time.Duration, description string, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for !condition() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", description)
		}
		time.Sleep(time.Millisecond)
	}
}

type recordingTunnel struct {
	writes chan []byte
	closes atomic.Int32
}

func (t *recordingTunnel) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func (t *recordingTunnel) WritePacket(ctx context.Context, packet []byte) error {
	owned := bytes.Clone(packet)
	select {
	case t.writes <- owned:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *recordingTunnel) Close() error {
	t.closes.Add(1)
	return nil
}

func earlyRekeyTestKeys(t *testing.T, seed byte) crypt.DataKeys {
	t.Helper()
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, n int) ([]byte, error) {
		material := make([]byte, n)
		for i := range material {
			material[i] = seed + byte(i%251)
		}
		return material, nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestEarlyRekeyFramesPreservePromotionOrder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		udp     bool
		reorder bool
	}{
		{name: "tcp", udp: false},
		{name: "udp", udp: true},
		{name: "udp_reordered", udp: true, reorder: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runEarlyRekeyOrderingTest(t, tc.udp, tc.reorder)
		})
	}
}

func TestRekeyPromotionRejectsCanceledReadyResult(t *testing.T) {
	const peerID = 7
	oldKeys := earlyRekeyTestKeys(t, 11)
	nextKeys := earlyRekeyTestKeys(t, 12)
	clientChannel, err := data.NewChannel(peerID, false, oldKeys)
	if err != nil {
		t.Fatal(err)
	}
	serverChannel, err := data.NewChannel(peerID, false, oldKeys.Peer())
	if err != nil {
		t.Fatal(err)
	}
	if err := clientChannel.Promote(1, nextKeys, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	earlyFrame, err := clientChannel.Seal(ipv4Packet("10.49.0.2", "10.49.0.1", []byte("ready-before-cancel")))
	if err != nil {
		t.Fatal(err)
	}
	plane := &dataPlane{
		channel:      serverChannel,
		lease:        addressLease{IPv4: netip.MustParsePrefix("10.49.0.2/24")},
		mtu:          1500,
		pendingKeyID: 1,
		promoted:     make(chan []byte, maxEarlyRekeyFrames),
	}
	plane.mu.Lock()
	buffered := plane.openInboundLocked(bytes.Clone(earlyFrame), time.Now())
	plane.mu.Unlock()
	if !buffered.buffered || len(plane.early.frames) != 1 {
		t.Fatalf("ready rekey early frame not buffered: %+v early=%d", buffered, len(plane.early.frames))
	}

	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(ErrSessionDisconnected)
	readyResult := serverRekeyResult{keyID: 1, keys: nextKeys.Peer()}
	promoted, err := plane.promoteRekeyResult(
		ctx, readyResult.keyID, readyResult.keys, time.Now().Add(time.Minute),
		time.Time{}, tlscontrol.Negotiation{}, time.Now(),
	)
	if err != nil || promoted {
		t.Fatalf("canceled ready result promotion = (%t, %v), want rejected", promoted, err)
	}
	if plane.channel.KeyID() != 0 || plane.pendingKeyID != 1 ||
		len(plane.early.frames) != 1 || len(plane.promoted) != 0 {
		t.Fatalf("canceled ready result mutated data generation: key=%d pending=%d early=%d promoted=%d",
			plane.channel.KeyID(), plane.pendingKeyID, len(plane.early.frames), len(plane.promoted))
	}
	if !errors.Is(context.Cause(ctx), ErrSessionDisconnected) {
		t.Fatalf("cancellation cause = %v, want ErrSessionDisconnected", context.Cause(ctx))
	}
	if discarded := plane.early.discard(); discarded != 1 {
		t.Fatalf("canceled ready early frames discarded = %d, want 1", discarded)
	}
}

func runEarlyRekeyOrderingTest(t *testing.T, udp, reorder bool) {
	t.Helper()
	const peerID = 7
	oldKeys := earlyRekeyTestKeys(t, 1)
	nextKeys := earlyRekeyTestKeys(t, 2)
	clientChannel, err := data.NewChannel(peerID, udp, oldKeys)
	if err != nil {
		t.Fatal(err)
	}
	serverChannel, err := data.NewChannel(peerID, udp, oldKeys.Peer())
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Minute)
	if err := clientChannel.Promote(1, nextKeys, expiry); err != nil {
		t.Fatal(err)
	}
	firstFrame, err := clientChannel.Seal(ipv4Packet("10.49.0.2", "10.49.0.1", []byte("early-first")))
	if err != nil {
		t.Fatal(err)
	}
	secondFrame, err := clientChannel.Seal(ipv4Packet("10.49.0.2", "10.49.0.1", []byte("newer-second")))
	if err != nil {
		t.Fatal(err)
	}
	thirdFrame, err := clientChannel.Seal(ipv4Packet("10.49.0.2", "10.49.0.1", []byte("after-replay")))
	if err != nil {
		t.Fatal(err)
	}

	muxRaw, injectRaw := testkit.PacketPipe(64, transport.DefaultPacketSize)
	mux, err := control.NewMux(muxRaw, control.Protection{}, transport.DefaultPacketSize, udp, 8)
	if err != nil {
		_ = muxRaw.Close()
		_ = injectRaw.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		mux.Close()
		_ = injectRaw.Close()
		_ = muxRaw.Close()
	})
	session := &serverSession{mux: mux, rotate: make(chan struct{}, 1), udp: udp}
	recorder := &recordingTunnel{writes: make(chan []byte, 8)}
	plane := &dataPlane{
		server:       &Server{tunnelWriteGate: make(chan struct{}, 1)},
		channel:      serverChannel,
		lease:        addressLease{IPv4: netip.MustParsePrefix("10.49.0.2/24")},
		mtu:          1500,
		pendingKeyID: 1,
		promoted:     make(chan []byte, maxEarlyRekeyFrames),
	}

	earlyFrame, normalFrame := firstFrame, secondFrame
	if reorder {
		earlyFrame, normalFrame = secondFrame, firstFrame
	}
	plane.mu.Lock()
	buffered := plane.openInboundLocked(bytes.Clone(earlyFrame), time.Now())
	earlyCount := len(plane.early.frames)
	plane.mu.Unlock()
	if !buffered.buffered || earlyCount != 1 {
		t.Fatalf("early frame was not buffered before promotion: %+v early=%d", buffered, earlyCount)
	}

	sessionCtx, stopSession := context.WithCancel(t.Context())
	failures := make(chan error, 1)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		plane.readNetwork(sessionCtx, session, recorder, func(err error) {
			select {
			case failures <- err:
			default:
			}
		})
	}()
	t.Cleanup(func() {
		stopSession()
		select {
		case <-workerDone:
		case <-time.After(3 * time.Second):
			t.Errorf("readNetwork worker did not exit")
		}
	})

	// Hold plane.mu so the inbound worker receives the newer normal frame
	// from the mux and retains it while waiting to open it. Promotion then
	// publishes the early batch coherently under the same lock.
	func() {
		plane.mu.Lock()
		defer plane.mu.Unlock()

		if err := injectRaw.WritePacket(t.Context(), normalFrame); err != nil {
			t.Fatal(err)
		}
		waitForTestCondition(t, 3*time.Second, "normal inbound frame retained before promotion", func() bool {
			return mux.DataQueueStats().HighWater >= 1 && len(mux.Data()) == 0
		})
		if err := plane.promoteLocked(
			1, nextKeys.Peer(), time.Now().Add(time.Minute), time.Time{},
			tlscontrol.Negotiation{}, sessionCtx.Done(), time.Now(),
		); err != nil {
			t.Fatal(err)
		}
		if plane.pendingKeyID != 0 || len(plane.early.frames) != 0 || len(plane.promoted) != 1 {
			t.Fatalf("incoherent promotion state: pending=%d early=%d promoted=%d",
				plane.pendingKeyID, len(plane.early.frames), len(plane.promoted))
		}
	}()

	readPayload := func() string {
		t.Helper()
		readCtx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		select {
		case packet := <-recorder.writes:
			if len(packet) < 20 {
				t.Fatalf("delivered packet too short: %d", len(packet))
			}
			return string(packet[20:])
		case <-readCtx.Done():
			t.Fatal("timed out waiting for forwarded payload")
			return ""
		}
	}
	firstPayload, secondPayload := "early-first", "newer-second"
	if reorder {
		firstPayload, secondPayload = "newer-second", "early-first"
	}
	if got := readPayload(); got != firstPayload {
		t.Fatalf("first delivered payload = %q, want %q", got, firstPayload)
	}
	if got := readPayload(); got != secondPayload {
		t.Fatalf("second delivered payload = %q, want %q", got, secondPayload)
	}

	for _, frame := range [][]byte{firstFrame, secondFrame, thirdFrame} {
		if err := injectRaw.WritePacket(t.Context(), bytes.Clone(frame)); err != nil {
			t.Fatal(err)
		}
	}
	if got := readPayload(); got != "after-replay" {
		t.Fatalf("payload after replay frames = %q, want after-replay", got)
	}
	stopSession()
	select {
	case <-workerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("readNetwork worker did not exit")
	}
	select {
	case err := <-failures:
		t.Fatalf("readNetwork failed: %v", err)
	default:
	}
	select {
	case extra := <-recorder.writes:
		t.Fatalf("duplicate payload delivered: %q", string(extra[min(20, len(extra)):]))
	default:
	}
}

func plainClientResetFrame(t *testing.T, sender wire.SessionID) []byte {
	t.Helper()
	packet := wire.ControlPacket{Header: wire.Header{Opcode: wire.ClientReset}, Sender: sender, ID: 0}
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

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func TestBlockedTLSServerClosesCleanlyAtKM2AndPush(t *testing.T) {
	for _, stage := range []string{"km2", "push"} {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(stage+"/"+network, func(t *testing.T) {
				pki := testPKI(t)
				server, port, device, _ := startTestServer(t, network, testServerConfig(t, pki))
				done := make(chan error, 1)
				go func() { done <- server.Start(t.Context(), device) }()
				client := dialRawClient(t, network, port, pki)
				defer client.close()
				if stage == "push" {
					// Write key-method request and consume the server reply,
					// then stop before PUSH_REQUEST so the server blocks there.
					request := make([]byte, 5+48+32+32)
					request[4] = 2
					if _, err := rand.Read(request[5:]); err != nil {
						t.Fatal(err)
					}
					options := "V4,dev-type tun,link-mtu 1555,tun-mtu 1500,proto UDPv4,cipher AES-256-GCM,auth SHA1,keysize 256,key-method 2,tls-client"
					for _, value := range []string{options, "", "", "IV_PROTO=10\nIV_CIPHERS=AES-256-GCM\n"} {
						if value == "" {
							request = binary.BigEndian.AppendUint16(request, 0)
						} else {
							request = binary.BigEndian.AppendUint16(request, uint16(len(value)+1))
							request = append(request, value...)
							request = append(request, 0)
						}
					}
					if _, err := client.tls.Write(request); err != nil {
						t.Fatal(err)
					}
					header := make([]byte, 5+64)
					if _, err := io.ReadFull(client.reader, header); err != nil {
						t.Fatal(err)
					}
					for range 4 {
						var length [2]byte
						if _, err := io.ReadFull(client.reader, length[:]); err != nil {
							t.Fatal(err)
						}
						n := int(binary.BigEndian.Uint16(length[:]))
						if _, err := io.CopyN(io.Discard, client.reader, int64(n)); err != nil {
							t.Fatal(err)
						}
					}
				}
				if err := server.Close(); err != nil {
					t.Fatal(err)
				}
				select {
				case err := <-done:
					if !errors.Is(err, ErrClosed) {
						t.Fatalf("Stop while blocked at %s = %v", stage, err)
					}
				case <-time.After(3 * time.Second):
					t.Fatalf("server did not close while blocked at %s", stage)
				}
				if device.closes.Load() != 0 {
					t.Fatal("server closed borrowed tunnel")
				}
			})
		}
	}
}

func TestServerTerminatesStalledSoftResetSessionWithoutClosingServer(t *testing.T) {
	pki := testPKI(t)
	for _, network := range []string{"tcp", "udp"} {
		t.Run(network, func(t *testing.T) {
			server, port, device, serverApp := startTestServer(t, network, testServerConfig(t, pki))
			server.candidateTimeout = 250 * time.Millisecond
			exits := make(chan sessionExit, 1)
			server.sessionDone = func(exit sessionExit) { exits <- exit }
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- server.Start(ctx, device) }()
			client := dialRawClient(t, network, port, pki)
			defer client.close()
			client.sendKeyMethodAndPush(t, network)
			client.sendPacket(t, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("ready")))
			readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
			buf := make([]byte, 2048)
			if _, err := serverApp.ReadPacket(readCtx, buf); err != nil {
				t.Fatal(err)
			}
			readCancel()
			// Start a soft-reset rekey on key ID 1 without completing TLS:
			// the stalled rekey must time out and terminate only that session.
			packet := wire.ControlPacket{
				Header: wire.Header{Opcode: wire.SoftReset, KeyID: 1},
				Sender: client.local, ID: 0,
			}
			prefix, err := packet.AppendPrefix(nil)
			if err != nil {
				t.Fatal(err)
			}
			body, err := packet.AppendBody(nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := client.raw.WritePacket(t.Context(), append(prefix, body...)); err != nil {
				t.Fatal(err)
			}
			select {
			case exit := <-exits:
				if !errors.Is(exit.Err, context.DeadlineExceeded) {
					t.Fatalf("stalled soft reset session error = %v", exit.Err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("server did not terminate stalled soft-reset session")
			}
			// Server stays alive and releases the lease until explicit shutdown.
			select {
			case err := <-done:
				t.Fatalf("server terminated prematurely: %v", err)
			default:
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
		})
	}
}

// stallConn blocks TCP writes for DATA_V2 frames until a deadline or release.
type stallConn struct {
	net.Conn
	entered  chan struct{}
	once     sync.Once
	release  chan struct{}
	closed   chan struct{}
	mu       sync.Mutex
	deadline time.Time
	changed  chan struct{}
}

type stallListener struct {
	net.Listener
	conn *stallConn
}

func (l *stallListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.conn = &stallConn{
		Conn: conn, entered: make(chan struct{}), release: make(chan struct{}),
		closed: make(chan struct{}), changed: make(chan struct{}),
	}
	return l.conn, nil
}

func (c *stallConn) Write(packet []byte) (int, error) {
	if len(packet) >= 3 && wire.Opcode(packet[2]>>3) == wire.DataV2 {
		c.once.Do(func() { close(c.entered) })
		for {
			c.mu.Lock()
			deadline, changed := c.deadline, c.changed
			c.mu.Unlock()
			var timer *time.Timer
			var expired <-chan time.Time
			if !deadline.IsZero() {
				delay := time.Until(deadline)
				if delay <= 0 {
					return 0, osErrDeadline
				}
				timer = time.NewTimer(delay)
				expired = timer.C
			}
			select {
			case <-c.release:
				if timer != nil {
					timer.Stop()
				}
				return c.Conn.Write(packet)
			case <-c.closed:
				if timer != nil {
					timer.Stop()
				}
				return 0, net.ErrClosed
			case <-changed:
			case <-expired:
				return 0, osErrDeadline
			}
			if timer != nil {
				timer.Stop()
			}
		}
	}
	return c.Conn.Write(packet)
}

var osErrDeadline = deadlineError{}

type deadlineError struct{}

func (deadlineError) Error() string   { return "i/o timeout" }
func (deadlineError) Timeout() bool   { return true }
func (deadlineError) Temporary() bool { return true }

func (c *stallConn) Close() error {
	select {
	case <-c.closed:
	default:
		close(c.closed)
	}
	return c.Conn.Close()
}

func (c *stallConn) SetWriteDeadline(deadline time.Time) error {
	c.mu.Lock()
	c.deadline = deadline
	close(c.changed)
	c.changed = make(chan struct{})
	c.mu.Unlock()
	return c.Conn.SetWriteDeadline(deadline)
}

func TestStalledWriteTimesOutAndDeadPeerExpiresUnderBackpressure(t *testing.T) {
	for _, tc := range []struct {
		name          string
		writeDeadline time.Duration
		pingTimeout   time.Duration
		want          error
	}{
		{"write_timeout", 200 * time.Millisecond, time.Hour, context.DeadlineExceeded},
		{"dead_peer", time.Hour, time.Second, ErrPeerTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pki := testPKI(t)
			base, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			listener := &stallListener{Listener: base}
			server, err := NewTCP(testServerConfig(t, pki), listener)
			if err != nil {
				t.Fatal(err)
			}
			server.writeDeadline = tc.writeDeadline
			server.pingTimeout = tc.pingTimeout
			server.pingInterval = 10 * time.Second
			exits := make(chan sessionExit, 1)
			server.sessionDone = func(exit sessionExit) { exits <- exit }
			deviceRaw, serverApp := testkit.PacketPipe(8, transport.DefaultPacketSize)
			defer deviceRaw.Close()
			defer serverApp.Close()
			device := &countedTunnel{PacketConn: deviceRaw}
			t.Cleanup(func() { server.Close() })
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- server.Start(ctx, device) }()
			client := dialRawClient(t, "tcp", uint16(base.Addr().(*net.TCPAddr).Port), pki)
			defer client.close()
			client.sendKeyMethodAndPush(t, "tcp")
			if listener.conn == nil {
				t.Fatal("missing accepted connection")
			}
			// Confirm the data plane is active before stalling outbound writes.
			client.sendPacket(t, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("ready")))
			readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
			buf := make([]byte, 2048)
			if _, err := serverApp.ReadPacket(readCtx, buf); err != nil {
				t.Fatal(err)
			}
			readCancel()
			if err := serverApp.WritePacket(t.Context(), ipv4Packet("10.49.0.1", "10.49.0.2", []byte("stall"))); err != nil {
				t.Fatal(err)
			}
			select {
			case <-listener.conn.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("server write did not reach the stalled connection")
			}
			select {
			case exit := <-exits:
				if !errors.Is(exit.Err, tc.want) {
					t.Fatalf("session terminal = %v, want %v", exit.Err, tc.want)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("session did not terminate under blocked write")
			}
			// One stalled session must not bring down the server.
			select {
			case err := <-done:
				t.Fatalf("server terminated for one stalled session: %v", err)
			default:
			}
			cancel()
			if err := <-done; !errors.Is(err, context.Canceled) {
				t.Fatalf("server shutdown = %v", err)
			}
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})
	}
}

type blockingTunnel struct {
	readEntered  chan struct{}
	writeEntered chan struct{}
	device       tunnel.PacketConn
	readOnce     sync.Once
	writeOnce    sync.Once
	closes       atomic.Int32
}

func (t *blockingTunnel) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if t.device != nil {
		return t.device.ReadPacket(ctx, dst)
	}
	t.readOnce.Do(func() { close(t.readEntered) })
	<-ctx.Done()
	return 0, ctx.Err()
}

func (t *blockingTunnel) WritePacket(ctx context.Context, packet []byte) error {
	t.writeOnce.Do(func() { close(t.writeEntered) })
	<-ctx.Done()
	return ctx.Err()
}

func (t *blockingTunnel) Close() error {
	t.closes.Add(1)
	if t.device != nil {
		return t.device.Close()
	}
	return nil
}

func TestBlockedBorrowedTunnelReadAndWriteClosePromptly(t *testing.T) {
	for _, blocked := range []string{"read", "write"} {
		t.Run(blocked, func(t *testing.T) {
			pki := testPKI(t)
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			server, err := NewTCP(testServerConfig(t, pki), listener)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { server.Close() })
			var device *blockingTunnel
			if blocked == "write" {
				raw, peer := testkit.PacketPipe(8, transport.DefaultPacketSize)
				t.Cleanup(func() { _ = raw.Close(); _ = peer.Close() })
				device = &blockingTunnel{writeEntered: make(chan struct{}), device: raw}
			} else {
				device = &blockingTunnel{readEntered: make(chan struct{})}
			}
			done := make(chan error, 1)
			go func() { done <- server.Start(t.Context(), device) }()
			c, err := client.New(testClientConfig(pki, "tcp", uint16(listener.Addr().(*net.TCPAddr).Port)))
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
			runCtx, runCancel := context.WithCancel(t.Context())
			defer runCancel()
			go func() { _ = c.Run(runCtx, clientDevice) }()
			if blocked == "write" {
				if err := clientApp.WritePacket(t.Context(), ipv4Packet("10.49.0.2", "10.49.0.1", []byte("block"))); err != nil {
					t.Fatal(err)
				}
				wait := device.writeEntered
				select {
				case <-wait:
				case <-time.After(2 * time.Second):
					t.Fatal("tunnel write did not block")
				}
			} else {
				select {
				case <-device.readEntered:
				case <-time.After(2 * time.Second):
					t.Fatal("tunnel read did not block")
				}
			}
			if err := server.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if !errors.Is(err, ErrClosed) {
					t.Fatalf("server shutdown = %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("Close did not unblock borrowed tunnel operation")
			}
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})
	}
}

type manualDeadlineContext struct {
	context.Context
	mu       sync.Mutex
	done     chan struct{}
	err      error
	deadline time.Time
}

func newManualDeadlineContext(parent context.Context) *manualDeadlineContext {
	ctx := &manualDeadlineContext{Context: parent, done: make(chan struct{})}
	stop := context.AfterFunc(parent, func() {
		ctx.finish(parent.Err(), time.Time{})
	})
	go func() {
		<-ctx.done
		stop()
	}()
	return ctx
}

func (c *manualDeadlineContext) finish(err error, deadline time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	c.err = err
	c.deadline = deadline
	close(c.done)
}

func (c *manualDeadlineContext) expire() {
	c.finish(context.DeadlineExceeded, time.Now())
}

func (c *manualDeadlineContext) Deadline() (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.deadline.IsZero() {
		return c.deadline, true
	}
	return c.Context.Deadline()
}

func (c *manualDeadlineContext) Done() <-chan struct{} { return c.done }

func (c *manualDeadlineContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

func TestEstablishedSessionShutdownCauses(t *testing.T) {
	pki := testPKI(t)
	startSessionServer := func(t *testing.T, network string, cfg Config, ctx context.Context, stopParent func(), edit func(*Server)) (*Server, uint16, *countedTunnel, tunnel.PacketConn, <-chan error, *atomic.Bool) {
		t.Helper()
		server, port := authTestServer(t, network, cfg)
		if edit != nil {
			edit(server)
		}
		deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
		t.Cleanup(func() {
			_ = deviceRaw.Close()
			_ = app.Close()
		})
		device := &countedTunnel{PacketConn: deviceRaw}
		done := make(chan error, 1)
		go func() { done <- server.Start(ctx, device) }()
		var joined atomic.Bool
		t.Cleanup(func() {
			if !joined.CompareAndSwap(false, true) {
				return
			}
			if stopParent != nil {
				stopParent()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Errorf("server Start returned nil during cleanup")
				}
				if closeErr := server.Close(); closeErr != nil {
					t.Errorf("server Close during cleanup: %v", closeErr)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("server Start did not finish during cleanup")
			}
		})
		return server, port, device, app, done, &joined
	}
	awaitTerminal := func(t *testing.T, server *Server, done <-chan error, joined *atomic.Bool, want error) {
		t.Helper()
		joined.Store(true)
		select {
		case err := <-done:
			if !errors.Is(err, want) {
				t.Fatalf("server terminal = %v, want %v", err, want)
			}
			if closeErr := server.Close(); closeErr != nil {
				t.Fatalf("server Close: %v", closeErr)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("server Start did not finish within 5s (want %v)", want)
		}
	}

	for _, network := range []string{"tcp", "udp"} {
		t.Run("close/"+network, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			server, port, device, app, done, joined := startSessionServer(t, network, testServerConfig(t, pki), ctx, cancel, nil)
			stopClient := connectAndCheckPayload(t, testClientConfig(pki, network, port), app)
			closeServerBounded(t, server, cancel, done, ErrClosed, joined, func() {
				_ = device.PacketConn.Close()
				_ = app.Close()
			})
			stopClient()
			cancel()
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})

		t.Run("parent_cancel/"+network, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			server, port, device, app, done, joined := startSessionServer(t, network, testServerConfig(t, pki), ctx, cancel, nil)
			stopClient := connectAndCheckPayload(t, testClientConfig(pki, network, port), app)
			cancel()
			awaitTerminal(t, server, done, joined, context.Canceled)
			stopClient()
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})

		t.Run("parent_deadline/"+network, func(t *testing.T) {
			parent := newManualDeadlineContext(t.Context())
			server, port, device, app, done, joined := startSessionServer(t, network, testServerConfig(t, pki), parent, parent.expire, nil)
			stopClient := connectAndCheckPayload(t, testClientConfig(pki, network, port), app)
			parent.expire()
			awaitTerminal(t, server, done, joined, context.DeadlineExceeded)
			stopClient()
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})

		t.Run("live_parent_peer_timeout/"+network, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			exits := make(chan sessionExit, 1)
			server, port, device, app, done, joined := startSessionServer(t, network, testServerConfig(t, pki), ctx, cancel, func(s *Server) {
				s.pingTimeout = time.Second
				s.pingInterval = 10 * time.Second
				s.sessionDone = func(exit sessionExit) { exits <- exit }
			})
			raw := dialRawClient(t, network, port, pki)
			defer raw.close()
			raw.sendKeyMethodAndPush(t, network)
			raw.sendPacket(t, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("alive")))
			readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
			buf := make([]byte, 2048)
			if _, err := app.ReadPacket(readCtx, buf); err != nil {
				readCancel()
				t.Fatal(err)
			}
			readCancel()
			select {
			case exit := <-exits:
				if !errors.Is(exit.Err, ErrPeerTimeout) {
					t.Fatalf("dead-peer session exit = %v, want ErrPeerTimeout", exit.Err)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("session did not report ErrPeerTimeout with live parent")
			}
			// Persistent server remains live until explicitly canceled.
			cancel()
			awaitTerminal(t, server, done, joined, context.Canceled)
			if device.closes.Load() != 0 {
				t.Fatal("server closed borrowed tunnel")
			}
		})
	}

	t.Run("live_parent_peer_eof/tcp", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		exits := make(chan sessionExit, 1)
		server, port, device, app, done, joined := startSessionServer(t, "tcp", testServerConfig(t, pki), ctx, cancel, func(s *Server) {
			s.sessionDone = func(exit sessionExit) { exits <- exit }
		})
		raw := dialRawClient(t, "tcp", port, pki)
		raw.sendKeyMethodAndPush(t, "tcp")
		raw.sendPacket(t, ipv4Packet("10.49.0.2", "10.49.0.1", []byte("bye")))
		readCtx, readCancel := context.WithTimeout(t.Context(), 2*time.Second)
		buf := make([]byte, 2048)
		if _, err := app.ReadPacket(readCtx, buf); err != nil {
			readCancel()
			raw.close()
			t.Fatal(err)
		}
		readCancel()
		raw.close()
		select {
		case exit := <-exits:
			if !errors.Is(exit.Err, control.ErrTransport) {
				t.Fatalf("peer EOF session exit = %v, want control.ErrTransport", exit.Err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("session did not report control.ErrTransport on peer EOF")
		}
		cancel()
		awaitTerminal(t, server, done, joined, context.Canceled)
		if device.closes.Load() != 0 {
			t.Fatal("server closed borrowed tunnel")
		}
	})

	t.Run("live_parent_key_limit", func(t *testing.T) {
		listener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		accepted := make(chan net.Conn, 1)
		go func() {
			conn, acceptErr := listener.Accept()
			if acceptErr == nil {
				accepted <- conn
			}
		}()
		cfg := testServerConfig(t, pki)
		cfg.RekeyInterval = -1
		srv, err := NewTCP(cfg, newCountedListener(t))
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		exits := make(chan sessionExit, 1)
		srv.sessionDone = func(exit sessionExit) { exits <- exit }
		rawClientDone := make(chan *rawClient, 1)
		go func() {
			c := dialRawClient(t, "tcp", uint16(listener.Addr().(*net.TCPAddr).Port), pki)
			c.sendKeyMethodAndPush(t, "tcp")
			rawClientDone <- c
		}()
		var serverConn net.Conn
		select {
		case serverConn = <-accepted:
		case <-time.After(3 * time.Second):
			t.Fatal("did not accept key-limit test connection")
		}
		sessionCtx, cancelSession := context.WithCancelCause(t.Context())
		t.Cleanup(func() { cancelSession(context.Canceled) })
		session, err := srv.handshakeTCPWithContext(t.Context(), sessionCtx, cancelSession, serverConn)
		if err != nil {
			cancelSession(err)
			t.Fatal(err)
		}
		var raw *rawClient
		select {
		case raw = <-rawClientDone:
		case <-time.After(3 * time.Second):
			t.Fatal("raw client did not complete handshake")
		}
		defer raw.close()
		keys, err := session.link.DataKeys()
		if err != nil {
			t.Fatal(err)
		}
		keys.PacketLimit = 1
		limited, err := data.NewChannel(session.info.PeerID, false, keys)
		if err != nil {
			t.Fatal(err)
		}
		session.channel = limited
		deviceRaw, app := testkit.PacketPipe(8, transport.DefaultPacketSize)
		defer deviceRaw.Close()
		defer app.Close()
		device := &countedTunnel{PacketConn: deviceRaw}
		done := make(chan struct{})
		go func() {
			defer close(done)
			srv.runSession(t.Context(), device, session)
		}()
		// Enqueue two packets directly to the session outbound channel so packet #2
		// hits the hard key packet limit (PacketLimit == 1) before rekey completes.
		session.enqueueOutbound(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("limit-1")))
		session.enqueueOutbound(ipv4Packet("10.49.0.1", "10.49.0.2", []byte("limit-2")))
		select {
		case exit := <-exits:
			if !errors.Is(exit.Err, data.ErrKeyLimit) {
				t.Fatalf("runSession at key limit = %v, want data.ErrKeyLimit", exit.Err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("runSession did not return data.ErrKeyLimit")
		}
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("runSession goroutine did not exit")
		}
		if device.closes.Load() != 0 {
			t.Fatal("server closed borrowed tunnel")
		}
	})
}

type recordingServerTransport struct {
	writes atomic.Int32
	closed chan struct{}
	once   sync.Once
}

func (r *recordingServerTransport) ReadPacket(ctx context.Context, _ []byte) (int, error) {
	select {
	case <-r.closed:
		return 0, net.ErrClosed
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (r *recordingServerTransport) WritePacket(ctx context.Context, _ []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.writes.Add(1)
	return nil
}

func (r *recordingServerTransport) Close() error {
	r.once.Do(func() { close(r.closed) })
	return nil
}

type deadlineObserveContext struct {
	context.Context
	once     sync.Once
	observed chan struct{}
}

func (c *deadlineObserveContext) Deadline() (time.Time, bool) {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Deadline()
}

func (c *deadlineObserveContext) Done() <-chan struct{} {
	c.once.Do(func() { close(c.observed) })
	return c.Context.Done()
}

func TestServerDataPlaneWriteDeadlineCoversLockAndSeal(t *testing.T) {
	keys, err := crypt.ExportDataKeys(func(_ string, _ []byte, size int) ([]byte, error) {
		return make([]byte, size), nil
	}, crypt.AES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	ch, err := data.NewChannel(1, true, keys)
	if err != nil {
		t.Fatal(err)
	}
	raw := &recordingServerTransport{closed: make(chan struct{})}
	mux, err := control.NewServerMux(raw, transport.DefaultPacketSize, true, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		mux.Close()
		raw.Close()
	}()
	sess := &serverSession{mux: mux, rotate: make(chan struct{}, 1)}
	plane := &dataPlane{channel: ch, mtu: 1400}
	pkt := ipv4Packet("10.49.0.1", "10.49.0.2", []byte("deadline-test"))

	// Hold plane.mu while writePacket runs. Synchronize via deadlineObserveContext
	// so we know context.WithTimeout initialized its internal budget before we
	// wait past the budget and release plane.mu.
	const budget = 30 * time.Millisecond
	obsCtx := &deadlineObserveContext{Context: t.Context(), observed: make(chan struct{})}
	var unlockOnce sync.Once
	unlock := func() { unlockOnce.Do(plane.mu.Unlock) }
	plane.mu.Lock()
	defer unlock()

	errCh := make(chan error, 1)
	go func() { errCh <- plane.writePacket(obsCtx, sess, budget, pkt) }()
	select {
	case <-obsCtx.observed:
	case <-time.After(2 * time.Second):
		t.Fatal("writePacket did not initialize its timeout before acquiring plane.mu")
	}
	time.Sleep(budget + 30*time.Millisecond)
	unlock()

	select {
	case err := <-errCh:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("lock-delayed server writePacket = %v, want DeadlineExceeded", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("lock-delayed server writePacket did not return")
	}
	if raw.writes.Load() != 0 {
		t.Fatalf("expired server writePacket sent %d frame(s), want 0", raw.writes.Load())
	}

	// Subsequent independent write uses a fresh budget and succeeds.
	if err := plane.writePacket(t.Context(), sess, 200*time.Millisecond, pkt); err != nil {
		t.Fatalf("subsequent server writePacket failed: %v", err)
	}
	if raw.writes.Load() != 1 {
		t.Fatalf("subsequent server writes = %d, want 1", raw.writes.Load())
	}
}
