package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"sync"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const maintenanceInterval = 250 * time.Millisecond

type serverSession struct {
	raw           transport.PacketConn
	mux           *control.Mux
	link          *tlscontrol.ServerLink
	channel       *data.Channel
	info          tlscontrol.Negotiation
	identity      tlscontrol.ServerIdentity
	mtu           int
	udpErr        <-chan error
	writeDeadline time.Duration
}

type dataPlane struct {
	mu       sync.Mutex
	channel  *data.Channel
	info     tlscontrol.Negotiation
	clientIP netip.Addr
	mtu      int
	lastSent time.Time
	lastRecv time.Time
	frame    []byte // owned by the single outbound writer
}

func runServerSession(ctx context.Context, packets tunnel.PacketConn, session *serverSession) error {
	sessionCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(context.Canceled)
	fail := func(err error) {
		if err != nil {
			cancel(err)
		}
	}
	now := time.Now()
	plane := &dataPlane{
		channel: session.channel, info: session.info, clientIP: sessionClientIP(session),
		mtu: session.mtu, lastSent: now, lastRecv: now,
	}
	writeDeadline := session.writeDeadline
	if writeDeadline <= 0 {
		writeDeadline = defaultWriteDeadline
	}
	outbound := make(chan []byte, 4)
	var workers sync.WaitGroup
	workers.Go(func() {
		err := session.link.ReadUntilClosed()
		if sessionCtx.Err() == nil {
			if err == nil {
				err = control.ErrTransport
			}
			fail(err)
		}
	})
	workers.Go(func() {
		plane.readNetwork(sessionCtx, session.mux.Data(), packets, fail)
	})
	workers.Go(func() {
		plane.readTunnel(sessionCtx, packets, outbound, fail)
	})
	workers.Go(func() {
		plane.writeNetwork(sessionCtx, session, outbound, writeDeadline, fail)
	})
	maintenance := time.NewTicker(maintenanceInterval)
	defer maintenance.Stop()

	for {
		select {
		case <-sessionCtx.Done():
			goto shutdown
		case <-session.mux.Done():
			err := session.mux.Err()
			if err == nil {
				err = control.ErrTransport
			}
			fail(err)
		case <-session.mux.Resets():
			fail(ErrRekeyUnsupported)
		case err := <-session.udpErr:
			fail(err)
		case now := <-maintenance.C:
			if plane.expired(now) {
				fail(ErrPeerTimeout)
			}
		}
	}

shutdown:
	// If the server run context was already canceled (parent cancellation,
	// parent deadline, or explicit Close), preserve that shutdown cause over
	// teardown-induced transport errors emitted concurrently by sibling
	// cancel listeners (such as the UDP dispatcher context or owned-socket
	// close). While ctx remains live, worker failures (ErrPeerTimeout,
	// ErrRekeyUnsupported, data.ErrKeyLimit, control.ErrTransport, etc.) are
	// returned unmodified.
	terminal := context.Cause(sessionCtx)
	if ctx.Err() != nil {
		terminal = context.Cause(ctx)
	}
	if terminal == nil {
		terminal = ctx.Err()
	}
	cancel(terminal)
	session.link.Close()
	session.mux.Close()
	_ = session.raw.Close()
	workers.Wait()
	for {
		select {
		case packet := <-outbound:
			if packet != nil {
				clear(packet)
			}
		default:
			return terminal
		}
	}
}

func sessionClientIP(session *serverSession) netip.Addr {
	// The fixed client address is installed as the IPv4 prefix host by
	// EstablishServer and validated again in the server handshake.
	return session.info.Tunnel.IPv4.Addr()
}

func (d *dataPlane) readNetwork(ctx context.Context, inbound <-chan []byte, packets tunnel.PacketConn, fail func(error)) {
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-inbound:
			if packet == nil {
				continue
			}
			now := time.Now()
			d.mu.Lock()
			plain, _, err := d.channel.OpenOwned(packet, now)
			keepalive, deliver, due := false, false, false
			if err == nil {
				keepalive = data.IsKeepalive(plain)
				deliver = !keepalive && validServerInbound(plain, d.mtu, d.clientIP)
				if keepalive || deliver {
					d.lastRecv = now
				}
				due = d.channel.RekeyDue()
			}
			d.mu.Unlock()
			if err != nil {
				clear(packet)
				continue // packet-local data drop; transport/control failures are terminal
			}
			if due {
				clear(packet)
				fail(data.ErrKeyLimit)
				return
			}
			if !keepalive && !deliver {
				clear(packet)
				continue
			}
			if keepalive {
				clear(packet)
				continue
			}
			if err := packets.WritePacket(ctx, plain); err != nil {
				clear(packet)
				if ctx.Err() != nil {
					return
				}
				fail(err)
				return
			}
			clear(packet)
		}
	}
}

func (d *dataPlane) readTunnel(ctx context.Context, packets tunnel.PacketConn, outbound chan<- []byte, fail func(error)) {
	buffer := make([]byte, d.mtu)
	for {
		n, err := packets.ReadPacket(ctx, buffer)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if errors.Is(err, io.ErrShortBuffer) {
				continue
			}
			fail(err)
			return
		}
		if n <= 0 || n > d.mtu || !validServerOutbound(buffer[:n], d.mtu, d.clientIP) {
			continue
		}
		packet := bytes.Clone(buffer[:n])
		select {
		case outbound <- packet:
		case <-ctx.Done():
			clear(packet)
			return
		}
	}
}

func (d *dataPlane) expired(now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.info.PingTimeout > 0 && now.Sub(d.lastRecv) >= d.info.PingTimeout
}

func (d *dataPlane) writeNetwork(ctx context.Context, session *serverSession, outbound <-chan []byte, writeDeadline time.Duration, fail func(error)) {
	keepalive := []byte(data.Keepalive)
	ticker := time.NewTicker(maintenanceInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case packet := <-outbound:
			if packet == nil {
				continue
			}
			err := d.writePacket(ctx, session.mux, writeDeadline, packet)
			clear(packet)
			if err != nil {
				if ctx.Err() == nil {
					fail(err)
				}
				return
			}
		case now := <-ticker.C:
			d.mu.Lock()
			pingDue := d.info.PingInterval > 0 && now.Sub(d.lastSent) >= d.info.PingInterval
			d.mu.Unlock()
			if pingDue {
				if err := d.writePacket(ctx, session.mux, writeDeadline, keepalive); err != nil {
					if ctx.Err() == nil {
						fail(err)
					}
					return
				}
			}
		}
	}
}

func (d *dataPlane) writePacket(ctx context.Context, mux *control.Mux, writeDeadline time.Duration, plain []byte) error {
	// The write gate, sealing and transport write share one finite deadline.
	// A timed-out write is terminal so a partial TCP frame or packet ID is
	// never reused.
	writeCtx, cancel := context.WithTimeout(ctx, writeDeadline)
	defer cancel()
	d.mu.Lock()
	if d.channel.RekeyDue() {
		d.mu.Unlock()
		return data.ErrKeyLimit
	}
	if d.frame == nil {
		d.frame = make([]byte, 0, d.mtu+data.Overhead)
	}
	packet, err := d.channel.SealInto(d.frame[:0], plain)
	d.mu.Unlock()
	if err != nil {
		return err
	}
	if err := mux.Write(writeCtx, packet); err != nil {
		return err
	}
	d.mu.Lock()
	d.lastSent = time.Now()
	d.frame = packet[:0]
	d.mu.Unlock()
	return nil
}

func validServerInbound(packet []byte, mtu int, clientIP netip.Addr) bool {
	if len(packet) < 20 || len(packet) > mtu || packet[0]>>4 != 4 || !data.IsIP(packet) {
		return false
	}
	var source [4]byte
	copy(source[:], packet[12:16])
	return netip.AddrFrom4(source) == clientIP
}

func validServerOutbound(packet []byte, mtu int, clientIP netip.Addr) bool {
	if len(packet) < 20 || len(packet) > mtu || packet[0]>>4 != 4 || !data.IsIP(packet) {
		return false
	}
	var destination [4]byte
	copy(destination[:], packet[16:20])
	return netip.AddrFrom4(destination) == clientIP
}
