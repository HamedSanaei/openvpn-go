//go:build linux

package interop_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/transport"
)

// The kernel supplies the inner IP/UDP headers for a real TUN client. A
// connected UDP socket filters the reply tuple. Restore that known tuple for
// the shared driver's sequence, window, size and source checks.
type communityLoadSocket struct {
	transport.PacketConn
	reply [28]byte
}

func (s communityLoadSocket) WritePacket(ctx context.Context, p []byte) error {
	return s.PacketConn.WritePacket(ctx, p[28:])
}

func (s communityLoadSocket) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	n, err := s.PacketConn.ReadPacket(ctx, dst[28:])
	if err != nil {
		return 0, err
	}
	copy(dst, s.reply[:])
	return n + 28, nil
}

func connectCommunityLoadPeer(t *testing.T, peer, network string, pki testkit.PKI, port uint16, i int) loadTunnel {
	t.Helper()
	dev := fmt.Sprintf("tunload%04d", i)
	profile := nativeClientProfile(pki, pki, network, port, dev, "1.3", "AES-256-GCM") + "reneg-sec 0\n"
	proc := launchNativeClientProcess(t, peer, profile, dev, "--connect-retry-max", "1")
	push := parseNativePushReply(t, waitNativeConnected(t, proc, 10*time.Second))
	if !push.ip4.Is4() || push.gw4 != serverLoadEcho.Addr() || push.topology != "subnet" {
		t.Fatal("unexpected assignment to Community load peer")
	}
	// This workload leases IPv4 only. Suppress automatic IPv6 link-local
	// traffic before bringing up this disposable interface, or DAD packets
	// appear as genuine server source-ownership drops during measurement.
	adapterIP(t, "link", "set", "dev", dev, "addrgenmode", "none")
	configureLinkFromPush(t, dev, push)
	dialer := net.Dialer{
		LocalAddr: &net.UDPAddr{IP: push.ip4.AsSlice(), Port: 26618},
		Control: func(_, _ string, conn syscall.RawConn) error {
			var bindErr error
			if err := conn.Control(func(fd uintptr) { bindErr = syscall.BindToDevice(int(fd), dev) }); err != nil {
				return err
			}
			return bindErr
		},
	}
	conn, err := (transport.SocketDialer{}).WithDialContext(dialer.DialContext).DialPacket(t.Context(), "udp4", serverLoadEcho.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	app := communityLoadSocket{PacketConn: conn}
	copy(app.reply[:], ipv4UDP(serverLoadEcho.Addr().AsSlice(), push.ip4.AsSlice(), serverLoadEcho.Port(), 26618, nil))
	return loadTunnel{
		app: app, managedAddress: func() netip.Addr { return push.ip4 },
		managedStatus: func() (client.Stats, bool) {
			select {
			case <-proc.exited:
				return client.Stats{}, true
			default:
				return client.Stats{}, false
			}
		},
	}
}
