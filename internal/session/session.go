package session

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/data"
	"github.com/hamedsanaei/openvpn-go/internal/mss"
	"github.com/hamedsanaei/openvpn-go/internal/observability"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/transport"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	rekeyOverlap     = 30 * time.Second
	writeDeadline    = 5 * time.Second
	defaultTunnelMTU = 1500
)

// effectiveTunnelMTU applies the frame/reassembly bound already present in
// mtu, an optional explicit local cap, and an authenticated pushed MTU. The
// 1500 default applies only when neither a local nor a pushed value exists.
func effectiveTunnelMTU(mtu, configured, pushed int) int {
	if configured != 0 {
		mtu = min(mtu, configured)
	}
	if pushed != 0 {
		return min(mtu, pushed)
	}
	if configured == 0 {
		return min(mtu, defaultTunnelMTU)
	}
	return mtu
}

// applyTunnelMTU keeps the accepted negotiation and the public packet ceiling
// on the same effective value.
func applyTunnelMTU(info *tlscontrol.Negotiation, frameMTU, configuredMTU int) error {
	mtu := effectiveTunnelMTU(frameMTU, configuredMTU, int(info.Tunnel.MTU))
	info.Tunnel.MTU = uint16(mtu)
	if info.Tunnel.IPv6.IsValid() && mtu < 1280 {
		return tlscontrol.ErrNegotiation
	}
	info.PacketMTU = mtu
	return nil
}

var ErrRekey = errors.New("OpenVPN data rekey failed")

// DropStats separates authenticated receive-side rejection reasons from queue
// and early-rekey drops. Keepalives and incomplete fragment assembly are not
// packet drops.
type DropStats struct {
	InvalidPayloadDrops   uint64
	OversizedPayloadDrops uint64
	IPv6PolicyDrops       uint64
	FragmentRejectedDrops uint64
	FragmentExpiredDrops  uint64
	FragmentOverflowDrops uint64
	ControlLaneOverflow   uint64
	TransportShortBuffer  uint64
	TransportOversize     uint64
	TransportEmpty        uint64
	MalformedHeader       uint64
	UnexpectedDataFormat  uint64
}

type Options struct {
	SessionTimeout   time.Duration
	InactiveTimeout  time.Duration
	InactiveBytes    uint64
	ReplayPolicy     data.ReplayPolicy
	TLS              tlscontrol.Options
	Protection       control.Protection
	MaxPacketSize    int
	RekeyInterval    time.Duration
	RekeyBytes       uint64
	RekeyPackets     uint64
	HandshakeLimit   time.Duration
	TunnelMTU        int
	MSSFix           tunnel.MSSFix
	FragmentSize     int
	ReceiveQueueSize int
	AcquireHandshake func(context.Context) (func(), error)
}

// Session owns one authenticated OpenVPN link. Control generations share its
// transport, while current and retiring data generations have separate replay
// and nonce state.
type Session struct {
	opts   Options
	raw    transport.PacketConn
	mux    *control.Mux
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	inbound               chan []byte
	inboundQueue          observability.Queue
	earlyDrops            atomic.Uint64
	keyExhausted          atomic.Bool
	invalidPayloadDrops   atomic.Uint64
	oversizedPayloadDrops atomic.Uint64
	ipv6PolicyDrops       atomic.Uint64
	fragmentRejectedDrops atomic.Uint64
	fragmentOverflowDrops atomic.Uint64
	writeGate             chan struct{}
	writeBuffer           []byte                // Accessed only by the write gate owner.
	plainBuffer           []byte                // Accessed only by the write gate owner.
	writeLimit            control.WriteDeadline // Accessed only by the write gate owner.
	rotate                chan struct{}
	notify                sync.Once
	packetMTU             int
	mssMTU                int
	fragments             *fragmenter

	mu                       sync.Mutex
	channel                  *data.Channel
	link                     *tlscontrol.Link
	info                     tlscontrol.Negotiation
	keyID                    uint8
	expiry                   *sessionExpiry
	lastSent                 time.Time
	lastRecv                 time.Time
	rekeys                   *rekeyHistory
	rate                     keyConsumptionRate
	awaitingPeerKey          bool
	retiringReceiveExhausted bool
	timedRekeyAfter          time.Time

	terminal error
	closeErr error
}

// Open authenticates the initial session. On success the session owns raw.
// On failure the caller still owns raw and may close it.
func Open(ctx context.Context, raw transport.PacketConn, opts Options) (*Session, error) {
	udp := strings.HasPrefix(opts.TLS.Network, "udp")
	frameLimit, mtu, fragments, err := packetBudget(raw, opts, udp)
	if err != nil {
		return nil, err
	}
	mssMTU, ok := opts.MSSMTU()
	if !ok {
		return nil, tlscontrol.ErrNegotiation
	}
	if fragments != nil && opts.MSSFix.Mode != tunnel.MSSFixed {
		// Account for the optional marker inside the aligned chunk.
		mssMTU = min(mssMTU, fragments.chunkSize-framingOverhead(opts.TLS.Framing))
	}
	configuredMTU := opts.TunnelMTU != 0
	opts.TLS.AdvertiseFragment = fragments != nil
	if configuredMTU || mtu < defaultTunnelMTU {
		opts.TLS.TunnelMTU = mtu
	} else {
		opts.TLS.TunnelMTU = defaultTunnelMTU
	}
	// Soft-reset rekeys reuse this initial key-method proposal and the
	// previously accepted push. They do not renegotiate a live MTU, so the
	// effective ceiling stays stable across data generations.
	mux, err := control.NewMuxForDataFormat(raw, opts.Protection, frameLimit, udp, opts.ReceiveQueueSize, opts.TLS.FixedDataV1)
	if err != nil {
		return nil, err
	}
	var stream *control.Stream
	opened := false
	defer func() {
		if !opened {
			if stream != nil {
				stream.Close()
			}
			mux.Close()
			opts.TLS.Auth.Clear()
		}
	}()
	observability.Enter(ctx, observability.PhaseResetACK)
	stream, err = mux.StartInitial()
	if err != nil {
		return nil, err
	}
	link, err := tlscontrol.Establish(ctx, stream, opts.TLS, nil)
	if err != nil {
		return nil, err
	}
	// Authentication retry state is scoped to the initial establishment
	// sequence. Soft-reset rekeys reuse the link token or reacquire fresh
	// credentials through the normal handshake policy.
	opts.TLS.AuthRetry = nil
	observability.Enter(ctx, observability.PhaseDataSetup)
	if err := applyTunnelMTU(&link.Info, mtu, opts.TunnelMTU); err != nil {
		return nil, err
	}
	mtu = link.Info.PacketMTU
	opts.TunnelMTU = int(link.Info.Tunnel.MTU)
	observability.Enter(ctx, observability.PhaseKeyDerivation)
	keys, err := link.DataKeys()
	if err != nil {
		return nil, err
	}
	observability.Enter(ctx, observability.PhaseDataSetup)
	ch, err := data.NewChannelWithReplay(link.Info.PeerID, udp, keys, link.Info.DataV1, opts.ReplayPolicy)
	if err != nil {
		return nil, err
	}
	ch.SetRekeyThresholds(opts.RekeyBytes, opts.RekeyPackets)
	lifetime, cancel := context.WithCancel(context.Background())
	now := time.Now()
	s := &Session{
		opts: opts, raw: raw, mux: mux, ctx: lifetime, cancel: cancel, done: make(chan struct{}),
		inbound: make(chan []byte, cap(mux.Data())), writeGate: make(chan struct{}, 1), rotate: make(chan struct{}, 1),
		channel: ch, link: link, packetMTU: mtu, fragments: fragments, info: link.Info, lastSent: now, lastRecv: now,
		mssMTU: min(mssMTU, mtu),
	}
	s.expiry = newSessionExpiry(now, &opts, &link.Info)
	s.rate.observe(now, ch.KeyUsage(), opts.HandshakeLimit)
	mux.Expect(stream, data.NextKeyID(ch.KeyID()))
	opened = true
	go s.run(link)
	return s, nil
}

// ValidatePacketBudget checks the known frame and tunnel limits before dialing.
// The connected adapter can impose a smaller runtime limit.
func ValidatePacketBudget(opts Options, udp bool) error {
	_, _, _, err := packetBudget(nil, opts, udp)
	return err
}

// packetBudget computes the outer frame limit and the local whole-packet MTU.
func packetBudget(raw transport.PacketConn, opts Options, udp bool) (int, int, *fragmenter, error) {
	frameLimit := opts.MaxPacketSize
	if conn, ok := raw.(interface{ PacketSizeLimit() int }); ok {
		if limit := conn.PacketSizeLimit(); limit > 0 {
			frameLimit = min(frameLimit, limit)
		}
	}
	extra := framingOverhead(opts.TLS.Framing)
	mtu := frameLimit - data.Overhead - extra
	var fragments *fragmenter
	if opts.FragmentSize != 0 {
		limit := min(opts.FragmentSize, frameLimit)
		if !udp || opts.FragmentSize < 256 || opts.FragmentSize > 65507 || limit < fragmentHeaderSize+data.Overhead+68+extra {
			return 0, 0, nil, tlscontrol.ErrNegotiation
		}
		fragments = &fragmenter{chunkSize: (limit - fragmentHeaderSize - data.Overhead) &^ 3, framing: opts.TLS.Framing}
		mtu = min(opts.MaxPacketSize, fragments.chunkSize*maxFragments-extra)
	}
	if opts.TunnelMTU != 0 {
		mtu = min(mtu, opts.TunnelMTU)
	}
	if mtu < 68 {
		return 0, 0, nil, tlscontrol.ErrNegotiation
	}
	return frameLimit, mtu, fragments, nil
}

func (s *Session) Info() (tlscontrol.Negotiation, uint8) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.info, s.keyID
}

func (s *Session) Done() <-chan struct{} { return s.done }

// TunnelUpdates is scoped to this authenticated connection, including rekeys.
func (s *Session) TunnelUpdates() <-chan tunnel.Configuration {
	info, _ := s.Info()
	return info.TunnelUpdates()
}

func (s *Session) QueueStats() (observability.QueueStats, observability.QueueStats) {
	return s.mux.DataQueueStats(), s.inboundQueue.Stats()
}

func (s *Session) EarlyRekeyDrops() uint64 { return s.earlyDrops.Load() }

func (s *Session) DropStats() DropStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := DropStats{
		InvalidPayloadDrops:   s.invalidPayloadDrops.Load(),
		OversizedPayloadDrops: s.oversizedPayloadDrops.Load(),
		IPv6PolicyDrops:       s.ipv6PolicyDrops.Load(),
		FragmentRejectedDrops: s.fragmentRejectedDrops.Load(),
		FragmentOverflowDrops: s.fragmentOverflowDrops.Load(),
	}
	if s.fragments != nil {
		stats.FragmentExpiredDrops = s.fragments.expired
	}
	if s.mux != nil {
		mux := s.mux.DropStats()
		stats.ControlLaneOverflow = mux.ControlLaneOverflow
		stats.TransportShortBuffer = mux.TransportShortBuffer
		stats.TransportOversize = mux.TransportOversize
		stats.TransportEmpty = mux.TransportEmpty
		stats.MalformedHeader = mux.MalformedHeader
		stats.UnexpectedDataFormat = mux.UnexpectedDataFormat
	}
	return stats
}

// CleanupError is stable after Done closes.
func (s *Session) CleanupError() error {
	select {
	case <-s.done:
		return s.closeErr
	default:
		return nil
	}
}

// Err returns the stable shutdown cause once the session has finished.
func (s *Session) Err() error {
	select {
	case <-s.done:
		return s.terminal
	default:
		return nil
	}
}

func (s *Session) Close() error {
	s.cancel()
	<-s.done
	return s.closeErr
}

// CloseGracefully makes one bounded attempt to notify a negotiated UDP peer.
func (s *Session) CloseGracefully() error {
	s.notify.Do(func() {
		s.mu.Lock()
		link := s.link
		s.mu.Unlock()
		if link == nil || !link.Info.ExitNotify || s.ctx.Err() != nil {
			return
		}
		ctx, cancel := context.WithTimeout(s.ctx, 250*time.Millisecond)
		defer cancel()
		_ = link.NotifyExit(ctx)
	})
	return s.Close()
}

func (s *Session) ReadPacket(ctx context.Context, dst []byte) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	select {
	case <-s.done:
		return 0, s.terminalError()
	case <-ctx.Done():
		return 0, ctx.Err()
	case packet := <-s.inbound:
		defer clear(packet)
		if err := s.ctx.Err(); err != nil {
			return 0, net.ErrClosed
		}
		if len(packet) > len(dst) {
			return 0, io.ErrShortBuffer
		}
		return copy(dst, packet), nil
	}
}

func (s *Session) WritePacket(ctx context.Context, packet []byte) error {
	if len(packet) > s.packetMTU {
		return tunnel.ErrMTUExceeded
	}
	if !data.IsIP(packet) {
		return tunnel.ErrInvalidPacket
	}
	if s.mssMTU != 0 {
		if clamped, changed := mss.ClampCopy(packet, s.mssMTU); changed {
			defer clear(clamped)
			packet = clamped
		}
	}
	return s.write(ctx, packet, false)
}

func (s *Session) terminalError() error {
	if s.terminal != nil {
		return s.terminal
	}
	return net.ErrClosed
}

func (s *Session) acquireWriteGate(ctx context.Context) (time.Duration, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	select {
	case <-s.done:
		return 0, s.terminalError()
	case <-s.ctx.Done():
		return 0, context.Canceled
	default:
	}
	select {
	case s.writeGate <- struct{}{}:
		return writeDeadline, nil
	default:
	}
	started := time.Now()
	timer := time.NewTimer(writeDeadline)
	defer timer.Stop()
	select {
	case s.writeGate <- struct{}{}:
		remaining := writeDeadline - time.Since(started)
		if remaining <= 0 {
			<-s.writeGate
			return 0, context.DeadlineExceeded
		}
		return remaining, nil
	case <-timer.C:
		return 0, context.DeadlineExceeded
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-s.ctx.Done():
		return 0, context.Canceled
	case <-s.done:
		return 0, s.terminalError()
	}
}

func (s *Session) write(ctx context.Context, plain []byte, onlyIdle bool) error {
	remaining, err := s.acquireWriteGate(ctx)
	if err != nil {
		return err
	}
	defer func() { <-s.writeGate }()
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.ctx.Err() != nil {
		return context.Canceled
	}

	// Serialize sealing and transport writes together. Otherwise a
	// concurrent keepalive could overtake the packet it follows on TCP.
	s.mu.Lock()
	if s.channel == nil || s.ctx.Err() != nil {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if onlyIdle && (s.info.PingInterval <= 0 || time.Since(s.lastSent) < s.info.PingInterval) {
		s.mu.Unlock()
		return nil
	}
	if s.info.Tunnel.BlockIPv6 && len(plain) != 0 && plain[0]>>4 == 6 {
		s.mu.Unlock()
		return tunnel.ErrInvalidPacket
	}
	var single []byte
	var packets [][]byte
	if s.fragments != nil {
		packets, err = s.fragments.seal(s.channel, plain)
	} else {
		payload := plain
		extra := framingOverhead(s.opts.TLS.Framing)
		if extra != 0 {
			if cap(s.plainBuffer) < len(plain)+extra {
				s.plainBuffer = make([]byte, len(plain)+extra)
			}
			payload = framePacket(s.opts.TLS.Framing, s.plainBuffer, plain)
		}
		if s.writeBuffer == nil {
			s.writeBuffer = make([]byte, 0, s.packetMTU+data.Overhead+extra)
		}
		single, err = s.channel.SealInto(s.writeBuffer[:0], payload)
		if extra != 0 {
			clear(payload)
		}
		if err == nil {
			s.writeBuffer = single[:0]
		}
	}
	due := s.rekeyDueLocked()
	s.mu.Unlock()
	if due {
		s.requestRekey()
	}
	if err != nil {
		if errors.Is(err, data.ErrKeyLimit) {
			s.keyExhausted.Store(true)
			s.cancel()
		}
		return err
	}
	writeCtx, err := s.writeLimit.Arm(ctx, s.ctx, remaining)
	if err != nil {
		return err
	}
	if packets == nil {
		err = s.mux.Write(writeCtx, single)
	} else {
		for _, packet := range packets {
			if err = s.mux.Write(writeCtx, packet); err != nil {
				break
			}
		}
	}
	s.writeLimit.Disarm()
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.lastSent = time.Now()
	if !onlyIdle && s.expiry != nil {
		s.expiry.activity(s.lastSent, len(plain))
	}
	s.mu.Unlock()
	return nil
}

func (s *Session) requestRekey() {
	select {
	case s.rotate <- struct{}{}:
	default:
	}
}

func (s *Session) receive(wrapped []byte) error {
	now := time.Now()
	s.mu.Lock()
	packet, epoch, err := s.channel.OpenOwned(wrapped, now)
	keepalive, validIP := false, false
	if err == nil {
		// Authentication on the current key is the peer-key activation signal.
		// Inner payload validity only controls liveness and delivery.
		s.recordRekeyPeerDataLocked(epoch)
		if s.awaitingPeerKey {
			if epoch == s.channel.KeyUsage().Epoch {
				s.channel.ShortenRetiringOverlap(now.Add(rekeyOverlap))
				s.awaitingPeerKey, s.retiringReceiveExhausted = false, false
				if !s.timedRekeyAfter.IsZero() {
					s.timedRekeyAfter = now.Add(s.opts.RekeyInterval)
				}
			} else if s.channel.RetiringReceiveExhausted() {
				s.retiringReceiveExhausted = true
			}
		}
		keepalive = data.IsKeepalive(packet)
		fragmentOutcome := fragmentDelivered
		// Some legacy peers also send bare encrypted keepalives.
		if !keepalive && s.fragments != nil {
			packet, fragmentOutcome = s.fragments.open(wrapped, packet, epoch, s.packetMTU, now)
			switch fragmentOutcome {
			case fragmentRejected:
				s.fragmentRejectedDrops.Add(1)
			case fragmentOverflow:
				s.fragmentOverflowDrops.Add(1)
			}
			keepalive = data.IsKeepalive(packet)
		} else if !keepalive && s.opts.TLS.Framing != "" {
			packet = unframePacket(s.opts.TLS.Framing, packet)
			keepalive = data.IsKeepalive(packet)
		}
		if keepalive {
			s.lastRecv = now
		} else if fragmentOutcome != fragmentIncomplete && fragmentOutcome != fragmentRejected &&
			fragmentOutcome != fragmentOverflow {
			switch {
			case len(packet) > s.packetMTU:
				s.oversizedPayloadDrops.Add(1)
			case !data.IsIP(packet):
				s.invalidPayloadDrops.Add(1)
			case s.info.Tunnel.BlockIPv6 && packet[0]>>4 == 6:
				s.ipv6PolicyDrops.Add(1)
			default:
				validIP = true
				s.lastRecv = now
			}
		}
	}
	due := err == nil && s.rekeyDueLocked()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if due {
		s.requestRekey()
	}
	if keepalive || !validIP {
		clear(packet)
		return nil
	}
	if s.mssMTU != 0 {
		mss.Clamp(packet, s.mssMTU)
	}
	select {
	case s.inbound <- packet:
		s.inboundQueue.Observe(max(1, len(s.inbound)))
	default:
		s.inboundQueue.Drop(cap(s.inbound))
		clear(packet)
	}
	return nil
}
