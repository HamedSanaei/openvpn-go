package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/wire"
)

const (
	defaultMaxPending      = 32
	maxServerPending       = 512
	defaultAdmissionRate   = 200
	defaultAdmissionBurst  = 64
	maxAdmissionRate       = 100_000
	maxAdmissionBurst      = 4096
	maxTrackedAdmissionIPs = 1024
	cookieBucketSeconds    = 15
	maxHandshakeTimeout    = 60 * time.Second
	defaultRekeyInterval   = time.Hour
)

// ControlMode selects outer protection for the inbound TLS control channel.
type ControlMode uint8

const (
	ControlPlain      ControlMode = ControlMode(control.Plain)
	ControlTLSAuth    ControlMode = ControlMode(control.TLSAuth)
	ControlTLSCrypt   ControlMode = ControlMode(control.TLSCrypt)
	ControlTLSCryptV2 ControlMode = ControlMode(control.TLSCryptV2)
)

// KeyDirection selects the directional key slots for tls-auth.
type KeyDirection uint8

const (
	KeyBidirectional KeyDirection = KeyDirection(control.Bidirectional)
	KeyDirection0    KeyDirection = KeyDirection(control.Direction0)
	KeyDirection1    KeyDirection = KeyDirection(control.Direction1)
)

// ControlProtection configures optional outer control-channel protection for
// an inbound server. For ControlTLSAuth and ControlTLSCrypt, Key contains an
// OpenVPN Static key V1 block. For ControlTLSCryptV2, Key contains an
// "OpenVPN tls-crypt-v2 server key" PEM block.
type ControlProtection struct {
	Mode      ControlMode
	Key       []byte
	Digest    string
	Direction KeyDirection
}

// CookiePolicy selects how stateless UDP cookies defend pre-authentication
// admission. The zero value (CookieAuto) activates stateless cookies when
// pending handshakes reach half of the configured pending budget.
type CookiePolicy uint8

const (
	CookieAuto CookiePolicy = iota
	CookieForced
	CookieDisabled
)

func serverControlConfig(cfg Config) (control.ServerProtection, error) {
	if cfg.CookiePolicy > CookieDisabled {
		return control.ServerProtection{}, ErrConfig
	}
	mode := control.Mode(cfg.Control.Mode)
	if mode > control.TLSCryptV2 {
		return control.ServerProtection{}, ErrConfig
	}
	dir := control.Direction(cfg.Control.Direction)
	if dir > control.Direction1 {
		return control.ServerProtection{}, ErrConfig
	}
	digest := strings.ToUpper(cfg.Control.Digest)
	prot, err := control.NewServerProtection(mode, dir, digest, cfg.Control.Key)
	if err != nil {
		return control.ServerProtection{}, ErrConfig
	}
	return prot, nil
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) allow(now time.Time, rate, burst float64) bool {
	if b.last.IsZero() {
		b.tokens = burst
		b.last = now
	} else if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens = min(burst, b.tokens+dt*rate)
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

type ipBucketEntry struct {
	ip     netip.Addr
	bucket tokenBucket
}

// admissionLimiter bounds concurrent pre-authentication handshakes and initial
// connection rates with strictly bounded O(1) memory per server instance.
type admissionLimiter struct {
	mu           sync.Mutex
	maxPending   int
	pending      int
	peakPending  int
	rateLimited  uint64
	pendingFull  uint64
	globalRate   float64
	globalBurst  float64
	perIPRate    float64
	perIPBurst   float64
	global       tokenBucket
	preAuth      tokenBucket
	udpFloat     tokenBucket
	ipIndex      map[netip.Addr]int
	ipRing       []ipBucketEntry
	evictCursor  int
	cookiePolicy CookiePolicy
}

func newAdmissionLimiter(cfg Config, maxSessions int) (*admissionLimiter, error) {
	if cfg.MaxPending < 0 || cfg.MaxPending > maxServerPending {
		return nil, ErrConfig
	}
	if cfg.MaxAdmissionsPerSec < 0 || cfg.MaxAdmissionsPerSec > maxAdmissionRate {
		return nil, ErrConfig
	}
	if cfg.AdmissionBurst < 0 || cfg.AdmissionBurst > maxAdmissionBurst {
		return nil, ErrConfig
	}
	if cfg.HandshakeTimeout < 0 || cfg.HandshakeTimeout > maxHandshakeTimeout {
		return nil, ErrConfig
	}
	maxPending := cfg.MaxPending
	if maxPending == 0 {
		maxPending = min(max(maxSessions*2, 4), defaultMaxPending)
	}
	rate := cfg.MaxAdmissionsPerSec
	if rate == 0 {
		rate = defaultAdmissionRate
	}
	burst := cfg.AdmissionBurst
	if burst == 0 {
		burst = max(defaultAdmissionBurst, maxPending*2)
	}
	perIPRate := float64(rate)
	perIPBurst := float64(burst)
	if rate > 16 {
		perIPRate = max(8, float64(rate)/2)
	}
	if burst > 16 {
		perIPBurst = max(16, float64(burst)/2)
	}
	return &admissionLimiter{
		maxPending:   maxPending,
		globalRate:   float64(rate),
		globalBurst:  float64(burst),
		perIPRate:    perIPRate,
		perIPBurst:   perIPBurst,
		ipIndex:      make(map[netip.Addr]int, 32),
		cookiePolicy: cfg.CookiePolicy,
	}, nil
}

func (a *admissionLimiter) allowRate(remote net.Addr, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.global.allow(now, a.globalRate, a.globalBurst) {
		a.rateLimited++
		return false
	}
	if ip, ok := remoteIP(remote); ok {
		if !a.allowIPLocked(ip, now) {
			a.rateLimited++
			return false
		}
	}
	return true
}

// allowPreAuth bounds global pre-verification cryptographic work (HMAC/AEAD/v2
// unwrap) for protected UDP packets before OpenInitial without touching the
// verified per-IP table or double-spending the verified global token.
func (a *admissionLimiter) allowPreAuth(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.preAuth.allow(now, a.globalRate, a.globalBurst) {
		a.rateLimited++
		return false
	}
	return true
}

// allowUDPFloat bounds unbound DATA_V2 migration-candidate admission with an
// independent server-wide token bucket using the configured admission rate and
// burst. It does not touch the verified per-IP table or initial admission
// budgets.
func (a *admissionLimiter) allowUDPFloat(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.udpFloat.allow(now, a.globalRate, a.globalBurst)
}

// allowVerifiedIP enforces the per-IP admission limit after a protected UDP
// packet passes outer cryptographic authentication.
func (a *admissionLimiter) allowVerifiedIP(remote net.Addr, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if ip, ok := remoteIP(remote); ok {
		if !a.allowIPLocked(ip, now) {
			a.rateLimited++
			return false
		}
	}
	return true
}

func (a *admissionLimiter) allowIPLocked(ip netip.Addr, now time.Time) bool {
	if idx, ok := a.ipIndex[ip]; ok {
		return a.ipRing[idx].bucket.allow(now, a.perIPRate, a.perIPBurst)
	}
	entry := ipBucketEntry{ip: ip}
	allowed := entry.bucket.allow(now, a.perIPRate, a.perIPBurst)
	if len(a.ipRing) < maxTrackedAdmissionIPs {
		idx := len(a.ipRing)
		a.ipRing = append(a.ipRing, entry)
		a.ipIndex[ip] = idx
		return allowed
	}
	// Fixed-size ring eviction guarantees bounded memory under spoofed IP floods.
	slot := a.evictCursor
	a.evictCursor = (a.evictCursor + 1) % maxTrackedAdmissionIPs
	delete(a.ipIndex, a.ipRing[slot].ip)
	a.ipRing[slot] = entry
	a.ipIndex[ip] = slot
	return allowed
}

func (a *admissionLimiter) shouldUseCookie() bool {
	if a.cookiePolicy == CookieDisabled {
		return false
	}
	if a.cookiePolicy == CookieForced {
		return true
	}
	a.mu.Lock()
	pending := a.pending
	a.mu.Unlock()
	threshold := max(1, a.maxPending/2)
	return pending >= threshold
}

func (a *admissionLimiter) tryAcquirePending() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.pending >= a.maxPending {
		a.pendingFull++
		return false
	}
	a.pending++
	a.peakPending = max(a.peakPending, a.pending)
	return true
}

func (a *admissionLimiter) releasePending() {
	a.mu.Lock()
	if a.pending > 0 {
		a.pending--
	}
	a.mu.Unlock()
}

func (a *admissionLimiter) stats() (pending, peakPending, trackedIPs int, rateLimited, pendingFull uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.pending, a.peakPending, len(a.ipRing), a.rateLimited, a.pendingFull
}

func remoteIP(addr net.Addr) (netip.Addr, bool) {
	switch v := addr.(type) {
	case *net.UDPAddr:
		if ap := v.AddrPort(); ap.IsValid() {
			return ap.Addr().Unmap(), true
		}
	case *net.TCPAddr:
		if ap := v.AddrPort(); ap.IsValid() {
			return ap.Addr().Unmap(), true
		}
	}
	if addr == nil {
		return netip.Addr{}, false
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return netip.Addr{}, false
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return parsed.Unmap(), true
}

// cookieEngine computes and verifies stateless HMAC-SHA256 session-ID cookies
// bound to the remote endpoint address, client session ID, and a 15-second
// time bucket. No per-client state is retained while waiting for verification.
type cookieEngine struct {
	mu     sync.RWMutex
	secret [32]byte
}

func newCookieEngine() (*cookieEngine, error) {
	c := &cookieEngine{}
	if _, err := rand.Read(c.secret[:]); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *cookieEngine) clear() {
	c.mu.Lock()
	clear(c.secret[:])
	c.mu.Unlock()
}

func (c *cookieEngine) generate(remote net.Addr, clientSID wire.SessionID, now time.Time) (wire.SessionID, uint64) {
	bucket := uint64(max(0, now.Unix())) / cookieBucketSeconds
	return c.compute(remote, clientSID, bucket), bucket
}

func (c *cookieEngine) verify(remote net.Addr, clientSID, candidate wire.SessionID, now time.Time) (uint64, bool) {
	if clientSID == (wire.SessionID{}) || candidate == (wire.SessionID{}) {
		return 0, false
	}
	bucket := uint64(max(0, now.Unix())) / cookieBucketSeconds
	for i := range uint64(2) {
		if i > bucket {
			break
		}
		b := bucket - i
		want := c.compute(remote, clientSID, b)
		if hmac.Equal(candidate[:], want[:]) {
			return b, true
		}
	}
	return 0, false
}

func (c *cookieEngine) compute(remote net.Addr, clientSID wire.SessionID, bucket uint64) wire.SessionID {
	c.mu.RLock()
	secret := c.secret
	c.mu.RUnlock()
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], bucket)
	mac := hmac.New(sha256.New, secret[:])
	mac.Write(buf[:])
	if remote != nil {
		mac.Write([]byte(remote.Network()))
		mac.Write([]byte{0})
		mac.Write([]byte(remote.String()))
	}
	mac.Write([]byte{0})
	mac.Write(clientSID[:])
	sum := mac.Sum(nil)
	var sid wire.SessionID
	copy(sid[:], sum[:len(sid)])
	if sid == (wire.SessionID{}) {
		sid[0] = 1
	}
	return sid
}
