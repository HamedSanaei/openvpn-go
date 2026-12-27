package profile

import (
	"crypto/tls"
	"strconv"
	"strings"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/control"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const maxFields = 4
const profileRetryMaximum = 300 * time.Second

type directive struct {
	min, max   int
	connection bool
	inline     bool
	class      directiveClass
	legacy     legacyImport
	apply      func(*parser, location, []string) error
}

type directiveClass uint8

const (
	core directiveClass = iota
	compatHint
	inertDNSHook
	compatCore
	legacyLZO
	stubFraming
	legacyFragment
	classicOnly
	blocked
)

func (d directive) enabled(policy importPolicy) bool {
	switch d.class {
	case compatHint, inertDNSHook, compatCore, legacyLZO:
		return policy.AllowCompatHints && (policy.legacy == 0 || d.legacy&policy.legacy != 0) ||
			(d.class == compatCore || d.class == legacyLZO) && policy.AllowLegacyUDPFragmentation ||
			d.class == legacyLZO && policy.AllowStubFraming
	case stubFraming:
		return policy.AllowStubFraming
	case legacyFragment:
		return policy.AllowLegacyUDPFragmentation
	case classicOnly:
		return policy.ClassicKM2
	default:
		return d.class != blocked
	}
}

// The registry is also the allow-list for directive names in diagnostics.
var directives = map[string]directive{
	"client": {}, "tls-client": {}, "pull": {},
	"pull-filter":  {min: 2, max: 2, apply: (*parser).applyPullFilter},
	"route-nopull": {},
	"dev":          {min: 1, max: 1}, "dev-type": {min: 1, max: 1},
	"connection": {}, "remote-random": {},
	"remote": {min: 1, max: 3, connection: true},
	"proto":  {min: 1, max: 1, connection: true}, "port": {min: 1, max: 1, connection: true}, "rport": {min: 1, max: 1, connection: true},
	"ca": {min: 1, max: 1, inline: true}, "cert": {min: 1, max: 1, inline: true}, "key": {min: 1, max: 1, inline: true},
	"peer-fingerprint": {min: 1, max: 1, inline: true}, "crl-verify": {min: 1, max: 1, inline: true},
	"auth-user-pass":   {min: 0, max: 1, inline: true},
	"static-challenge": {min: 2, max: 2}, "auth-retry": {min: 1, max: 1},
	"key-direction": {min: 1, max: 1, connection: true},
	"tls-auth":      {min: 1, max: 2, connection: true, inline: true},
	"tls-crypt":     {min: 1, max: 1, connection: true, inline: true},
	"tls-crypt-v2":  {min: 1, max: 1, connection: true, inline: true},
	"auth":          {min: 1, max: 1},
	"data-ciphers":  {min: 1, max: 1}, "cipher": {min: 1, max: 1},
	"ncp-ciphers":           {min: 1, max: 1, class: classicOnly},
	"data-ciphers-fallback": {min: 1, max: 1, class: classicOnly, apply: (*parser).applyClassicFallback},
	"remote-cert-tls":       {min: 1, max: 1}, "verify-x509-name": {min: 1, max: 2},
	"remote-cert-ku":   {max: tlscontrol.MaxKeyUsages, apply: (*parser).applyTLSPolicy},
	"remote-cert-eku":  {min: 1, max: 1, apply: (*parser).applyTLSPolicy},
	"tls-groups":       {min: 1, max: 1, apply: (*parser).applyTLSPolicy},
	"tls-cipher":       {min: 1, max: 1, apply: (*parser).applyTLSPolicy},
	"tls-cert-profile": {min: 1, max: 1, apply: (*parser).applyTLSPolicy},
	"tls-version-min":  {min: 1, max: 2}, "tls-version-max": {min: 1, max: 1},
	"allow-compression": {min: 1, max: 1},
	"nobind":            {connection: true}, "disable-dco": {},
	"bind": {connection: true}, "local": {min: 1, max: 1, connection: true}, "lport": {min: 1, max: 1, connection: true},
	"connect-timeout": {min: 1, max: 1, connection: true}, "tun-mtu": {min: 1, max: 1, connection: true},
	"mssfix":               {max: 2, connection: true, apply: (*parser).applyMSSFix},
	"server-poll-timeout":  {min: 1, max: 1, connection: true},
	"explicit-exit-notify": {min: 0, max: 1, connection: true},
	"compat-fixed-aead":    {min: 1, max: 1, connection: true}, "compat-fixed-aead-v1": {min: 1, max: 1, connection: true},
	"connect-retry": {min: 1, max: 2}, "connect-retry-max": {min: 1, max: 1},
	"hand-window": {min: 1, max: 1}, "reneg-sec": {min: 1, max: 1},
	"session-timeout": {min: 1, max: 1}, "inactive": {min: 1, max: 2}, "ping-timer-rem": {},
	"reneg-bytes": {min: 1, max: 1}, "reneg-pkts": {min: 1, max: 1}, "reneg-packets": {min: 1, max: 1},
	"auth-nocache": {}, "resolv-retry": {min: 1, max: 1},
	// These advisory directives have historically also been accepted in strict mode.
	"persist-key": {apply: (*parser).applyHint}, "persist-tun": {apply: (*parser).applyHint},
	"verb": {min: 1, max: 1, apply: (*parser).applyHint},

	"mute":                  {min: 1, max: 1, class: compatHint, legacy: legacyPritunl, apply: (*parser).applyHint},
	"push-peer-info":        {class: compatHint, legacy: legacyAccess | legacyPritunl, apply: (*parser).applyHint},
	"fast-io":               {class: compatHint, legacy: legacyExpress, apply: (*parser).applyHint},
	"sndbuf":                {min: 1, max: 1, class: compatHint, legacy: legacyExpress | legacyPritunl, apply: (*parser).applyHint},
	"rcvbuf":                {min: 1, max: 1, class: compatHint, legacy: legacyExpress | legacyPritunl, apply: (*parser).applyHint},
	"route-delay":           {min: 1, max: 1, class: compatHint, legacy: legacyExpress, apply: (*parser).applyHint},
	"route-method":          {min: 1, max: 1, class: compatHint, legacy: legacyExpress, apply: (*parser).applyHint},
	"block-outside-dns":     {class: compatHint, legacy: legacyProton | legacyPritunl, apply: (*parser).applyHint},
	"ping":                  {min: 1, max: 1, class: compatHint, legacy: legacyPritunl, apply: (*parser).applyHint},
	"ping-restart":          {min: 1, max: 1, class: compatHint, legacy: legacyPritunl, apply: (*parser).applyHint},
	"setenv":                {min: 2, max: 2, class: compatHint, legacy: legacyProton | legacyPritunl | legacyAccess, apply: (*parser).applyHint},
	"ignore-unknown-option": {min: 1, max: 1, class: compatHint, legacy: legacyPritunl, apply: (*parser).applyHint},
	"script-security":       {min: 1, max: 1, class: inertDNSHook, legacy: legacyProton, apply: (*parser).applyDNSHook},
	"up":                    {min: 1, max: 1, class: inertDNSHook, legacy: legacyProton, apply: (*parser).applyDNSHook},
	"down":                  {min: 1, max: 1, class: inertDNSHook, legacy: legacyProton, apply: (*parser).applyDNSHook},
	"comp-lzo":              {min: 1, max: 1, class: legacyLZO, legacy: legacyExpress, apply: (*parser).applyFraming},
	"compress":              {min: 1, max: 1, class: stubFraming, apply: (*parser).applyFraming},
	"ns-cert-type":          {min: 1, max: 1, class: compatCore, legacy: legacyExpress},
	"fragment":              {min: 1, max: 1, class: legacyFragment, apply: (*parser).applyFraming},

	"allow-pull-fqdn": {class: blocked}, "askpass": {class: blocked}, "auth-gen-token": {class: blocked},
	"auth-token": {class: blocked}, "auth-user-pass-verify": {class: blocked},
	"capath": {class: blocked}, "cd": {class: blocked}, "compat-mode": {class: blocked},
	"config": {class: blocked}, "dh": {class: blocked},
	"engine": {class: blocked}, "extra-certs": {class: blocked}, "float": {class: blocked},
	"http-proxy": {class: blocked}, "key-method": {class: blocked},
	"management": {class: blocked}, "mode": {class: blocked}, "ncp-disable": {class: blocked},
	"no-replay": {class: blocked}, "pkcs12": {class: blocked},
	"plugin": {class: blocked}, "proto-force": {class: blocked},
	"remote-random-hostname": {class: blocked}, "route-up": {class: blocked},
	"secret": {class: blocked}, "server": {class: blocked}, "server-bridge": {class: blocked},
	"setenv-safe": {class: blocked}, "socks-proxy": {class: blocked},
	"tls-ciphersuites": {class: blocked}, "tls-server": {class: blocked}, "tls-verify": {class: blocked},
	"verify-client-cert": {class: blocked}, "verify-hash": {class: blocked}, "x509-username-field": {class: blocked},
}

func knownLocation(name string, line int) location {
	if _, known := directives[name]; !known {
		name = ""
	}
	return location{line: line, name: name}
}

func (p *parser) apply(loc location, args []string) error {
	switch loc.name {
	case "client":
		p.tlsClient, p.pull = true, true
	case "tls-client":
		p.tlsClient = true
	case "pull":
		p.pull = true
	case "route-nopull":
		p.cfg.PushPolicy.RouteNoPull = true
	case "dev":
		if args[0] != "tun" && !isTunDevice(args[0]) {
			return loc.diagnostic(CodeUnsupported)
		}
		p.device = true
	case "dev-type":
		if args[0] != "tun" {
			return loc.diagnostic(CodeUnsupported)
		}
	case "remote-random":
		p.cfg.RemoteRandom = true
	case "compat-fixed-aead", "compat-fixed-aead-v1":
		if p.opts.legacy != 0 || p.opts.ClassicKM2 {
			return loc.diagnostic(CodeUnsupported)
		}
		return p.applyConnection(loc, args)
	case "ncp-ciphers":
		return p.applyCiphers(loc, args[0])
	case "remote", "proto", "port", "rport", "key-direction", "bind", "nobind", "local", "lport",
		"connect-timeout", "server-poll-timeout", "tun-mtu", "explicit-exit-notify":
		return p.applyConnection(loc, args)
	case "static-challenge":
		return p.applyStaticChallenge(loc, args)
	case "auth-retry":
		return p.applyAuthRetry(loc, args)
	case "auth-user-pass":
		if len(args) == 0 {
			return p.setMaterial(&material{loc: loc})
		}
		fallthrough
	case "ca", "cert", "key", "crl-verify", "peer-fingerprint", "tls-auth", "tls-crypt", "tls-crypt-v2":
		if loc.name == "peer-fingerprint" && strings.Contains(args[0], ":") {
			if _, err := tlscontrol.ParseServerTrust(args, nil); err != nil {
				return loc.diagnostic(CodeValue)
			}
			return p.setMaterial(&material{loc: loc, body: []byte(args[0]), inline: true})
		}
		path, ok := referencePath(args[0])
		if !ok {
			return loc.diagnostic(CodeFile)
		}
		m := &material{loc: loc, path: path}
		if len(args) == 2 {
			direction, ok := keyDirection(args[1])
			if !ok {
				return loc.diagnostic(CodeValue)
			}
			m.direction = direction
		}
		return p.setMaterial(m)
	case "auth":
		digest := strings.ToUpper(args[0])
		if digest == "" || !control.ValidAuthDigest(digest) {
			return loc.diagnostic(CodeUnsupported)
		}
		p.cfg.AuthDigest = digest
	case "data-ciphers", "cipher":
		return p.applyCiphers(loc, args[0])
	case "remote-cert-tls", "ns-cert-type":
		if args[0] != "server" {
			return loc.diagnostic(CodeUnsupported)
		}
		p.cfg.TLS.RequireServerUsage = true
	case "verify-x509-name":
		if p.identity.Mode != "" {
			return loc.diagnostic(CodeConflict)
		}
		name := client.X509Name{Mode: client.X509Subject, Value: args[0]}
		if len(args) == 2 {
			name.Mode = client.X509NameMode(args[1])
		}
		if name.Mode == "" || name.Mode == client.X509CommonNamePrefix || name.Validate() != nil {
			return loc.diagnostic(CodeValue)
		}
		p.identity, p.identityLoc = name, loc
	case "tls-version-min", "tls-version-max":
		return p.applyTLSVersion(loc, args)
	case "allow-compression":
		if args[0] != "no" {
			return loc.diagnostic(CodeUnsupported)
		}
	case "disable-dco":
		// These settings already describe the library's behavior.
	case "auth-nocache":
		p.noCache = loc
	case "resolv-retry":
		n, ok := uintValue(args[0], 8)
		switch {
		case args[0] == "infinite":
			p.cfg.ResolveRetry = client.ResolveUntilDialDeadline
		case ok && n <= 120:
			p.cfg.ResolveRetry = time.Duration(n) * time.Second
		default:
			return loc.diagnostic(CodeValue)
		}
	case "connect-retry":
		initial, ok := seconds(args[0], 1, 300)
		if !ok {
			return loc.diagnostic(CodeValue)
		}
		maximum := profileRetryMaximum
		if len(args) == 2 {
			maximum, ok = seconds(args[1], int(initial/time.Second), 300)
			if !ok {
				return loc.diagnostic(CodeValue)
			}
		}
		p.cfg.Retry.InitialBackoff, p.cfg.Retry.MaxBackoff = initial, maximum
	case "connect-retry-max":
		n, ok := uintValue(args[0], 11)
		if !ok || n == 0 || n > 1024 {
			return loc.diagnostic(CodeValue)
		}
		p.attemptsPerRemote, p.attemptsLocation = int(n), loc
	case "hand-window":
		value, ok := seconds(args[0], 1, 300)
		if !ok {
			return loc.diagnostic(CodeValue)
		}
		p.cfg.HandshakeTimeout = value
	case "ping-timer-rem":
		// The client starts ping timers only after connecting to a remote.
		return p.rememberCompat(loc, loc.name)
	case "session-timeout", "inactive":
		if err := p.rememberCompat(loc, loc.name); err != nil {
			return err
		}
		n, ok := uintValue(args[0], 32)
		if !ok {
			return loc.diagnostic(CodeValue)
		}
		if loc.name == "session-timeout" {
			p.cfg.SessionTimeout = time.Duration(n) * time.Second
			return nil
		}
		p.cfg.InactiveTimeout = time.Duration(n) * time.Second
		if len(args) == 2 {
			value, ok := uintValue(args[1], 64)
			if !ok || n == 0 && value != 0 {
				return loc.diagnostic(CodeValue)
			}
			p.cfg.InactiveBytes = value
		}
	case "reneg-bytes", "reneg-pkts", "reneg-packets":
		value, ok := uintValue(args[0], 64)
		if !ok {
			return loc.diagnostic(CodeValue)
		}
		name, dst := "reneg-pkts", &p.cfg.RekeyPackets
		if loc.name == "reneg-bytes" {
			name, dst = loc.name, &p.cfg.RekeyBytes
		}
		if err := p.rememberCompat(loc, name); err != nil {
			return err
		}
		*dst = value
	case "reneg-sec":
		maximum := 86400
		clampToWeek := p.opts.legacy == legacyPritunl || p.opts.legacy == 0 && p.opts.AllowCompatHints
		switch {
		case clampToWeek:
			maximum = 2592000
		case p.opts.legacy == legacyAccess:
			maximum = 604800
		}
		value, ok := seconds(args[0], 0, maximum)
		if !ok {
			return loc.diagnostic(CodeValue)
		}
		if p.opts.legacy == legacyPritunl {
			if err := p.rememberCompat(loc, loc.name); err != nil {
				return err
			}
		}
		if clampToWeek && value > 7*24*time.Hour {
			value = 7 * 24 * time.Hour
			p.warn(loc)
		}
		p.cfg.RekeyInterval, p.cfg.DisableTimedRekey = value, value == 0
	}
	return nil
}

func (p *parser) applyPullFilter(loc location, args []string) error {
	var action tunnel.PushAction
	switch args[0] {
	case "accept":
		action = tunnel.PushAccept
	case "ignore":
		action = tunnel.PushIgnore
	case "reject":
		action = tunnel.PushReject
	default:
		return loc.diagnostic(CodeValue)
	}
	policy, err := p.cfg.PushPolicy.WithPullFilter(action, args[1])
	if err == tunnel.ErrPullFilterLimit {
		return loc.diagnostic(CodeLimit)
	}
	if err != nil {
		return loc.diagnostic(CodeValue)
	}
	p.cfg.PushPolicy = policy
	return nil
}

func seconds(value string, minimum, maximum int) (time.Duration, bool) {
	n, ok := uintValue(value, 32)
	return time.Duration(n) * time.Second, ok && n >= uint64(minimum) && n <= uint64(maximum)
}

func (p *parser) warn(loc location) {
	p.warnings = append(p.warnings, *loc.diagnostic(CodeIgnored))
}

func (p *parser) applyTLSVersion(loc location, args []string) error {
	version := tls.VersionTLS12
	switch args[0] {
	case "1.2":
	case "1.3":
		version = tls.VersionTLS13
	default:
		return loc.diagnostic(CodeUnsupported)
	}
	if len(args) == 2 && args[1] != "or-highest" {
		return loc.diagnostic(CodeValue)
	}
	if loc.name == "tls-version-min" {
		p.cfg.TLS.MinVersion = uint16(version)
	} else {
		p.cfg.TLS.MaxVersion = uint16(version)
	}
	p.versionLocation = loc
	return nil
}

func isTunDevice(s string) bool {
	number, ok := strings.CutPrefix(s, "tun")
	if !ok {
		return false
	}
	_, ok = uintValue(number, 32)
	return ok
}

func uintValue(s string, bits int) (uint64, bool) {
	if s == "" || strings.ContainsFunc(s, func(c rune) bool { return c < '0' || c > '9' }) {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, bits)
	return n, err == nil
}
