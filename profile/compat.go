package profile

import (
	"net/netip"
	"slices"
	"strings"
	"unicode"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
)

func (p *parser) rememberCompat(loc location, key string) error {
	if p.compatSeen[key].line != 0 {
		return loc.diagnostic(CodeConflict)
	}
	if p.compatSeen == nil {
		p.compatSeen = make(map[string]location)
	}
	p.compatSeen[key] = loc
	return nil
}

func (p *parser) applyHint(loc location, args []string) error {
	key := loc.name
	switch loc.name {
	case "verb":
		if level, ok := uintValue(args[0], 8); !ok || level > 11 {
			return loc.diagnostic(CodeValue)
		}
	case "mute", "ping", "ping-restart":
		if _, ok := uintValue(args[0], 16); !ok {
			return loc.diagnostic(CodeValue)
		}
	case "mssfix", "sndbuf", "rcvbuf", "route-delay":
		if p.opts.legacy == legacyProton && args[0] != "0" {
			return loc.diagnostic(CodeUnsupported)
		}
		if _, ok := uintValue(args[0], 31); !ok {
			return loc.diagnostic(CodeValue)
		}
	case "route-method":
		if args[0] != "exe" {
			return p.invalidHint(loc)
		}
	case "ignore-unknown-option":
		if args[0] != "data-ciphers" && args[0] != "block-outside-dns" {
			return p.invalidHint(loc)
		}
		key += ":" + args[0]
	case "setenv":
		switch args[0] {
		case "CLIENT_CERT":
			if args[1] != "0" || p.opts.legacy == legacyPritunl ||
				p.opts.legacy == legacyAccess && !p.opts.AllowPasswordOnly {
				return p.invalidHint(loc)
			}
		case "UV_ID", "UV_NAME":
			if p.opts.legacy == legacyProton || p.opts.legacy == legacyAccess {
				return p.invalidHint(loc)
			}
			if len(args[1]) == 0 || len(args[1]) > 128 || strings.ContainsFunc(args[1], func(r rune) bool { return !unicode.IsPrint(r) }) {
				return loc.diagnostic(CodeValue)
			}
		default:
			return p.invalidHint(loc)
		}
		key += ":" + args[0]
	}
	switch {
	case loc.name == "verb", loc.name == "persist-key", loc.name == "persist-tun":
	case p.opts.legacy == legacyProton, p.opts.legacy == legacyPritunl, p.opts.legacy == legacyAccess && loc.name == "setenv":
		if err := p.rememberCompat(loc, key); err != nil {
			return err
		}
	}
	p.warn(loc)
	return nil
}

func (p *parser) invalidHint(loc location) error {
	if p.opts.legacy != 0 {
		return loc.diagnostic(CodeUnsupported)
	}
	return loc.diagnostic(CodeValue)
}

func (p *parser) applyDNSHook(loc location, args []string) error {
	expected := "/etc/openvpn/update-resolv-conf"
	if loc.name == "script-security" {
		expected = "2"
	}
	if args[0] != expected {
		return p.invalidHint(loc)
	}
	if err := p.rememberCompat(loc, loc.name); err != nil {
		return err
	}
	if p.opts.legacy == legacyProton {
		p.warn(loc)
	}
	return nil
}

func (p *parser) checkDNSHooks(report *Report) error {
	var hooks []location
	for _, name := range []string{"script-security", "up", "down"} {
		if loc := p.compatSeen[name]; loc.line != 0 {
			hooks = append(hooks, loc)
		}
	}
	if len(hooks) == 0 {
		return nil
	}
	slices.SortFunc(hooks, func(a, b location) int { return a.line - b.line })
	if p.opts.legacy == legacyProton {
		if len(hooks) != 3 {
			return report.reject(hooks[0].diagnostic(CodeConflict))
		}
		return nil
	}
	complete := len(hooks) == 3
	if report != nil {
		for _, entry := range report.Entries {
			if directives[entry.Directive].class == inertDNSHook && entry.Capability == Rejected {
				complete = false
			}
		}
	}
	if !complete {
		for _, hook := range hooks {
			if err := report.reject(hook.diagnostic(CodeConflict)); err != nil {
				return err
			}
		}
		return nil
	}
	for _, hook := range hooks {
		if report == nil {
			p.warn(hook)
		} else {
			report.replace(hook, Ignored, CodeIgnored)
		}
	}
	if report == nil {
		slices.SortStableFunc(p.warnings, func(a, b Diagnostic) int { return a.Line - b.Line })
	}
	return nil
}

func legacyCipher(name string) bool {
	return name == "AES-128-CBC" || name == "AES-256-CBC"
}

func (p *parser) applyClassicFallback(loc location, args []string) error {
	if p.fallbackLoc.line != 0 {
		return loc.diagnostic(CodeConflict)
	}
	fallback, err := crypt.ClassicDataCiphers([]string{args[0]})
	if err != nil || len(fallback) != 1 {
		return loc.diagnostic(CodeUnsupported)
	}
	p.fallback, p.fallbackLoc = fallback[0], loc
	return nil
}

func (p *parser) applyCiphers(loc location, value string) error {
	if p.opts.ClassicKM2 && (loc.name == "data-ciphers" || loc.name == "ncp-ciphers") {
		if p.cipherListLoc.line != 0 {
			return loc.diagnostic(CodeConflict)
		}
	}
	if p.opts.legacy == legacyPritunl {
		if err := p.rememberCompat(loc, loc.name); err != nil {
			return err
		}
	}
	if loc.name == "cipher" {
		if strings.Contains(value, ":") {
			if p.opts.legacy == legacyPritunl {
				return loc.diagnostic(CodeUnsupported)
			}
			return loc.diagnostic(CodeValue)
		}
		allowCBC := p.opts.legacy == legacyPritunl || p.opts.legacy == legacyAccess && value == "AES-256-CBC" ||
			p.opts.legacy == 0 && p.opts.AllowCompatHints
		if !allowCBC || !legacyCipher(value) {
			if _, err := crypt.DataCiphers([]string{value}); err != nil {
				return loc.diagnostic(CodeUnsupported)
			}
		}
		if p.opts.legacy == legacyPritunl {
			p.cipherHint = value
		}
		p.warn(loc)
		return nil
	}

	// At most four AEAD and two distinct advisory CBC entries are recognized.
	names := strings.SplitN(value, ":", 6)
	trimmed := false
	switch {
	case p.opts.legacy == legacyPritunl && len(names) == 2 &&
		(names[0] == "AES-128-GCM" && names[1] == "AES-128-CBC" || names[0] == "AES-256-GCM" && names[1] == "AES-256-CBC"):
		p.legacyCBC = names[1]
		names, trimmed = names[:1], true
	case p.opts.legacy == 0 && p.opts.AllowCompatHints:
		var cbc []string
		offer := names[:0]
		for _, name := range names {
			if legacyCipher(name) {
				if slices.Contains(cbc, name) {
					return loc.diagnostic(CodeValue)
				}
				cbc = append(cbc, name)
				continue
			}
			offer = append(offer, name)
		}
		trimmed, names = len(cbc) != 0, offer
	}
	if len(names) == 0 {
		return loc.diagnostic(CodeUnsupported)
	}
	validate := crypt.DataCiphers
	if p.opts.ClassicKM2 {
		validate = crypt.ClassicDataCiphers
	}
	ciphers, err := validate(names)
	if err != nil {
		return loc.diagnostic(CodeUnsupported)
	}
	p.cfg.DataCiphers = ciphers
	if loc.name == "data-ciphers" || loc.name == "ncp-ciphers" {
		p.cipherListLoc = loc
	}
	if trimmed {
		p.warn(loc)
	}
	return nil
}

func (p *parser) finishPritunl() error {
	if p.ca == nil {
		return (location{name: "ca"}).diagnostic(CodeRequired)
	}
	if p.cert == nil {
		return (location{name: "cert"}).diagnostic(CodeRequired)
	}
	if len(p.cfg.DataCiphers) == 0 {
		return (location{name: "data-ciphers"}).diagnostic(CodeRequired)
	}
	cipherLoc := p.compatSeen["cipher"]
	cipherLoc.name = "cipher"
	if p.legacyCBC != "" && p.cipherHint != p.legacyCBC {
		return cipherLoc.diagnostic(CodeConflict)
	}
	switch {
	case p.cipherHint == "":
	case legacyCipher(p.cipherHint):
		match := strings.TrimSuffix(p.cipherHint, "CBC") + "GCM"
		if len(p.cfg.DataCiphers) != 1 || p.cfg.DataCiphers[0] != match {
			return cipherLoc.diagnostic(CodeConflict)
		}
	default:
		if !slices.Contains(p.cfg.DataCiphers, p.cipherHint) {
			return cipherLoc.diagnostic(CodeConflict)
		}
	}
	return nil
}

func validProtonName(name string) bool {
	if _, err := (client.Endpoint{Host: name}).Validated(); err != nil || !strings.ContainsRune(name, '.') ||
		strings.HasSuffix(name, ".") {
		return false
	}
	_, err := netip.ParseAddr(name)
	return err != nil
}

func (p *parser) applyFraming(loc location, args []string) error {
	if loc.name == "comp-lzo" {
		if args[0] != "no" {
			return p.invalidHint(loc)
		}
		if p.lzoStub.line != 0 {
			return loc.diagnostic(CodeConflict)
		}
		p.lzoStub = loc
		return nil
	}
	n, ok := uintValue(args[0], 16)
	if !ok || n < 256 || n > 65507 {
		return loc.diagnostic(CodeValue)
	}
	if p.fragmentLoc.line != 0 {
		return loc.diagnostic(CodeConflict)
	}
	p.fragment, p.fragmentLoc = int(n), loc
	return nil
}

func (p *parser) finishFraming() error {
	if p.opts.legacy == legacyExpress {
		for _, requirement := range []struct {
			name string
			ok   bool
		}{
			{"remote-cert-tls", p.cfg.TLS.RequireServerUsage},
			{"verify-x509-name", p.identity.Mode == client.X509NamePrefix},
			{"fragment", p.fragment != 0},
			{"comp-lzo", p.lzoStub.line != 0},
			{"auth-user-pass", p.auth != nil},
			{"cert", p.cert != nil},
			{"key", p.key != nil},
		} {
			if !requirement.ok {
				return (location{name: requirement.name}).diagnostic(CodeRequired)
			}
		}
		p.identity.Mode = client.X509CommonNamePrefix
		return nil
	}
	if p.fragment == 0 {
		return nil
	}
	// The client framing policy requires a verified CN prefix as well as
	// mutual TLS and out-of-band credentials.
	if p.lzoStub.line == 0 || p.identity.Mode != client.X509CommonNamePrefix ||
		p.cert == nil || p.key == nil || p.auth == nil || p.auth.inline || p.auth.path != "" {
		return p.fragmentLoc.diagnostic(CodeConflict)
	}
	return nil
}
