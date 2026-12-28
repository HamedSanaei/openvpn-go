package profile

import (
	"bytes"
	"crypto/tls"
	"io"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
)

const (
	maxProfile   = 1 << 20
	maxFileBytes = 1 << 20
	maxLine      = 64 << 10
)

// Options authorizes profile material. With neither Root nor Resolver, only
// inline material is available. The caller retains ownership of Root.
type Options struct {
	Root     *os.Root
	Resolver Resolver
	// Credentials supplies the pair for auth-user-pass without an argument.
	Credentials *client.Credentials
	// AllowPasswordOnly authorizes a verified TLS profile with auth-user-pass
	// and no client certificate or key.
	AllowPasswordOnly bool
	// AllowCompatHints accepts curated client hints and limited legacy
	// directives without enabling scripts, compression or CBC ciphers.
	AllowCompatHints bool
	// AllowLegacyUDPFragmentation permits explicit UDP fragment with or
	// without comp-lzo no. Identity and credential policies are independent.
	AllowLegacyUDPFragmentation bool
	// AllowStubFraming permits explicit compress stub, compress stub-v2
	// and comp-lzo no. Never enables compression or fragmentation.
	AllowStubFraming bool
	// AllowCNPrefixFallback uses the certificate common name for name-prefix
	// verification with a custom CA and required server certificate usage.
	AllowCNPrefixFallback bool
	// ClassicKM2 explicitly authorizes legacy classic key-method-2 negotiation
	// for every endpoint imported from this profile. It is a caller-owned
	// compatibility and security decision; an untrusted profile cannot enable
	// it through directives. It permits the authorized legacy alias
	// ncp-ciphers and an explicit data-ciphers-fallback.
	ClassicKM2 bool
	// ServerTrustMode selects an optional out-of-band identity policy.
	ServerTrustMode ServerTrustMode
	// ServerName is the exact certificate common name for ServerTrustCommonName.
	ServerName string
	// ProtonVPNServerName enables the Proton VPN manual import policy.
	// Supply the exact certificate common name from a trusted provider
	// source. The profile cannot set or override this value.
	//
	// Deprecated: Use ServerTrustCommonName and the applicable capabilities.
	ProtonVPNServerName string
	// ProtonVPNVerifyIP enables Proton VPN manual import and verifies
	// each numeric remote against the server certificate's IP SAN.
	// This mode excludes ProtonVPNServerName and profile name overrides.
	//
	// Deprecated: Use ServerTrustRemoteIPSAN and the applicable capabilities.
	ProtonVPNVerifyIP bool
	// ExpressVPNManual imports trusted ExpressVPN Manual Configuration exports.
	//
	// Deprecated: Use AllowCompatHints, AllowLegacyUDPFragmentation and AllowCNPrefixFallback.
	ExpressVPNManual bool
	// AccessServerName authorizes modern Access Server exports under the
	// exact VPN server certificate common name supplied by the administrator.
	// Legacy cipher hints never enable non-AEAD data negotiation.
	//
	// Deprecated: Use ServerTrustCommonName and the applicable capabilities.
	AccessServerName string
	// PritunlServerName authorizes trusted Pritunl exports with an exact
	// administrator-confirmed VPN server certificate common name.
	//
	// Deprecated: Use ServerTrustCommonName and the applicable capabilities.
	PritunlServerName string
	// Authentication authorizes interaction and supplies credentials for bare
	// auth-user-pass. Without that directive, the credential callback is unused.
	Authentication client.Authentication
	// Identity supplies a matching key for a profile with cert and no key.
	Identity KeyIdentity
}

// ValidateImportPolicy checks import options without reading profile
// material, credentials or referenced files.
func (opts Options) ValidateImportPolicy() error {
	_, err := opts.normalizedOptions()
	return err
}

// Parse reads a bounded profile and returns a validated configuration in
// declared remote order. A fatal error returns a zero Config and any warnings
// collected beforehand. The caller retains ownership of the reader.
func Parse(r io.Reader, opts Options) (client.Config, []Diagnostic, error) {
	policy, err := opts.normalizedOptions()
	if err != nil {
		return client.Config{}, nil, err
	}
	if r == nil {
		return client.Config{}, nil, (location{}).diagnostic(CodeRead)
	}
	data, err := io.ReadAll(io.LimitReader(r, maxProfile+1))
	defer clear(data)
	if err != nil {
		return client.Config{}, nil, (location{}).diagnostic(CodeRead)
	}
	if len(data) > maxProfile {
		return client.Config{}, nil, (location{}).diagnostic(CodeLimit)
	}
	p := parser{
		opts: policy,
		cfg: client.Config{
			TLS: &client.TLSConfig{}, Authentication: opts.Authentication,
			ResolveRetry: client.ResolveUntilDialDeadline,
			Retry: client.RetryPolicy{MaxAttempts: client.UnlimitedAttempts,
				InitialBackoff: time.Second, MaxBackoff: profileRetryMaximum},
		},
		filesLeft: maxFileBytes, loaded: make(map[*material][]byte),
	}
	if err := p.read(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")), nil); err != nil {
		return client.Config{}, p.warnings, err
	}
	if err := p.finish(); err != nil {
		for _, raw := range p.loaded {
			clear(raw)
		}
		return client.Config{}, p.warnings, err
	}
	return p.cfg, p.warnings, nil
}

type parser struct {
	opts               importPolicy
	cfg                client.Config
	identity           client.X509Name
	versionLocation    location
	warnings           []Diagnostic
	tlsClient          bool
	pull               bool
	device             bool
	noCache            location
	attemptsPerRemote  int
	attemptsLocation   location
	compatSeen         map[string]location
	fragment           int
	fragmentLoc        location
	framingLoc         location
	stubFraming        client.StubFraming
	identityLoc        location
	cipherListLoc      location
	fallback           string
	fallbackLoc        location
	authRetryLoc       location
	staticChallengeLoc location
	cipherHint         string
	legacyCBC          string

	defaults connection
	remotes  []remote
	blocks   []connection
	block    *connection
	blockLoc location

	ca, cert, key, auth, crl *material
	pins                     []*material
	loaded                   map[*material][]byte
	filesLeft                int
}

func (p *parser) read(remaining []byte, report *Report) error {
	var inline *material
	var body []byte
	var skipTag string
	var skipped location
	for number := 1; len(remaining) != 0; number++ {
		previous := remaining
		line, rest, _ := bytes.Cut(remaining, []byte{'\n'})
		remaining = rest
		line = bytes.TrimSuffix(line, []byte{'\r'})
		loc := location{line: number}
		if len(line) > maxLine {
			if err := report.record(loc, loc.diagnostic(CodeLimit), false); err != nil {
				return err
			}
			continue
		}
		if !utf8.Valid(line) || bytes.ContainsFunc(line, func(r rune) bool {
			return r != '\t' && unicode.IsControl(r)
		}) {
			if err := report.record(loc, loc.diagnostic(CodeSyntax), false); err != nil {
				return err
			}
			continue
		}
		trimmed := bytes.Trim(line, " \t")
		if skipTag != "" {
			if string(trimmed) == skipTag {
				skipTag, skipped = "", location{}
			}
			continue
		}
		if inline != nil {
			if bytes.Equal(trimmed, []byte("</"+inline.loc.name+">")) {
				inline.body = body[:len(body)-len(previous)]
				if err := report.record(inline.loc, p.setMaterial(inline), false); err != nil {
					return err
				}
				inline, body = nil, nil
			} else if inline.loc.name != "auth-user-pass" && bytes.HasPrefix(trimmed, []byte("<")) {
				loc.name = inline.loc.name
				if err := report.record(loc, loc.diagnostic(CodeSyntax), false); err != nil {
					return err
				}
			}
			continue
		}
		if bytes.HasPrefix(trimmed, []byte("<")) {
			name, ok := strings.CutSuffix(string(trimmed[1:]), ">")
			loc := knownLocation(name, number)
			var rejected error
			switch {
			case !ok:
				rejected = loc.diagnostic(CodeSyntax)
			case name == "connection":
				rejected = p.openConnection(loc)
			case name == "/connection":
				loc.name = "connection"
				rejected = p.closeConnection(number)
			case strings.HasPrefix(name, "/"):
				rejected = loc.diagnostic(CodeSyntax)
			default:
				rule, supported := directives[name]
				if !supported || !rule.inline {
					rejected = loc.diagnostic(CodeUnsupported)
				} else if p.block != nil && !rule.connection {
					rejected = loc.diagnostic(CodeScope)
				} else {
					inline, body = &material{loc: loc, inline: true}, remaining
					continue
				}
				// An unsupported inline section can still contain secrets.
				skipTag = "</" + name + ">"
				skipped = loc
			}
			if err := report.record(loc, rejected, false); err != nil {
				return err
			}
			continue
		}
		before := len(p.warnings)
		loc, rejected := p.readDirective(string(trimmed), number)
		if loc.line == 0 {
			continue
		}
		if err := report.record(loc, rejected, len(p.warnings) != before); err != nil {
			return err
		}
	}
	if inline != nil {
		if report != nil {
			report.Incomplete = true
		}
		if err := report.record(inline.loc, inline.loc.diagnostic(CodeSyntax), false); err != nil {
			return err
		}
	}
	if skipTag != "" {
		if report != nil {
			report.Incomplete = true
		}
		if err := report.record(skipped, skipped.diagnostic(CodeSyntax), false); err != nil {
			return err
		}
	}
	if p.block != nil {
		if report != nil {
			report.Incomplete = true
		}
		if err := report.record(p.blockLoc, p.blockLoc.diagnostic(CodeSyntax), false); err != nil {
			return err
		}
	}
	if p.noCache.line != 0 && p.auth != nil && p.cfg.Retry.AuthRetry == client.AuthRetryNoInteract {
		return report.reject(p.noCache.diagnostic(CodeConflict))
	}
	if p.staticChallengeLoc.line != 0 && p.auth == nil {
		return report.reject(p.staticChallengeLoc.diagnostic(CodeConflict))
	}
	if p.cfg.TLS.MinVersion == tls.VersionTLS13 && len(p.cfg.TLS.Policy.CipherSuites) != 0 {
		return report.reject(p.compatSeen["tls-cipher"].diagnostic(CodeConflict))
	}
	return p.checkDNSHooks(report)
}

func (p *parser) applyStaticChallenge(loc location, args []string) error {
	if p.staticChallengeLoc.line != 0 || p.opts.Authentication.StaticChallenge != nil {
		return loc.diagnostic(CodeConflict)
	}
	if args[1] != "0" && args[1] != "1" {
		return loc.diagnostic(CodeValue)
	}
	if !tlscontrol.ValidStaticChallengePrompt(args[0]) {
		return loc.diagnostic(CodeValue)
	}
	if p.opts.Authentication.Challenge == nil {
		return loc.diagnostic(CodeConflict)
	}
	p.cfg.Authentication.StaticChallenge = &client.Challenge{Prompt: args[0], Echo: args[1] == "1"}
	p.staticChallengeLoc = loc
	return nil
}

func (p *parser) applyAuthRetry(loc location, args []string) error {
	if p.authRetryLoc.line != 0 {
		return loc.diagnostic(CodeConflict)
	}
	var mode client.AuthRetryMode
	switch args[0] {
	case "none":
		mode = client.AuthRetryNone
	case "interact":
		mode = client.AuthRetryInteract
	case "nointeract":
		mode = client.AuthRetryNoInteract
	default:
		return loc.diagnostic(CodeValue)
	}
	p.cfg.Retry.AuthRetry = mode
	p.authRetryLoc = loc
	return nil
}

func (p *parser) readDirective(line string, number int) (location, error) {
	fields, ok := words(line)
	loc := location{line: number}
	if len(fields) != 0 {
		loc = knownLocation(strings.TrimPrefix(fields[0], "--"), number)
	}
	if !ok {
		return loc, loc.diagnostic(CodeSyntax)
	}
	if len(fields) == 0 {
		return location{}, nil
	}
	rule, supported := directives[loc.name]
	if !supported || !rule.enabled(p.opts) {
		return loc, loc.diagnostic(CodeUnsupported)
	}
	args := fields[1:]
	if len(args) < rule.min || len(args) > rule.max || loc.name == "connection" {
		return loc, loc.diagnostic(CodeSyntax)
	}
	if p.block != nil && !rule.connection {
		return loc, loc.diagnostic(CodeScope)
	}
	if rule.apply != nil {
		return loc, rule.apply(p, loc, args)
	}
	return loc, p.apply(loc, args)
}

func (p *parser) finish() error {
	if !p.tlsClient || !p.pull {
		return (location{name: "client"}).diagnostic(CodeRequired)
	}
	if !p.device {
		return (location{name: "dev"}).diagnostic(CodeRequired)
	}
	if len(p.remotes) == 0 && len(p.blocks) == 0 {
		return (location{name: "remote"}).diagnostic(CodeRequired)
	}
	if err := p.finishPolicy(true); err != nil {
		return err
	}
	if p.attemptsPerRemote != 0 {
		p.cfg.Retry.MaxAttempts = len(p.cfg.Endpoints) * p.attemptsPerRemote
		if p.cfg.Retry.MaxAttempts > 1024 {
			return p.attemptsLocation.diagnostic(CodeLimit)
		}
	}
	if p.noCache.line != 0 && p.auth != nil && p.opts.Authentication.Credentials == nil {
		return p.noCache.diagnostic(CodeConflict)
	}
	return p.loadTLS()
}

func (p *parser) finishPolicy(loadMaterial bool) error {
	if !tlscontrol.ValidVersions(p.cfg.TLS.MinVersion, p.cfg.TLS.MaxVersion) {
		return p.versionLocation.diagnostic(CodeConflict)
	}
	if err := p.setServerIdentity(); err != nil {
		return err
	}
	if err := p.finishFraming(); err != nil {
		return err
	}
	if err := p.validateClassicPolicy(); err != nil {
		return err
	}
	return p.endpoints(loadMaterial)
}

func (p *parser) validateClassicPolicy() error {
	if !p.opts.ClassicKM2 {
		if p.fallbackLoc.line != 0 {
			return p.fallbackLoc.diagnostic(CodeConflict)
		}
		return nil
	}
	if p.fragmentLoc.line != 0 {
		return p.fragmentLoc.diagnostic(CodeConflict)
	}
	if p.framingLoc.line != 0 {
		return p.framingLoc.diagnostic(CodeConflict)
	}
	offer, err := crypt.ClassicDataCiphers(p.cfg.DataCiphers)
	if err != nil {
		loc := p.cipherListLoc
		loc.name = "data-ciphers"
		return loc.diagnostic(CodeUnsupported)
	}
	if p.fallback != "" && !slices.Contains(offer, p.fallback) {
		return p.fallbackLoc.diagnostic(CodeConflict)
	}
	return nil
}
