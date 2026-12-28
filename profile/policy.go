package profile

import "github.com/hamedsanaei/openvpn-go/client"

// ServerTrustMode selects how an imported profile verifies the server identity.
type ServerTrustMode string

const (
	// ServerTrustAuto uses the profile's verification directives and the
	// remote hostname or IP SAN when no explicit certificate name is pinned.
	ServerTrustAuto ServerTrustMode = ""
	// ServerTrustCommonName pins the exact administrator-supplied common name.
	ServerTrustCommonName ServerTrustMode = "common-name"
	// ServerTrustRemoteIPSAN requires every remote to match a numeric IP SAN.
	ServerTrustRemoteIPSAN ServerTrustMode = "remote-ip-san"
)

type legacyImport uint8

const (
	legacyProton legacyImport = 1 << iota
	legacyExpress
	legacyAccess
	legacyPritunl
)

type importPolicy struct {
	Options
	legacy legacyImport
}

func (opts Options) hasGenericPolicy() bool {
	return opts.ServerTrustMode != ServerTrustAuto || opts.ServerName != "" ||
		opts.AllowCompatHints || opts.AllowLegacyUDPFragmentation || opts.AllowStubFraming || opts.AllowCNPrefixFallback || opts.ClassicKM2
}

func (policy importPolicy) generic() bool {
	return policy.legacy == 0 && policy.Options.hasGenericPolicy()
}

func (opts Options) normalizedOptions() (importPolicy, error) {
	loc := location{name: "verify-x509-name"}
	var legacy legacyImport
	var legacyModes int
	for _, selection := range []struct {
		selected bool
		mode     legacyImport
	}{
		{opts.ProtonVPNServerName != "", legacyProton},
		{opts.ProtonVPNVerifyIP, legacyProton},
		{opts.ExpressVPNManual, legacyExpress},
		{opts.AccessServerName != "", legacyAccess},
		{opts.PritunlServerName != "", legacyPritunl},
	} {
		if selection.selected {
			legacy, legacyModes = selection.mode, legacyModes+1
		}
	}
	if legacyModes > 1 || legacy != 0 && opts.hasGenericPolicy() ||
		opts.AllowPasswordOnly && (legacy == legacyExpress || legacy == legacyPritunl) {
		return importPolicy{}, loc.diagnostic(CodeConflict)
	}
	switch opts.ServerTrustMode {
	case ServerTrustAuto, ServerTrustRemoteIPSAN:
		if opts.ServerName != "" {
			return importPolicy{}, loc.diagnostic(CodeConflict)
		}
	case ServerTrustCommonName:
		if opts.ServerName == "" {
			return importPolicy{}, loc.diagnostic(CodeConflict)
		}
		if (client.X509Name{Mode: client.X509CommonName, Value: opts.ServerName}).Validate() != nil {
			return importPolicy{}, loc.diagnostic(CodeValue)
		}
	default:
		return importPolicy{}, loc.diagnostic(CodeValue)
	}
	if opts.Root != nil && opts.Resolver != nil {
		return importPolicy{}, (location{}).diagnostic(CodeConflict)
	}
	if legacy != 0 {
		opts.AllowCompatHints = true
	}
	switch legacy {
	case legacyProton:
		if opts.ProtonVPNVerifyIP {
			opts.ServerTrustMode = ServerTrustRemoteIPSAN
		} else {
			opts.ServerTrustMode, opts.ServerName = ServerTrustCommonName, opts.ProtonVPNServerName
		}
	case legacyAccess:
		opts.ServerTrustMode, opts.ServerName = ServerTrustCommonName, opts.AccessServerName
	case legacyPritunl:
		opts.ServerTrustMode, opts.ServerName = ServerTrustCommonName, opts.PritunlServerName
	case legacyExpress:
		opts.AllowLegacyUDPFragmentation, opts.AllowCNPrefixFallback = true, true
	}
	return importPolicy{Options: opts, legacy: legacy}, nil
}

func (p *parser) setServerIdentity() error {
	loc := p.identityLoc
	loc.name = "verify-x509-name"
	if p.opts.legacy != 0 {
		loc.line = 0
	}
	switch p.opts.ServerTrustMode {
	case ServerTrustCommonName:
		expected := client.X509Name{Mode: client.X509CommonName, Value: p.opts.ServerName}
		if expected.Validate() != nil || p.opts.legacy == legacyProton && !validProtonName(expected.Value) {
			return loc.diagnostic(CodeValue)
		}
		if p.identity.Mode != "" && p.identity != expected {
			return loc.diagnostic(CodeConflict)
		}
		p.identity = expected
	case ServerTrustRemoteIPSAN:
		if p.identity.Mode != "" {
			return loc.diagnostic(CodeConflict)
		}
	}
	switch p.opts.legacy {
	case legacyProton, legacyPritunl, legacyAccess:
		if !p.cfg.TLS.RequireServerUsage {
			return (location{name: "remote-cert-tls"}).diagnostic(CodeRequired)
		}
	}
	switch p.opts.legacy {
	case legacyProton:
		if p.auth == nil {
			return (location{name: "auth-user-pass"}).diagnostic(CodeRequired)
		}
		if p.hasClientIdentity() {
			return (location{name: "cert"}).diagnostic(CodeConflict)
		}
	case legacyAccess:
		if p.compatSeen["setenv:CLIENT_CERT"].line != 0 && (p.hasClientIdentity() || p.auth == nil) {
			return (location{name: "setenv"}).diagnostic(CodeConflict)
		}
	case legacyPritunl:
		return p.finishPritunl()
	}
	if p.identity.Mode == client.X509NamePrefix && p.opts.AllowCNPrefixFallback && p.opts.legacy != legacyExpress {
		if p.ca == nil || !p.cfg.TLS.RequireServerUsage {
			return loc.diagnostic(CodeConflict)
		}
		p.identity.Mode = client.X509CommonNamePrefix
	}
	return nil
}

func (p *parser) hasClientIdentity() bool {
	return p.cert != nil || p.key != nil || p.opts.Identity.Signer != nil || p.opts.Identity.Provider != nil
}
