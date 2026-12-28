package profile

import (
	"crypto/tls"
	"crypto/x509"
	"math/bits"
	"strconv"
	"strings"

	"github.com/hamedsanaei/openvpn-go/internal/tlscontrol"
)

func (p *parser) applyTLSPolicy(loc location, args []string) error {
	if err := p.rememberCompat(loc, loc.name); err != nil {
		return err
	}
	policy := p.cfg.TLS.Policy
	if len(args) != 0 && args[0] == "" {
		return loc.diagnostic(CodeValue)
	}
	switch loc.name {
	case "remote-cert-ku":
		policy.RequireKeyUsage = true
		for _, value := range args {
			mask, err := strconv.ParseUint(value, 16, 8)
			if len(value) != 2 || err != nil || mask == 0 {
				return loc.diagnostic(CodeValue)
			}
			// OpenVPN uses the X.509 octet (digitalSignature = 0x80).
			// x509.KeyUsage numbers bits from the other end of the byte.
			policy.KeyUsages = append(policy.KeyUsages, x509.KeyUsage(bits.Reverse8(byte(mask))))
		}
	case "remote-cert-eku":
		switch args[0] {
		case "TLS Web Server Authentication", "serverAuth":
			policy.ExtendedKeyUsage = "1.3.6.1.5.5.7.3.1"
		case "TLS Web Client Authentication", "clientAuth":
			policy.ExtendedKeyUsage = "1.3.6.1.5.5.7.3.2"
		default:
			policy.ExtendedKeyUsage = args[0]
		}
	case "tls-cert-profile":
		policy.CertificateProfile = args[0]
	case "tls-groups":
		// Go ignores caller preference order. Only a single group can
		// represent the exact ordered policy.
		switch args[0] {
		case "secp256r1", "prime256v1", "P-256":
			policy.Group = tls.CurveP256
		case "secp384r1", "P-384":
			policy.Group = tls.CurveP384
		case "secp521r1", "P-521":
			policy.Group = tls.CurveP521
		case "X25519":
			policy.Group = tls.X25519
		default:
			return loc.diagnostic(CodeUnsupported)
		}
	case "tls-cipher":
		for name := range strings.SplitSeq(args[0], ":") {
			id, ok := tls12Suite(name)
			if !ok || len(policy.CipherSuites) >= len(tls12Names) {
				return loc.diagnostic(CodeUnsupported)
			}
			policy.CipherSuites = append(policy.CipherSuites, id)
		}
	}
	if !tlscontrol.ValidClientPolicy(policy) {
		return loc.diagnostic(CodeUnsupported)
	}
	p.cfg.TLS.Policy = policy
	return nil
}

var tls12Names = map[string]uint16{
	"ECDHE-ECDSA-AES128-GCM-SHA256": tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	"ECDHE-ECDSA-AES256-GCM-SHA384": tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	"ECDHE-RSA-AES128-GCM-SHA256":   tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
	"ECDHE-RSA-AES256-GCM-SHA384":   tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	"ECDHE-ECDSA-CHACHA20-POLY1305": tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	"ECDHE-RSA-CHACHA20-POLY1305":   tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
}

func tls12Suite(name string) (uint16, bool) {
	if id, ok := tls12Names[name]; ok {
		return id, true
	}
	for _, id := range tls12Names {
		iana := tls.CipherSuiteName(id)
		if name == iana || name == strings.ReplaceAll(iana, "_", "-") {
			return id, true
		}
	}
	return 0, false
}
