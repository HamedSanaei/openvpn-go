package tlscontrol

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"slices"

	"github.com/hamedsanaei/openvpn-go/internal/pemutil"
)

// ClientPolicy adds restrictions to mandatory server authentication.
type ClientPolicy struct {
	// RequireKeyUsage requires explicit Digital Signature on the server leaf.
	// Each KeyUsages alternative is a mask of additional required bits in Go
	// x509.KeyUsage notation. A nonempty list implies RequireKeyUsage.
	RequireKeyUsage bool
	KeyUsages       []x509.KeyUsage
	// ExtendedKeyUsage is an explicit leaf purpose in dotted OID notation.
	// An explicit serverAuth purpose is also required when this is set.
	ExtendedKeyUsage string
	// CertificateProfile "preferred" requires SHA-2 signatures. Keys must
	// be ECDSA or RSA, with an RSA minimum of 2048 bits.
	CertificateProfile string
	// Group is one TLS exchange group. ECDSA keys must use the same curve.
	Group tls.CurveID
	// CipherSuites restricts TLS 1.2 to ECDHE AEAD suites. TLS 1.3 retains
	// the Go defaults. A nil slice selects the Go defaults for both.
	CipherSuites []uint16
}

func (p ClientPolicy) checksChain() bool {
	return p.Group != 0 || p.CertificateProfile != ""
}

func (p ClientPolicy) checksCertificates() bool {
	return p.checksChain() || p.RequireKeyUsage || len(p.KeyUsages) != 0 || p.ExtendedKeyUsage != ""
}

const MaxKeyUsages = 3

// ValidClientPolicy is shared by profile inspection and direct construction.
func ValidClientPolicy(p ClientPolicy) bool {
	if p.CertificateProfile != "" && p.CertificateProfile != "preferred" {
		return false
	}
	switch p.Group {
	case 0, tls.CurveP256, tls.CurveP384, tls.CurveP521:
	case tls.X25519:
		if fips140.Enabled() {
			return false
		}
	default:
		return false
	}
	if len(p.KeyUsages) > MaxKeyUsages || p.KeyUsages != nil && len(p.KeyUsages) == 0 {
		return false
	}
	for i, mask := range p.KeyUsages {
		if mask <= 0 || mask > 0xff || slices.Contains(p.KeyUsages[:i], mask) {
			return false
		}
	}
	if eku := p.ExtendedKeyUsage; eku != "" {
		if len(eku) > 128 || eku == "2.5.29.37.0" { // anyExtendedKeyUsage
			return false
		}
		if oid, err := x509.ParseOID(eku); err != nil || oid.String() != eku {
			return false
		}
	}
	if p.CipherSuites != nil && (len(p.CipherSuites) == 0 || len(p.CipherSuites) > 6) {
		return false
	}
	for i, id := range p.CipherSuites {
		if slices.Contains(p.CipherSuites[:i], id) {
			return false
		}
		switch id {
		case tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:
		case tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:
			if fips140.Enabled() {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ValidClientChain covers both PEM key pairs and external signing identities.
func ValidClientChain(p ClientPolicy, certificate []byte) bool {
	if !p.checksChain() || len(certificate) == 0 {
		return true
	}
	chain, ok := pemutil.Certificates(certificate)
	return ok && p.acceptsChain(chain)
}

// ApplyClientPolicy validates before installing a detached policy for all peers.
func ApplyClientPolicy(cfg *tls.Config, trust *ServerTrust, p ClientPolicy, certificate []byte) error {
	if !ValidClientPolicy(p) || !ValidClientChain(p, certificate) ||
		cfg.MinVersion == tls.VersionTLS13 && len(p.CipherSuites) != 0 {
		return ErrConfig
	}
	if p.Group != 0 {
		cfg.CurvePreferences = []tls.CurveID{p.Group}
	}
	if len(p.CipherSuites) != 0 {
		cfg.CipherSuites = slices.Clone(p.CipherSuites)
	}
	p.CipherSuites = nil
	p.KeyUsages = slices.Clone(p.KeyUsages)
	trust.policy = p
	return nil
}

func (p ClientPolicy) acceptsUsage(leaf *x509.Certificate) bool {
	if (p.RequireKeyUsage || len(p.KeyUsages) != 0) && !signingUsage(leaf) {
		return false
	}
	if len(p.KeyUsages) != 0 && !slices.ContainsFunc(p.KeyUsages, func(mask x509.KeyUsage) bool {
		return leaf.KeyUsage&mask == mask
	}) {
		return false
	}
	if p.ExtendedKeyUsage == "" {
		return true
	}
	if !slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) {
		return false
	}
	// Go separates recognized purposes from unknown OIDs. Read the signed
	// extension to compare either kind against the exact requested OID.
	want, err := x509.ParseOID(p.ExtendedKeyUsage)
	if err != nil {
		return false
	}
	for _, ext := range leaf.Extensions {
		if ext.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 37}) {
			var purposes []asn1.ObjectIdentifier
			rest, err := asn1.Unmarshal(ext.Value, &purposes)
			return err == nil && len(rest) == 0 && slices.ContainsFunc(purposes, want.EqualASN1OID)
		}
	}
	return false
}

func (p ClientPolicy) acceptsChain(chain []*x509.Certificate) bool {
	if len(chain) == 0 {
		return false
	}
	if !p.checksChain() {
		return true
	}
	for _, cert := range chain {
		switch key := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			if p.CertificateProfile != "" && key.N.BitLen() < 2048 {
				return false
			}
		case *ecdsa.PublicKey:
			if p.Group != 0 && !matchesCurve(key.Curve, p.Group) {
				return false
			}
		default:
			return false
		}
		if p.CertificateProfile != "" {
			switch cert.SignatureAlgorithm {
			case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512,
				x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
				x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
			default:
				return false
			}
		}
	}
	return true
}

func matchesCurve(c elliptic.Curve, group tls.CurveID) bool {
	return group == tls.CurveP256 && c == elliptic.P256() ||
		group == tls.CurveP384 && c == elliptic.P384() ||
		group == tls.CurveP521 && c == elliptic.P521()
}
