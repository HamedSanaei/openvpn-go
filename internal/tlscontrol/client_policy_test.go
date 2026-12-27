package tlscontrol

import (
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestClientPolicyPeerVerification(t *testing.T) {
	const serverAuth = "1.3.6.1.5.5.7.3.1"
	const private = "1.3.6.1.4.1.32473.1"
	const ds = x509.KeyUsageDigitalSignature
	const enc = x509.KeyUsageKeyEncipherment
	const agree = x509.KeyUsageKeyAgreement
	custom := testkit.NewPKIWithServer(t, func(cert *x509.Certificate) {
		cert.KeyUsage |= agree
		cert.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 3, 6, 1, 4, 1, 32473, 1}}
	})
	other := testkit.NewPKI(t)
	noKU := testkit.NewPKIWithServer(t, func(cert *x509.Certificate) { cert.KeyUsage = 0 })
	noEKU := testkit.NewPKIWithServer(t, func(cert *x509.Certificate) { cert.ExtKeyUsage = nil })
	clientOnly := testkit.NewPKIWithServer(t, func(cert *x509.Certificate) {
		cert.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	})
	valid := ClientPolicy{KeyUsages: []x509.KeyUsage{ds | enc, ds | agree}, ExtendedKeyUsage: private,
		CertificateProfile: "preferred", Group: tls.CurveP256}
	for _, tc := range []struct {
		name   string
		pki    testkit.PKI
		policy ClientPolicy
		allow  bool
	}{
		{"alternative", custom, valid, true},
		{"additional_bits", custom, ClientPolicy{KeyUsages: []x509.KeyUsage{ds}}, true},
		{"partial_mask", custom, ClientPolicy{KeyUsages: []x509.KeyUsage{ds | enc}}, false},
		{"missing_ku", noKU, ClientPolicy{RequireKeyUsage: true}, false},
		{"missing_eku", noEKU, ClientPolicy{ExtendedKeyUsage: serverAuth}, false},
		{"standard_eku", custom, ClientPolicy{ExtendedKeyUsage: serverAuth}, true},
		{"wrong_eku", other, ClientPolicy{ExtendedKeyUsage: private}, false},
		{"wrong_role", clientOnly, ClientPolicy{ExtendedKeyUsage: "1.3.6.1.5.5.7.3.2"}, false},
		{"wrong_san", custom, valid, false},
		{"wrong_cn", custom, valid, false},
		{"wrong_root", custom, valid, false},
		{"wrong_pin", custom, valid, false},
		{"revoked", custom, valid, false},
		{"wrong_curve", custom, ClientPolicy{Group: tls.CurveP384}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pki := tc.pki
			roots, host, mode, value := pki.CA, testkit.TestServerName, "", ""
			pin, revoked := pki.ServerFingerprint(), false
			switch tc.name {
			case "wrong_san":
				host = "wrong.example.test"
			case "wrong_cn":
				mode, value = "name", "wrong.example.test"
			case "wrong_root":
				roots, mode, value = other.CA, "name", host
			case "wrong_pin":
				pin = other.ServerFingerprint()
			case "revoked":
				revoked = true
			}
			trust, err := ParseServerTrust([]string{pin}, pki.CRL(t, time.Now(), revoked))
			if err != nil {
				t.Fatal(err)
			}
			cfg, err := ClientConfig(roots, nil, nil, false, true)
			if err != nil {
				t.Fatal(err)
			}
			if err := ApplyClientPolicy(cfg, &trust, tc.policy, nil); err != nil {
				t.Fatal(err)
			}
			peer := PeerConfigWithTrust(cfg, host, mode, value, false, trust)
			pair, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
			if err != nil {
				t.Fatal(err)
			}
			err = testPeerHandshake(t, peer, pair)
			var verify *tls.CertificateVerificationError
			if tc.allow && err != nil || !tc.allow && !errors.Is(err, ErrCertificate) && !errors.As(err, &verify) {
				t.Fatalf("handshake error %v, expected acceptance %v", err, tc.allow)
			}
		})
	}
}

func TestClientPolicyDefaultsAndOwnership(t *testing.T) {
	pki := testkit.NewPKI(t)
	cfg, err := ClientConfig(pki.CA, nil, nil, false, true)
	if err != nil {
		t.Fatal(err)
	}
	var trust ServerTrust
	if err := ApplyClientPolicy(cfg, &trust, ClientPolicy{}, nil); err != nil {
		t.Fatal(err)
	}
	peer := PeerConfigWithTrust(cfg, testkit.TestServerName, "", "", false, trust)
	if peer.InsecureSkipVerify || peer.VerifyConnection != nil || peer.RootCAs == nil ||
		peer.MinVersion != tls.VersionTLS12 || peer.MaxVersion != tls.VersionTLS13 ||
		peer.CipherSuites != nil || peer.CurvePreferences != nil {
		t.Fatal("zero policy changed default trust, versions or TLS settings")
	}
	const suite = tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	policy := ClientPolicy{KeyUsages: []x509.KeyUsage{x509.KeyUsageKeyAgreement},
		CipherSuites: []uint16{suite}, Group: tls.CurveP256}
	if err := ApplyClientPolicy(cfg, &trust, policy, nil); err != nil {
		t.Fatal(err)
	}
	policy.KeyUsages[0], policy.CipherSuites[0] = x509.KeyUsageDigitalSignature, 0
	peer = PeerConfigWithTrust(cfg, testkit.TestServerName, "", "", false, trust)
	if peer.InsecureSkipVerify || !slices.Equal(peer.CipherSuites, []uint16{suite}) ||
		!slices.Equal(peer.CurvePreferences, []tls.CurveID{tls.CurveP256}) {
		t.Fatal("TLS policy snapshot changed")
	}
	pair, err := tls.X509KeyPair(pki.Server.Certificate, pki.Server.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := testPeerHandshake(t, peer, pair); !errors.Is(err, ErrCertificate) {
		t.Fatalf("expected original KU rejection without other trust controls, got %v", err)
	}
}

func TestPreferredCertificateChain(t *testing.T) {
	p := ClientPolicy{CertificateProfile: "preferred"}
	cert := func(bits int, sig x509.SignatureAlgorithm) *x509.Certificate {
		return &x509.Certificate{PublicKey: &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1))}, SignatureAlgorithm: sig}
	}
	good := cert(2048, x509.SHA256WithRSAPSS)
	if !p.acceptsChain([]*x509.Certificate{good, good}) ||
		p.acceptsChain([]*x509.Certificate{good, cert(2047, x509.SHA256WithRSA)}) ||
		p.acceptsChain([]*x509.Certificate{good, cert(2048, x509.SHA1WithRSA)}) {
		t.Fatal("preferred certificate checks did not apply to the full path")
	}
}
