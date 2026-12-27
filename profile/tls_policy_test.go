package profile

import (
	"crypto/tls"
	"crypto/x509"
	"slices"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestProfileTLSPolicy(t *testing.T) {
	const directives = "remote-cert-tls server\nremote-cert-ku a0 88 80\nremote-cert-eku serverAuth\n" +
		"tls-groups prime256v1\ntls-cert-profile preferred\n" +
		"tls-cipher ECDHE-ECDSA-AES128-GCM-SHA256:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\n"
	pki := testkit.NewPKI(t)
	material := inlinePKI(pki)
	cfg, warnings, err := Parse(strings.NewReader(testProfile+directives+material), Options{})
	if err != nil || len(warnings) != 0 {
		t.Fatalf("Parse = %v, warnings %v", err, warnings)
	}
	p := cfg.TLS.Policy
	const ds = x509.KeyUsageDigitalSignature
	if !cfg.TLS.RequireServerUsage || !p.RequireKeyUsage || p.ExtendedKeyUsage != "1.3.6.1.5.5.7.3.1" ||
		!slices.Equal(p.KeyUsages, []x509.KeyUsage{ds | x509.KeyUsageKeyEncipherment, ds | x509.KeyUsageKeyAgreement, ds}) ||
		p.Group != tls.CurveP256 || p.CertificateProfile != "preferred" ||
		!slices.Equal(p.CipherSuites, []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384}) {
		t.Fatal("parsed TLS policy differs from the requested constraints")
	}
	report, err := Inspect(strings.NewReader(directives))
	if err != nil || len(report.Entries) != 6 {
		t.Fatalf("Inspect = %+v, %v", report, err)
	}
	for _, entry := range report.Entries {
		if entry.Capability != Supported {
			t.Fatalf("unexpected capability %+v", entry)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(directives), "\n")[1:] {
		name, _, _ := strings.Cut(line, " ")
		assertFailure(t, testProfile+line+"\n"+line+"\n"+material, Options{}, CodeConflict, name, 5)
		assertFailure(t, "client\ndev tun\n<connection>\nremote vpn.example.test\n"+line+"\n</connection>\n"+material, Options{}, CodeScope, name, 5)
	}
	assertFailure(t, testProfile+"tls-groups secp384r1\n"+material, Options{}, CodeConflict, "cert",
		5+strings.Count(section("ca", pki.CA), "\n"))
}

func TestProfileTLSPolicyRejectsUnsupported(t *testing.T) {
	const cipher = "tls-cipher ECDHE-ECDSA-AES128-GCM-SHA256"
	for _, tc := range []struct {
		line string
		code Code
	}{
		{"tls-cert-profile insecure", CodeUnsupported},
		{"tls-cert-profile legacy", CodeUnsupported},
		{"tls-cert-profile suiteb", CodeUnsupported},
		{"tls-cert-profile ''", CodeValue},
		{"tls-ciphersuites TLS_AES_128_GCM_SHA256", CodeUnsupported},
		{"tls-groups X25519:secp256r1", CodeUnsupported},
		{"tls-groups sensitive-marker", CodeUnsupported},
		{"tls-cipher AES128-SHA", CodeUnsupported},
		{"tls-cipher TLS_RSA_WITH_AES_128_GCM_SHA256", CodeUnsupported},
		{"tls-cipher TLS_AES_128_GCM_SHA256", CodeUnsupported},
		{"tls-cipher DEFAULT:!aNULL", CodeUnsupported},
		{cipher + ":TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", CodeUnsupported},
		{cipher + ":", CodeUnsupported},
		{cipher + "\ntls-version-min 1.3", CodeConflict},
		{"remote-cert-ku 00", CodeValue},
		{"remote-cert-ku 80 80", CodeUnsupported},
		{"remote-cert-ku 0080", CodeValue},
		{"remote-cert-ku 80 88 a0 c0", CodeSyntax},
		{"remote-cert-eku 2.5.29.37.0", CodeUnsupported},
		{"remote-cert-eku 1.3.6.01", CodeUnsupported},
		{"remote-cert-eku 1.3.6..1", CodeUnsupported},
		{"remote-cert-eku ''", CodeValue},
		{"remote-cert-eku sensitive-marker", CodeUnsupported},
		{"remote-cert-eku 1.3." + strings.Repeat("1", 129), CodeUnsupported},
	} {
		name, _, _ := strings.Cut(tc.line, " ")
		assertFailure(t, testProfile+tc.line+"\n", Options{}, tc.code, name, 4)
		report, err := Inspect(strings.NewReader(tc.line))
		if err != nil || len(report.Entries) == 0 || report.Entries[0].Code != tc.code || report.Entries[0].Directive != name {
			t.Fatalf("Inspect %s = %+v, %v", name, report, err)
		}
	}
}
