package profile

import (
	"errors"
	"strings"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/internal/testkit"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

func TestExpressVPNManualImport(t *testing.T) {
	pki := testkit.NewPKI(t)
	opts := Options{
		ExpressVPNManual: true,
		Credentials:      &client.Credentials{Username: "example-user", Password: "example-password"},
	}
	const shape = "tls-client\npull\ndev tun\nremote vpn.example.test 1194\n" +
		"ns-cert-type server\nverify-x509-name test-server- name-prefix\nauth-user-pass\n" +
		"fragment 1300\ncomp-lzo no\nmssfix 1200\nfast-io\nroute-method exe\nroute-delay 2\n" +
		"sndbuf 524288\nrcvbuf 524288\ncipher AES-256-GCM\nauth SHA512\nkey-direction 1\n"
	section := func(name, value string) string {
		return "<" + name + ">\n" + value + "\n</" + name + ">\n"
	}
	material := section("ca", string(pki.CA)) + section("cert", string(pki.Client.Certificate)) +
		section("key", string(pki.Client.PrivateKey)) + section("tls-auth",
		"-----BEGIN OpenVPN Static key V1-----\n"+strings.Repeat(strings.Repeat("12", 16)+"\n", 16)+"-----END OpenVPN Static key V1-----")
	cfg, warnings, err := Parse(strings.NewReader(shape+material), opts)
	if err != nil {
		t.Fatal(err)
	}
	end := cfg.Endpoints[0]
	if end.ExpressVPNFragmentSize != 1300 || end.Network != "udp" || end.VerifyX509Name.Mode != client.X509CommonNamePrefix ||
		!cfg.TLS.RequireServerUsage || cfg.TLS.AllowPasswordOnly || cfg.Control.Mode != client.ControlTLSAuth ||
		cfg.Control.Direction != client.KeyDirection1 || cfg.Control.Digest != "SHA512" || cfg.Credentials == nil {
		t.Fatal("ExpressVPN import lost transport, peer verification or authentication settings")
	}
	for _, tt := range []struct {
		directive string
		enabled   bool
	}{{"", true}, {"explicit-exit-notify 0\n", false}, {"explicit-exit-notify 2\n", true}} {
		cfg, _, err := Parse(strings.NewReader(shape+tt.directive+material), opts)
		if err != nil || cfg.Endpoints[0].ExplicitExitNotify != tt.enabled {
			t.Fatalf("unexpected exit-notify policy for %q: %v", tt.directive, err)
		}
	}
	blocks := strings.Replace(shape, "remote vpn.example.test 1194\n", "", 1) + material +
		"explicit-exit-notify 0\n<connection>\nremote first.example.test\n</connection>\n" +
		"<connection>\nremote second.example.test\nexplicit-exit-notify 0\nexplicit-exit-notify 1\n</connection>\n"
	multi, _, err := Parse(strings.NewReader(blocks), opts)
	if err != nil || multi.Endpoints[0].ExplicitExitNotify || !multi.Endpoints[1].ExplicitExitNotify {
		t.Fatalf("unexpected ExpressVPN connection override: %v", err)
	}
	if len(warnings) != 6 || end.MSSFix != (tunnel.MSSFix{Mode: tunnel.MSSPayload, Max: 1200}) {
		t.Fatalf("unexpected MSS policy %+v or warnings %v", end.MSSFix, warnings)
	}
	bare := strings.Replace(shape, "fragment 1300\ncomp-lzo no\nmssfix 1200", "mssfix\ncomp-lzo no\nfragment 1300", 1)
	inherited, _, err := Parse(strings.NewReader(bare+material), opts)
	if err != nil || inherited.Endpoints[0].MSSFix != (tunnel.MSSFix{Mode: tunnel.MSSPayload, Max: 1300}) {
		t.Fatalf("bare mssfix failed to inherit fragment size: %v", err)
	}
	report, err := InspectWithOptions(strings.NewReader(shape+material), opts)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range report.Entries {
		if entry.Capability == Rejected || entry.Capability == PolicyDisabled {
			t.Fatalf("rejected a recognized ExpressVPN directive: %+v", entry)
		}
	}
	tests := []struct {
		name, from, to, directive string
		code                      Code
		disable                   bool
	}{
		{"strict", "", "", "ns-cert-type", CodeUnsupported, true},
		{"compression yes", "comp-lzo no", "comp-lzo yes", "comp-lzo", CodeUnsupported, false},
		{"compression adaptive", "comp-lzo no", "comp-lzo adaptive", "comp-lzo", CodeUnsupported, false},
		{"fragment limit", "fragment 1300", "fragment 65508", "fragment", CodeValue, false},
		{"missing fragment", "fragment 1300\n", "", "fragment", CodeRequired, false},
		{"missing name", "verify-x509-name test-server- name-prefix\n", "", "verify-x509-name", CodeRequired, false},
		{"missing role", "ns-cert-type server\n", "", "remote-cert-tls", CodeRequired, false},
		{"file credentials", "auth-user-pass\n", "auth-user-pass secret.txt\n", "auth-user-pass", CodeUnsupported, false},
		{"route hook", "route-method exe", "route-up /tmp/test", "route-up", CodeUnsupported, false},
		{"tcp", "1194\n", "1194 tcp\n", "remote", CodeValue, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := opts
			options.ExpressVPNManual = !tt.disable
			text := shape
			if tt.from != "" {
				text = strings.Replace(text, tt.from, tt.to, 1)
			}
			_, _, err := Parse(strings.NewReader(text+material), options)
			var diagnostic *Diagnostic
			if !errors.As(err, &diagnostic) || diagnostic.Code != tt.code || diagnostic.Directive != tt.directive {
				t.Fatalf("expected %s for %s, got %v", tt.code, tt.directive, err)
			}
		})
	}
}

func TestExpressVPNManualSyntheticMatrix(t *testing.T) {
	pki := testkit.NewPKI(t)
	const (
		secretHost = "synthetic-express-endpoint.invalid"
		secretUser = "synthetic-express-user"
		secretPass = "synthetic-express-pass"
		prefixName = "SyntheticServer-"
	)
	opts := Options{
		ExpressVPNManual: true,
		Credentials:      &client.Credentials{Username: secretUser, Password: secretPass},
	}
	const profileBody = "dev tun\n" +
		"fast-io\n" +
		"persist-key\n" +
		"persist-tun\n" +
		"nobind\n" +
		"remote " + secretHost + " 1194\n" +
		"proto udp\n" +
		"remote-random\n" +
		"pull\n" +
		"comp-lzo no\n" +
		"tls-client\n" +
		"verify-x509-name " + prefixName + " name-prefix\n" +
		"ns-cert-type server\n" +
		"key-direction 1\n" +
		"route-method exe\n" +
		"route-delay 2\n" +
		"tun-mtu 1500\n" +
		"fragment 1300\n" +
		"mssfix 1200\n" +
		"verb 3\n" +
		"cipher AES-256-GCM\n" +
		"auth SHA512\n" +
		"sndbuf 524288\n" +
		"rcvbuf 524288\n" +
		"auth-user-pass\n"
	section := func(name, value string) string {
		return "<" + name + ">\n" + value + "\n</" + name + ">\n"
	}
	staticKey := "-----BEGIN OpenVPN Static key V1-----\n" +
		strings.Repeat(strings.Repeat("ab", 16)+"\n", 16) +
		"-----END OpenVPN Static key V1-----"
	material := section("ca", string(pki.CA)) +
		section("cert", string(pki.Client.Certificate)) +
		section("key", string(pki.Client.PrivateKey)) +
		section("tls-auth", staticKey)
	full := profileBody + material

	// Generic strict parser must reject ExpressVPN-only directives fail-closed.
	if _, _, err := Parse(strings.NewReader(full), Options{Credentials: opts.Credentials}); err == nil {
		t.Fatal("generic Parse accepted ExpressVPN manual profile")
	} else {
		var diag *Diagnostic
		if !errors.As(err, &diag) || diag.Code != CodeUnsupported || diag.Directive != "fast-io" {
			t.Fatalf("generic Parse diagnostic = %v, want unsupported_directive (fast-io)", err)
		}
	}
	// Removing only fast-io still fails closed on comp-lzo under generic Parse.
	withoutFastIO := strings.Replace(full, "fast-io\n", "", 1)
	if _, _, err := Parse(strings.NewReader(withoutFastIO), Options{Credentials: opts.Credentials}); err == nil {
		t.Fatal("generic Parse accepted comp-lzo no")
	} else {
		var diag *Diagnostic
		if !errors.As(err, &diag) || diag.Code != CodeUnsupported || diag.Directive != "comp-lzo" {
			t.Fatalf("generic Parse without fast-io = %v, want unsupported_directive (comp-lzo)", err)
		}
	}

	// Explicit ExpressVPNManual accepts the synthetic export, emits exact advisory warnings,
	// and produces a client.Config accepted by client.New.
	cfg, warnings, err := Parse(strings.NewReader(full), opts)
	if err != nil {
		t.Fatalf("ExpressVPNManual Parse failed: %v", err)
	}
	wantWarnings := []Diagnostic{
		{Code: CodeIgnored, Line: 2, Directive: "fast-io"},
		{Code: CodeIgnored, Line: 3, Directive: "persist-key"},
		{Code: CodeIgnored, Line: 4, Directive: "persist-tun"},
		{Code: CodeIgnored, Line: 15, Directive: "route-method"},
		{Code: CodeIgnored, Line: 16, Directive: "route-delay"},
		{Code: CodeIgnored, Line: 20, Directive: "verb"},
		{Code: CodeIgnored, Line: 21, Directive: "cipher"},
		{Code: CodeIgnored, Line: 23, Directive: "sndbuf"},
		{Code: CodeIgnored, Line: 24, Directive: "rcvbuf"},
	}
	if len(warnings) != len(wantWarnings) {
		t.Fatalf("warnings = %v, want %v", warnings, wantWarnings)
	}
	for i, want := range wantWarnings {
		if warnings[i] != want {
			t.Fatalf("warning[%d] = %+v, want %+v", i, warnings[i], want)
		}
	}
	end := cfg.Endpoints[0]
	if end.ExpressVPNFragmentSize != 1300 || end.TunnelMTU != 1500 || end.Network != "udp" ||
		!end.ExplicitExitNotify || end.VerifyX509Name != (client.X509Name{Mode: client.X509CommonNamePrefix, Value: prefixName}) ||
		!cfg.TLS.RequireServerUsage || cfg.TLS.AllowPasswordOnly || !cfg.RemoteRandom ||
		cfg.Control.Mode != client.ControlTLSAuth || cfg.Control.Direction != client.KeyDirection1 ||
		cfg.Control.Digest != "SHA512" || cfg.Credentials == nil {
		t.Fatalf("unexpected ExpressVPN client.Config: endpoint=%+v tls=%+v control=%+v", end, cfg.TLS, cfg.Control)
	}
	c, err := client.New(cfg)
	if err != nil {
		t.Fatalf("client.New rejected ExpressVPN config: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatalf("client.Close: %v", err)
	}

	// ExpressVPNManual + AllowPasswordOnly must conflict before reading profile material.
	badPolicy := opts
	badPolicy.AllowPasswordOnly = true
	if _, _, err := Parse(strings.NewReader(full), badPolicy); err == nil {
		t.Fatal("accepted conflicting ExpressVPNManual + AllowPasswordOnly")
	} else {
		var diag *Diagnostic
		if !errors.As(err, &diag) || diag.Code != CodeConflict {
			t.Fatalf("conflicting policy diagnostic = %v, want conflicting_directive", err)
		}
	}

	// Negative matrix covering legacy compression, malformed fragment/advisory values,
	// missing trust/auth material, identity bypass, and insecure directives.
	negatives := []struct {
		name      string
		mutate    func(string) string
		code      Code
		directive string
	}{
		{"comp-lzo yes", func(s string) string { return strings.Replace(s, "comp-lzo no", "comp-lzo yes", 1) }, CodeUnsupported, "comp-lzo"},
		{"comp-lzo adaptive", func(s string) string { return strings.Replace(s, "comp-lzo no", "comp-lzo adaptive", 1) }, CodeUnsupported, "comp-lzo"},
		{"bare comp-lzo", func(s string) string { return strings.Replace(s, "comp-lzo no", "comp-lzo", 1) }, CodeSyntax, "comp-lzo"},
		{"duplicate comp-lzo", func(s string) string { return strings.Replace(s, "comp-lzo no\n", "comp-lzo no\ncomp-lzo no\n", 1) }, CodeConflict, "comp-lzo"},
		{"missing comp-lzo", func(s string) string { return strings.Replace(s, "comp-lzo no\n", "", 1) }, CodeRequired, "comp-lzo"},
		{"compress lzo", func(s string) string { return "compress lzo\n" + s }, CodeUnsupported, "compress"},
		{"compress lz4-v2", func(s string) string { return "compress lz4-v2\n" + s }, CodeUnsupported, "compress"},
		{"fragment too small", func(s string) string { return strings.Replace(s, "fragment 1300", "fragment 255", 1) }, CodeValue, "fragment"},
		{"fragment too large", func(s string) string { return strings.Replace(s, "fragment 1300", "fragment 65508", 1) }, CodeValue, "fragment"},
		{"fragment non-numeric", func(s string) string { return strings.Replace(s, "fragment 1300", "fragment invalid", 1) }, CodeValue, "fragment"},
		{"duplicate fragment", func(s string) string {
			return strings.Replace(s, "fragment 1300\n", "fragment 1300\nfragment 1280\n", 1)
		}, CodeConflict, "fragment"},
		{"missing ca", func(s string) string { return strings.Replace(s, section("ca", string(pki.CA)), "", 1) }, CodeRequired, "ca"},
		{"missing cert", func(s string) string {
			return strings.Replace(s, section("cert", string(pki.Client.Certificate)), "", 1)
		}, CodeRequired, "cert"},
		{"missing key", func(s string) string { return strings.Replace(s, section("key", string(pki.Client.PrivateKey)), "", 1) }, CodeRequired, "key"},
		{"missing tls-auth", func(s string) string { return strings.Replace(s, section("tls-auth", staticKey), "", 1) }, CodeRequired, "tls-auth"},
		{"wrong verify-x509-name mode", func(s string) string {
			return strings.Replace(s, prefixName+" name-prefix", "vpn.example.test name", 1)
		}, CodeRequired, "verify-x509-name"},
		{"invalid ns-cert-type", func(s string) string { return strings.Replace(s, "ns-cert-type server", "ns-cert-type client", 1) }, CodeUnsupported, "ns-cert-type"},
		{"invalid route-method", func(s string) string { return strings.Replace(s, "route-method exe", "route-method ipapi", 1) }, CodeUnsupported, "route-method"},
		{"invalid mssfix", func(s string) string { return strings.Replace(s, "mssfix 1200", "mssfix -1", 1) }, CodeValue, "mssfix"},
		{"invalid sndbuf", func(s string) string { return strings.Replace(s, "sndbuf 524288", "sndbuf huge", 1) }, CodeValue, "sndbuf"},
		{"invalid rcvbuf", func(s string) string { return strings.Replace(s, "rcvbuf 524288", "rcvbuf -5", 1) }, CodeValue, "rcvbuf"},
		{"invalid route-delay", func(s string) string { return strings.Replace(s, "route-delay 2", "route-delay soon", 1) }, CodeValue, "route-delay"},
		{"cbc cipher", func(s string) string { return strings.Replace(s, "cipher AES-256-GCM", "cipher AES-256-CBC", 1) }, CodeUnsupported, "cipher"},
		{"cbc data-ciphers", func(s string) string { return "data-ciphers AES-256-CBC\n" + s }, CodeUnsupported, "data-ciphers"},
		{"compat-fixed-aead", func(s string) string { return "compat-fixed-aead AES-256-GCM\n" + s }, CodeUnsupported, "compat-fixed-aead"},
		{"ignore-unknown-option", func(s string) string { return "ignore-unknown-option fast-io\n" + s }, CodeUnsupported, "ignore-unknown-option"},
		{"script-security", func(s string) string { return "script-security 2\n" + s }, CodeUnsupported, "script-security"},
		{"up hook", func(s string) string { return "up /bin/true\n" + s }, CodeUnsupported, "up"},
		{"plugin hook", func(s string) string { return "plugin /tmp/hook.so\n" + s }, CodeUnsupported, "plugin"},
		{"inline auth-user-pass", func(s string) string {
			return strings.Replace(s, "auth-user-pass\n", "<auth-user-pass>\nu\np\n</auth-user-pass>\n", 1)
		}, CodeUnsupported, "auth-user-pass"},
		{"file auth-user-pass", func(s string) string {
			return strings.Replace(s, "auth-user-pass\n", "auth-user-pass secret-creds.txt\n", 1)
		}, CodeUnsupported, "auth-user-pass"},
		{"reneg-sec limit", func(s string) string { return "reneg-sec 86401\n" + s }, CodeValue, "reneg-sec"},
		{"tun-mtu limit", func(s string) string { return strings.Replace(s, "tun-mtu 1500", "tun-mtu 67", 1) }, CodeValue, "tun-mtu"},
		{"tcp remote", func(s string) string { return strings.Replace(s, "proto udp", "proto tcp", 1) }, CodeValue, "remote"},
	}
	for _, tc := range negatives {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Parse(strings.NewReader(tc.mutate(full)), opts)
			var diag *Diagnostic
			if !errors.As(err, &diag) || diag.Code != tc.code || diag.Directive != tc.directive {
				t.Fatalf("Parse = %v, want %s (%s)", err, tc.code, tc.directive)
			}
			for _, sensitive := range []string{secretHost, secretUser, secretPass, prefixName, "secret-creds.txt", "/tmp/hook.so"} {
				if strings.Contains(err.Error(), sensitive) {
					t.Fatalf("diagnostic leaked sensitive token %q: %v", sensitive, err)
				}
			}
		})
	}
}
