package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/hamedsanaei/openvpn-go/internal/testkit"
)

func TestParseOptionsSecureDefaults(t *testing.T) {
	opts, err := parseOptions([]string{
		"-cert", "server.crt", "-key", "server.key", "-ca", "ca.crt",
		"-gateway", "10.49.0.1/24",
	}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if opts.network != "udp" || opts.listen.String() != "127.0.0.1:1194" ||
		opts.tunName != "ovpn0" || opts.mtu != 1500 || opts.maxSess != 64 ||
		opts.gateway.String() != "10.49.0.1/24" || opts.gateway6.IsValid() {
		t.Fatalf("unexpected defaults: %+v", opts)
	}
}

func TestParseOptionsExplicitValues(t *testing.T) {
	opts, err := parseOptions([]string{
		"-network", "tcp", "-listen", "[::1]:1194",
		"-cert", "server.crt", "-key", "server.key", "-ca", "ca.crt",
		"-gateway", "10.49.0.1/24", "-gateway6", "fd49::1/64",
		"-tun", "tun-demo0", "-mtu", "1300", "-sessions", "7",
	}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if opts.network != "tcp" || opts.listen.String() != "[::1]:1194" ||
		opts.gateway.String() != "10.49.0.1/24" || opts.gateway6.String() != "fd49::1/64" ||
		opts.tunName != "tun-demo0" || opts.mtu != 1300 || opts.maxSess != 7 {
		t.Fatalf("unexpected explicit options: %+v", opts)
	}
}

func TestParseOptionsRejectsInvalidInput(t *testing.T) {
	base := []string{
		"-cert", "server.crt", "-key", "server.key", "-ca", "ca.crt",
		"-gateway", "10.49.0.1/24",
	}
	for _, extra := range [][]string{
		{"-network", "gre"},
		{"-listen", "localhost:1194"},
		{"-listen", "127.0.0.1"},
		{"-listen", "127.0.0.1:0"},
		{"-gateway", ""},
		{"-gateway6", "10.49.0.1/24"},
		{"-tun", ""},
		{"-mtu", "67"},
		{"-mtu", "16361"},
		{"-sessions", "0"},
		{"unexpected"},
	} {
		args := append(append([]string(nil), base...), extra...)
		if _, err := parseOptions(args, &bytes.Buffer{}); err == nil {
			t.Fatalf("parseOptions(%v) unexpectedly succeeded", extra)
		}
	}
	for _, missing := range [][]string{
		{"-cert", "s", "-key", "k", "-gateway", "10.49.0.1/24"},
		{"-cert", "s", "-ca", "c", "-gateway", "10.49.0.1/24"},
		{"-key", "k", "-ca", "c", "-gateway", "10.49.0.1/24"},
	} {
		if _, err := parseOptions(missing, &bytes.Buffer{}); err == nil {
			t.Fatalf("parseOptions(%v) accepted missing required flag", missing)
		}
	}
}

func TestLoadTLSRejectsInvalidMaterial(t *testing.T) {
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert")
	key := filepath.Join(dir, "key")
	ca := filepath.Join(dir, "ca")
	for _, path := range []string{cert, key, ca} {
		if err := os.WriteFile(path, []byte("not PEM"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := loadTLS(cert, key, ca); err == nil {
		t.Fatal("invalid certificate material accepted")
	}
}

func TestRunRejectsInvalidTunnelAndReleasesOwnedSocket(t *testing.T) {
	pki := testkit.NewPKI(t)
	dir := t.TempDir()
	cert := filepath.Join(dir, "server.crt")
	key := filepath.Join(dir, "server.key")
	ca := filepath.Join(dir, "ca.crt")
	for path, data := range map[string][]byte{
		cert: pki.Server.Certificate, key: pki.Server.PrivateKey, ca: pki.CA,
	} {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	probe, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probe.LocalAddr().String()
	_ = probe.Close()

	var stdout, stderr bytes.Buffer
	err = run(context.Background(), []string{
		"-network", "udp", "-listen", addr, "-cert", cert, "-key", key, "-ca", ca,
		"-gateway", "10.49.0.1/24", "-tun", "invalid/name",
	}, &stdout, &stderr)
	if err == nil {
		t.Fatal("run accepted an invalid TUN name")
	}
	if stdout.Len() != 0 {
		t.Fatalf("run reported startup for a failed adapter: %q", stdout.String())
	}
	rebind, err := net.ListenPacket("udp4", addr)
	if err != nil {
		t.Fatalf("owned UDP socket was not released after adapter failure: %v", err)
	}
	_ = rebind.Close()
}
