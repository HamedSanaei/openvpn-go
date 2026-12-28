package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/hamedsanaei/openvpn-go/client"
)

func TestObserveTunnelGeneration(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	g := client.TunnelGeneration{Number: 2, Connection: 1, Reason: client.TunnelPushUpdate}
	release, err := observeTunnel(ctx, g)
	if err != nil || release == nil {
		t.Fatalf("live update was not acknowledged with a rollback: %v", err)
	}
	cancel()
	release()
	if release, err := observeTunnel(ctx, g); release != nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled setup returned rollback=%t err=%v", release != nil, err)
	}
}

func TestLoadConfigBuildsExplicitVerifiedEndpoint(t *testing.T) {
	dir := t.TempDir()
	write := func(name, value string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	ca, cert, key := write("ca.pem", "ca"), write("cert.pem", "cert"), write("key.pem", "key")
	cfg, diagnostics, err := loadConfig("", "vpn.example.test:443", "vpn.example.test", ca, cert, key, nil, false)
	if err != nil || len(diagnostics) != 0 || len(cfg.Endpoints) != 1 || cfg.TLS == nil {
		t.Fatalf("loadConfig failed: diagnostics=%v err=%v", diagnostics, err)
	}
	endpoint := cfg.Endpoints[0]
	if endpoint.Host != "vpn.example.test" || endpoint.Port != 443 || endpoint.ServerName != "vpn.example.test" {
		t.Fatalf("endpoint = %+v", endpoint)
	}
	if string(cfg.TLS.CA) != "ca" || string(cfg.TLS.Certificate) != "cert" || string(cfg.TLS.PrivateKey) != "key" {
		t.Fatal("explicit TLS material was not loaded")
	}
}

func TestLoadConfigRejectsIncompleteExplicitInput(t *testing.T) {
	if _, _, err := loadConfig("", "vpn.example.test:443", "", "", "", "", nil, false); err == nil {
		t.Fatal("incomplete explicit configuration was accepted")
	}
}
