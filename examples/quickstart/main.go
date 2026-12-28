// Command quickstart connects with the public client API and demonstrates
// lifecycle and packet ownership. discardTunnel intentionally does not provide
// forwarding, routing or a TUN device; replace it with a real adapter.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/profile"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	profilePath := flag.String("profile", "", "OVPN profile path (recommended)")
	remote := flag.String("remote", "", "explicit remote host:port")
	serverName := flag.String("server-name", "", "expected server identity for an explicit remote")
	caPath := flag.String("ca", "", "CA bundle for an explicit remote")
	certPath := flag.String("cert", "", "client certificate for an explicit remote")
	keyPath := flag.String("key", "", "client private key for an explicit remote")
	credentialsPath := flag.String("credentials", "", "file containing username and password on two lines")
	pushUpdate := flag.Bool("push-update", false, "report configuration generations for live route and DNS updates")
	useSystemRoots := flag.Bool("system-roots", false, "also trust the operating-system root store")
	flag.Parse()

	var credentials *client.Credentials
	var err error
	if *credentialsPath != "" {
		credentials, err = profile.ReadCredentialsFile(*credentialsPath)
		if err != nil {
			return err
		}
	}
	cfg, diagnostics, err := loadConfig(*profilePath, *remote, *serverName, *caPath, *certPath, *keyPath, credentials, *useSystemRoots)
	for _, diagnostic := range diagnostics {
		fmt.Println(diagnostic.Error())
	}
	if err != nil {
		return err
	}
	cfg.Retry = client.RetryPolicy{MaxAttempts: 1, InitialBackoff: time.Second, MaxBackoff: 5 * time.Second}
	cfg.PushUpdate = *pushUpdate

	c, err := client.New(cfg)
	if err != nil {
		return err
	}
	defer c.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := c.Connect(ctx); err != nil {
		return err
	}
	info, ok := c.ControlInfo()
	if !ok {
		return errors.New("connected session has no control information")
	}
	fmt.Printf("connected cipher=%s data=%s tunnel=%s mtu=%d\n", info.DataCipher, info.DataFormat, info.TunnelIP, info.MaxTunnelPacketSize)
	stats := c.Stats()
	fmt.Printf("connected state=%s generations=%d packets-in=%d packets-out=%d\n", stats.State, stats.Connections, stats.PacketsReceived, stats.PacketsSent)
	if events := c.Events(0); len(events) != 0 {
		fmt.Printf("latest lifecycle event=%s\n", events[len(events)-1].Kind)
	}

	device := &discardTunnel{}
	defer device.Close()
	if err := c.RunConfigured(ctx, device, observeTunnel); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	fmt.Println("clean shutdown")
	return nil
}

// observeTunnel acknowledges metadata for the discard device only. A real
// adapter must authorize and apply the complete snapshot before returning
// success, and return a rollback even if setup only partially succeeded.
func observeTunnel(ctx context.Context, generation client.TunnelGeneration) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	settings := generation.Control.Tunnel
	fmt.Printf("tunnel generation=%d connection=%d live-update=%t routes=%d exclusions=%d\n",
		generation.Number, generation.Connection, generation.Reason == client.TunnelPushUpdate,
		len(settings.Routes()), len(settings.ExcludedRoutes()))
	return func() {
		fmt.Printf("tunnel generation=%d released\n", generation.Number)
	}, nil
}

func loadConfig(profilePath, remote, serverName, caPath, certPath, keyPath string,
	credentials *client.Credentials, useSystemRoots bool) (client.Config, []profile.Diagnostic, error) {
	if profilePath != "" {
		root, err := os.OpenRoot(filepath.Dir(profilePath))
		if err != nil {
			return client.Config{}, nil, err
		}
		defer root.Close()
		file, err := os.Open(profilePath)
		if err != nil {
			return client.Config{}, nil, err
		}
		defer file.Close()
		return profile.Parse(file, profile.Options{Root: root, Credentials: credentials})
	}
	if remote == "" || caPath == "" || certPath == "" || keyPath == "" {
		return client.Config{}, nil, errors.New("set -profile, or set -remote, -ca, -cert and -key")
	}
	host, portText, err := net.SplitHostPort(remote)
	if err != nil {
		if strings.Contains(remote, ":") {
			return client.Config{}, nil, errors.New("-remote must be host:port or a bare host name")
		}
		host, portText = remote, "1194"
	}
	if host == "" {
		return client.Config{}, nil, errors.New("empty remote host")
	}
	port, err := strconv.Atoi(strings.TrimSpace(portText))
	if err != nil || port < 1 || port > 65535 {
		return client.Config{}, nil, errors.New("invalid remote port")
	}
	ca, err := os.ReadFile(caPath)
	if err != nil {
		return client.Config{}, nil, err
	}
	cert, err := os.ReadFile(certPath)
	if err != nil {
		return client.Config{}, nil, err
	}
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return client.Config{}, nil, err
	}
	if serverName == "" {
		serverName = host
	}
	return client.Config{
		Endpoints:   []client.Endpoint{{Network: "udp", Host: host, Port: uint16(port), ServerName: serverName}},
		TLS:         &client.TLSConfig{CA: ca, Certificate: cert, PrivateKey: key, UseSystemRoots: useSystemRoots},
		Credentials: credentials,
	}, nil, nil
}
