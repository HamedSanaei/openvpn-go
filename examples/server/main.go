// Command server is a minimal runnable example of embedding the native
// OpenVPN server with the optional Linux TUN packet adapter. Host addresses,
// routes, DNS, firewall, forwarding/NAT and privilege provisioning remain
// caller-owned; this example deliberately does not modify them.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"syscall"

	"github.com/hamedsanaei/openvpn-go/integrations/tun"
	openserver "github.com/hamedsanaei/openvpn-go/server"
)

type options struct {
	network  string
	listen   netip.AddrPort
	certFile string
	keyFile  string
	caFile   string
	gateway  netip.Prefix
	gateway6 netip.Prefix
	tunName  string
	mtu      int
	maxSess  int
}

func parseOptions(args []string, stderr io.Writer) (options, error) {
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var opts options
	var listen, gateway6 string
	fs.StringVar(&opts.network, "network", "udp", "outer transport: udp or tcp")
	fs.StringVar(&listen, "listen", "127.0.0.1:1194", "explicit numeric listen address (no hostnames)")
	fs.StringVar(&opts.certFile, "cert", "", "server certificate PEM file")
	fs.StringVar(&opts.keyFile, "key", "", "server private key PEM file")
	fs.StringVar(&opts.caFile, "ca", "", "client trust CA PEM file")
	var gateway string
	fs.StringVar(&gateway, "gateway", "", "IPv4 gateway prefix, for example 10.49.0.1/24")
	fs.StringVar(&gateway6, "gateway6", "", "optional IPv6 gateway prefix")
	fs.StringVar(&opts.tunName, "tun", "ovpn0", "fresh nonpersistent TUN interface name")
	fs.IntVar(&opts.mtu, "mtu", 1500, "tunnel and adapter packet ceiling")
	fs.IntVar(&opts.maxSess, "sessions", 64, "maximum concurrent authenticated sessions")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: server -cert FILE -key FILE -ca FILE -gateway PREFIX [flags]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return options{}, err
	}
	if fs.NArg() != 0 {
		return options{}, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}
	if opts.network != "udp" && opts.network != "tcp" {
		return options{}, fmt.Errorf("-network must be udp or tcp")
	}
	listenAddr, err := netip.ParseAddrPort(listen)
	if err != nil || listenAddr.Port() == 0 {
		return options{}, fmt.Errorf("-listen must be an explicit numeric host:port")
	}
	opts.listen = listenAddr
	if opts.certFile == "" || opts.keyFile == "" || opts.caFile == "" {
		return options{}, fmt.Errorf("-cert, -key and -ca are required")
	}
	opts.gateway, err = netip.ParsePrefix(gateway)
	if err != nil || !opts.gateway.IsValid() || !opts.gateway.Addr().Is4() {
		return options{}, fmt.Errorf("-gateway must be an IPv4 prefix")
	}
	if gateway6 != "" {
		opts.gateway6, err = netip.ParsePrefix(gateway6)
		if err != nil || !opts.gateway6.IsValid() || !opts.gateway6.Addr().Is6() {
			return options{}, fmt.Errorf("-gateway6 must be an IPv6 prefix")
		}
	}
	if opts.tunName == "" {
		return options{}, fmt.Errorf("-tun must not be empty")
	}
	if opts.mtu < 68 || opts.mtu > 16360 || opts.maxSess < 1 {
		return options{}, fmt.Errorf("invalid -mtu or -sessions")
	}
	return opts, nil
}

func loadTLS(certFile, keyFile, caFile string) (tls.Certificate, *x509.CertPool, error) {
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("load server certificate/key: %w", err)
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return tls.Certificate{}, nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return tls.Certificate{}, nil, errors.New("client CA file contains no usable certificates")
	}
	return certificate, pool, nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) (err error) {
	opts, err := parseOptions(args, stderr)
	if err != nil {
		return err
	}
	certificate, pool, err := loadTLS(opts.certFile, opts.keyFile, opts.caFile)
	if err != nil {
		return err
	}
	cfg := openserver.Config{
		Certificate: certificate,
		ClientCAs:   pool,
		Gateway:     opts.gateway,
		GatewayIPv6: opts.gateway6,
		TunnelMTU:   opts.mtu,
		MaxSessions: opts.maxSess,
	}

	network := opts.network + "4"
	if opts.listen.Addr().Is6() {
		network = opts.network + "6"
	}
	var srv *openserver.Server
	if opts.network == "tcp" {
		listener, listenErr := net.Listen(network, opts.listen.String())
		if listenErr != nil {
			return fmt.Errorf("listen: %w", listenErr)
		}
		srv, err = openserver.NewTCP(cfg, listener)
		if err != nil {
			_ = listener.Close()
			return err
		}
	} else {
		socket, listenErr := net.ListenPacket(network, opts.listen.String())
		if listenErr != nil {
			return fmt.Errorf("listen: %w", listenErr)
		}
		srv, err = openserver.NewUDP(cfg, socket)
		if err != nil {
			_ = socket.Close()
			return err
		}
	}
	device, err := tun.Open(tun.Config{Name: opts.tunName, MTU: opts.mtu})
	if err != nil {
		_ = srv.Close()
		return fmt.Errorf("open TUN %q: %w", opts.tunName, err)
	}
	fmt.Fprintf(stdout, "starting OpenVPN server on %s (%s), TUN %s; configure host address/routes separately\n",
		opts.listen, opts.network, device.Name())
	startErr := srv.Start(ctx, device)
	closeErr := srv.Close()
	adapterErr := device.Close()
	var errs []error
	if startErr != nil && !(ctx.Err() != nil && errors.Is(startErr, ctx.Err())) {
		errs = append(errs, startErr)
	}
	if closeErr != nil {
		errs = append(errs, closeErr)
	}
	if adapterErr != nil {
		errs = append(errs, fmt.Errorf("close TUN: %w", adapterErr))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "OpenVPN server stopped")
	return nil
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "server:", err)
		os.Exit(1)
	}
}
