package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/hamedsanaei/openvpn-go/integrations/tun"
	"github.com/hamedsanaei/openvpn-go/internal/crypt"
	openserver "github.com/hamedsanaei/openvpn-go/server"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const maxServerConfigBytes = 256 << 10

// ServerConfigFile is the typed JSON schema for `openvpn-go server`.
// Unknown fields are rejected to fail closed on typos or unsupported options.
type ServerConfigFile struct {
	Network              string             `json:"network"`
	Listen               string             `json:"listen"`
	CertificateFile      string             `json:"certificate_file"`
	KeyFile              string             `json:"key_file"`
	ClientCAFile         string             `json:"client_ca_file"`
	ClientCRLFile        string             `json:"client_crl_file,omitempty"`
	ClientFingerprints   []string           `json:"client_fingerprints,omitempty"`
	RequireClientPurpose *bool              `json:"require_client_purpose,omitempty"`
	AuthMode             string             `json:"auth_mode"`
	DuplicatePolicy      string             `json:"duplicate_policy"`
	Gateway              string             `json:"gateway"`
	GatewayIPv6          string             `json:"gateway_ipv6,omitempty"`
	Topology             string             `json:"topology"`
	TunnelMTU            int                `json:"tunnel_mtu"`
	TunName              string             `json:"tun_name"`
	ConfigureInterface   *bool              `json:"configure_interface,omitempty"`
	MaxSessions          int                `json:"max_sessions"`
	MaxPending           int                `json:"max_pending"`
	AllowUDPFloat        bool               `json:"allow_udp_float"`
	DataCiphers          []string           `json:"data_ciphers,omitempty"`
	ControlProtection    *ServerControlFile `json:"control_protection,omitempty"`
	Routes               []ServerRouteFile  `json:"routes,omitempty"`
	DNS                  *ServerDNSFile     `json:"dns,omitempty"`
	RedirectIPv4         bool               `json:"redirect_ipv4"`
	RedirectIPv6         bool               `json:"redirect_ipv6"`
}

type ServerControlFile struct {
	Mode      string `json:"mode"`
	KeyFile   string `json:"key_file,omitempty"`
	Direction string `json:"direction,omitempty"`
	Digest    string `json:"digest,omitempty"`
}

type ServerRouteFile struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Metric      *int   `json:"metric,omitempty"`
}

type ServerDNSFile struct {
	Servers        []string `json:"servers,omitempty"`
	ResolveDomains []string `json:"resolve_domains,omitempty"`
	Domain         string   `json:"domain,omitempty"`
	SearchDomains  []string `json:"search_domains,omitempty"`
}

func defaultServerTemplate() ServerConfigFile {
	configure := true
	requireClientPurpose := true
	return ServerConfigFile{
		Network:              "udp",
		Listen:               "0.0.0.0:1194",
		CertificateFile:      "pki/server.crt",
		KeyFile:              "pki/server.key",
		ClientCAFile:         "pki/ca.crt",
		RequireClientPurpose: &requireClientPurpose,
		AuthMode:             "certificate_only",
		DuplicatePolicy:      "reject",
		Gateway:              "10.49.0.1/24",
		Topology:             "subnet",
		TunnelMTU:            1500,
		TunName:              "ovpn0",
		ConfigureInterface:   &configure,
		MaxSessions:          64,
		MaxPending:           32,
		AllowUDPFloat:        false,
		ControlProtection: &ServerControlFile{
			Mode: "none",
		},
		Routes: []ServerRouteFile{},
		DNS: &ServerDNSFile{
			Servers:        []string{},
			ResolveDomains: []string{},
		},
	}
}

func writeServerTemplate(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("output path is required")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("refusing to overwrite existing file %q", path)
		}
		return fmt.Errorf("create template: %w", err)
	}
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(defaultServerTemplate()); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return fmt.Errorf("write template: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close template: %w", err)
	}
	return nil
}

type parsedServerConfig struct {
	Network            string
	Listen             netip.AddrPort
	TunName            string
	TunnelMTU          int
	ConfigureInterface bool
	ServerConfig       openserver.Config
}

func loadAndValidateServerConfig(path string) (parsedServerConfig, error) {
	f, err := os.Open(path)
	if err != nil {
		return parsedServerConfig{}, fmt.Errorf("open server config: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxServerConfigBytes+1))
	if err != nil {
		return parsedServerConfig{}, fmt.Errorf("read server config: %w", err)
	}
	if len(raw) > maxServerConfigBytes {
		return parsedServerConfig{}, errors.New("server config exceeds 256 KiB limit")
	}

	var file ServerConfigFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return parsedServerConfig{}, fmt.Errorf("decode server config: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return parsedServerConfig{}, errors.New("server config contains unexpected trailing data")
	}
	return file.build(filepath.Dir(path))
}

func resolveConfigPath(baseDir, raw string) string {
	p := strings.TrimSpace(raw)
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return filepath.Join(baseDir, filepath.FromSlash(p))
}

func validSplitDNSDomain(raw string) (string, bool) {
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if len(domain) == 0 || len(domain) > 253 {
		return "", false
	}
	for label := range strings.SplitSeq(domain, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, ch := range label {
			if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '-') {
				return "", false
			}
		}
	}
	return domain, true
}

func (f ServerConfigFile) build(baseDir string) (parsedServerConfig, error) {
	network := strings.ToLower(strings.TrimSpace(f.Network))
	if network == "" {
		network = "udp"
	}
	if network != "udp" && network != "tcp" {
		return parsedServerConfig{}, fmt.Errorf("network must be udp or tcp, got %q", f.Network)
	}
	listen, err := netip.ParseAddrPort(strings.TrimSpace(f.Listen))
	if err != nil || listen.Port() == 0 {
		return parsedServerConfig{}, errors.New("listen must be an explicit numeric host:port")
	}
	if f.AllowUDPFloat && network != "udp" {
		return parsedServerConfig{}, errors.New("allow_udp_float is supported only for udp")
	}

	authMode := strings.ToLower(strings.TrimSpace(f.AuthMode))
	if authMode == "" {
		authMode = "certificate_only"
	}
	if authMode != "certificate_only" {
		return parsedServerConfig{}, fmt.Errorf("unsupported standalone auth_mode %q (standalone CLI supports certificate_only; use the Go SDK for custom password verifiers)", f.AuthMode)
	}

	dupPolicy := openserver.DuplicateReject
	switch strings.ToLower(strings.TrimSpace(f.DuplicatePolicy)) {
	case "", "reject":
		dupPolicy = openserver.DuplicateReject
	case "allow":
		dupPolicy = openserver.DuplicateAllow
	default:
		return parsedServerConfig{}, fmt.Errorf("duplicate_policy must be reject or allow, got %q", f.DuplicatePolicy)
	}

	topology := tunnel.TopologySubnet
	switch strings.ToLower(strings.TrimSpace(f.Topology)) {
	case "", "subnet":
		topology = tunnel.TopologySubnet
	case "net30":
		topology = tunnel.TopologyNet30
	case "p2p":
		topology = tunnel.TopologyP2P
	default:
		return parsedServerConfig{}, fmt.Errorf("topology must be subnet, net30 or p2p, got %q", f.Topology)
	}

	var gw4, gw6 netip.Prefix
	if strings.TrimSpace(f.Gateway) != "" {
		gw4, err = netip.ParsePrefix(strings.TrimSpace(f.Gateway))
		if err != nil || !gw4.IsValid() || !gw4.Addr().Is4() {
			return parsedServerConfig{}, errors.New("gateway must be a valid IPv4 prefix")
		}
	}
	if strings.TrimSpace(f.GatewayIPv6) != "" {
		gw6, err = netip.ParsePrefix(strings.TrimSpace(f.GatewayIPv6))
		if err != nil || !gw6.IsValid() || !gw6.Addr().Is6() {
			return parsedServerConfig{}, errors.New("gateway_ipv6 must be a valid IPv6 prefix")
		}
	}
	if !gw4.IsValid() && !gw6.IsValid() {
		return parsedServerConfig{}, errors.New("at least one of gateway or gateway_ipv6 is required")
	}

	mtu := f.TunnelMTU
	if mtu == 0 {
		mtu = tun.DefaultMTU
	}
	if mtu < 68 || mtu > 16360 || (gw6.IsValid() && mtu < 1280) {
		return parsedServerConfig{}, fmt.Errorf("tunnel_mtu %d is out of supported range", mtu)
	}
	tunName := strings.TrimSpace(f.TunName)
	if tunName == "" {
		tunName = "ovpn0"
	}
	if !validInterfaceName(tunName) {
		return parsedServerConfig{}, fmt.Errorf("invalid tun_name %q", tunName)
	}
	if f.MaxSessions < 0 || f.MaxPending < 0 {
		return parsedServerConfig{}, errors.New("max_sessions and max_pending must be non-negative")
	}

	if len(f.DataCiphers) > 0 {
		if _, err := crypt.DataCiphers(f.DataCiphers); err != nil {
			return parsedServerConfig{}, fmt.Errorf("invalid data_ciphers: %w", err)
		}
	}

	var routes []tunnel.Route
	for _, r := range f.Routes {
		dest, err := netip.ParsePrefix(strings.TrimSpace(r.Destination))
		if err != nil || !dest.IsValid() {
			return parsedServerConfig{}, fmt.Errorf("invalid route destination %q", r.Destination)
		}
		tr := tunnel.Route{Destination: dest}
		if strings.TrimSpace(r.Gateway) != "" {
			gw, err := netip.ParseAddr(strings.TrimSpace(r.Gateway))
			if err != nil {
				return parsedServerConfig{}, fmt.Errorf("invalid route gateway %q", r.Gateway)
			}
			tr.Gateway = gw
		}
		if r.Metric != nil {
			if *r.Metric < 0 || *r.Metric > 2147483647 {
				return parsedServerConfig{}, fmt.Errorf("route metric %d is out of range", *r.Metric)
			}
			tr.Metric = uint32(*r.Metric)
			tr.HasMetric = true
		}
		routes = append(routes, tr)
	}

	var dnsCfg tunnel.DNSConfig
	if f.DNS != nil {
		if strings.TrimSpace(f.DNS.Domain) != "" || len(f.DNS.SearchDomains) > 0 {
			return parsedServerConfig{}, errors.New("dns.domain and dns.search_domains (global DNS metadata) are unsupported in standalone mode; configure split DNS with dns.servers and dns.resolve_domains")
		}
		if len(f.DNS.Servers) == 0 && len(f.DNS.ResolveDomains) > 0 {
			return parsedServerConfig{}, errors.New("dns.resolve_domains requires at least one entry in dns.servers")
		}
		if len(f.DNS.Servers) > 0 {
			if len(f.DNS.ResolveDomains) == 0 {
				return parsedServerConfig{}, errors.New("dns.servers requires explicit dns.resolve_domains for split DNS; unrestricted global DNS is unsupported in standalone mode")
			}
			if len(f.DNS.Servers) > 8 {
				return parsedServerConfig{}, errors.New("dns.servers exceeds maximum of 8 addresses")
			}
			if len(f.DNS.ResolveDomains) > 10 {
				return parsedServerConfig{}, errors.New("dns.resolve_domains exceeds maximum of 10 domains")
			}
			var addrs []netip.AddrPort
			for _, s := range f.DNS.Servers {
				addr, err := netip.ParseAddr(strings.TrimSpace(s))
				if err != nil || !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" || !addr.IsGlobalUnicast() {
					return parsedServerConfig{}, fmt.Errorf("invalid dns server %q", s)
				}
				ep := netip.AddrPortFrom(addr, 53)
				if slices.Contains(addrs, ep) {
					return parsedServerConfig{}, fmt.Errorf("duplicate dns server %q", s)
				}
				addrs = append(addrs, ep)
			}
			var domains []string
			for _, rawDomain := range f.DNS.ResolveDomains {
				domain, ok := validSplitDNSDomain(rawDomain)
				if !ok {
					return parsedServerConfig{}, fmt.Errorf("invalid dns resolve_domain %q", rawDomain)
				}
				if slices.Contains(domains, domain) {
					return parsedServerConfig{}, fmt.Errorf("duplicate dns resolve_domain %q", rawDomain)
				}
				domains = append(domains, domain)
			}
			dnsCfg.Servers = []tunnel.DNSServer{{
				Addresses:      addrs,
				ResolveDomains: domains,
				Transport:      tunnel.DNSPlain,
			}}
		}
	}

	certFile := resolveConfigPath(baseDir, f.CertificateFile)
	keyFile := resolveConfigPath(baseDir, f.KeyFile)
	caFile := resolveConfigPath(baseDir, f.ClientCAFile)
	if certFile == "" || keyFile == "" || caFile == "" {
		return parsedServerConfig{}, errors.New("certificate_file, key_file and client_ca_file are required")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return parsedServerConfig{}, errors.New("failed to load server certificate/key pair")
	}
	caPEM, err := os.ReadFile(caFile)
	if err != nil {
		return parsedServerConfig{}, errors.New("failed to read client_ca_file")
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return parsedServerConfig{}, errors.New("client_ca_file contains no usable PEM certificates")
	}

	var crlPEM []byte
	if crlFile := resolveConfigPath(baseDir, f.ClientCRLFile); crlFile != "" {
		crlPEM, err = os.ReadFile(crlFile)
		if err != nil {
			return parsedServerConfig{}, errors.New("failed to read client_crl_file")
		}
	}

	var ctrl openserver.ControlProtection
	if f.ControlProtection != nil {
		mode := strings.ToLower(strings.TrimSpace(f.ControlProtection.Mode))
		switch mode {
		case "", "none":
		case "tls-auth", "tls-crypt", "tls-crypt-v2":
			ctrlKeyFile := resolveConfigPath(baseDir, f.ControlProtection.KeyFile)
			if ctrlKeyFile == "" {
				return parsedServerConfig{}, fmt.Errorf("control_protection.key_file is required for mode %q", mode)
			}
			keyBytes, err := os.ReadFile(ctrlKeyFile)
			if err != nil {
				return parsedServerConfig{}, errors.New("failed to read control_protection.key_file")
			}
			ctrl.Key = keyBytes
			ctrl.Digest = strings.ToUpper(strings.TrimSpace(f.ControlProtection.Digest))
			switch mode {
			case "tls-auth":
				ctrl.Mode = openserver.ControlTLSAuth
				switch strings.TrimSpace(f.ControlProtection.Direction) {
				case "", "bidirectional":
					ctrl.Direction = openserver.KeyBidirectional
				case "0":
					ctrl.Direction = openserver.KeyDirection0
				case "1":
					ctrl.Direction = openserver.KeyDirection1
				default:
					return parsedServerConfig{}, errors.New("control_protection.direction must be 0, 1 or bidirectional")
				}
			case "tls-crypt":
				ctrl.Mode = openserver.ControlTLSCrypt
			case "tls-crypt-v2":
				ctrl.Mode = openserver.ControlTLSCryptV2
			}
		default:
			return parsedServerConfig{}, fmt.Errorf("unsupported control_protection.mode %q", f.ControlProtection.Mode)
		}
	}

	requireClientPurpose := true
	if f.RequireClientPurpose != nil {
		requireClientPurpose = *f.RequireClientPurpose
	}

	configureInterface := true
	if f.ConfigureInterface != nil {
		configureInterface = *f.ConfigureInterface
	}

	srvCfg := openserver.Config{
		Certificate:          cert,
		ClientCAs:            caPool,
		ClientCRL:            crlPEM,
		ClientFingerprints:   f.ClientFingerprints,
		RequireClientPurpose: requireClientPurpose,
		AuthMode:             openserver.CertificateOnly,
		DuplicatePolicy:      dupPolicy,
		Gateway:              gw4,
		GatewayIPv6:          gw6,
		Topology:             topology,
		TunnelMTU:            mtu,
		MaxSessions:          f.MaxSessions,
		MaxPending:           f.MaxPending,
		AllowUDPFloat:        f.AllowUDPFloat,
		DataCiphers:          f.DataCiphers,
		Control:              ctrl,
		Routes:               routes,
		DNS:                  dnsCfg,
		RedirectIPv4:         f.RedirectIPv4,
		RedirectIPv6:         f.RedirectIPv6,
	}

	return parsedServerConfig{
		Network:            network,
		Listen:             listen,
		TunName:            tunName,
		TunnelMTU:          mtu,
		ConfigureInterface: configureInterface,
		ServerConfig:       srvCfg,
	}, nil
}

func validInterfaceName(name string) bool {
	if len(name) == 0 || len(name) > 15 || name[0] < 'a' || name[0] > 'z' {
		return false
	}
	for _, ch := range name {
		if !(ch >= 'a' && ch <= 'z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
			return false
		}
	}
	return true
}
