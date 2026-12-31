package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hamedsanaei/openvpn-go/client"
	"github.com/hamedsanaei/openvpn-go/integrations/hostnet"
	"github.com/hamedsanaei/openvpn-go/integrations/tun"
	"github.com/hamedsanaei/openvpn-go/profile"
	openserver "github.com/hamedsanaei/openvpn-go/server"
	"github.com/hamedsanaei/openvpn-go/tunnel"
)

const (
	exitOK      = 0
	exitRuntime = 1
	exitUsage   = 2
	exitConfig  = 3
)

type runtimeHooks struct {
	openTUN                 func(tun.Config) (tunnel.PacketConn, string, error)
	newHostBackend          func(link string, table uint32, enableDNS bool) (hostnet.Backend, error)
	scopeDir                func() (string, error)
	setLinkUp               func(ctx context.Context, link string, mtu int, ipv4, ipv6 bool) (func(), error)
	precheckServerInterface func(ctx context.Context, plan hostnet.Plan) error
	applyServerInterface    func(ctx context.Context, plan hostnet.Plan, mtu int) error
	clearServerInterface    func(ctx context.Context, plan hostnet.Plan) error
}

func defaultHooks() runtimeHooks {
	return runtimeHooks{
		openTUN: func(cfg tun.Config) (tunnel.PacketConn, string, error) {
			dev, err := tun.Open(cfg)
			if err != nil {
				return nil, "", err
			}
			return dev, dev.Name(), nil
		},
		newHostBackend:          newPlatformHostBackend,
		scopeDir:                defaultPlatformScopeDir,
		setLinkUp:               setInterfaceLinkUp,
		precheckServerInterface: precheckPlatformServerInterface,
		applyServerInterface:    applyPlatformServerInterface,
		clearServerInterface:    clearPlatformServerInterface,
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, defaultHooks())
	stop()
	os.Exit(code)
}

const rootUsage = `Usage: openvpn-go <command> [flags]

Commands:
  version                 Print build version and target metadata
  doctor                  Run OS, privilege, tunnel-driver and tool preflight checks
  inspect                 Inspect an .ovpn client profile and report directive capabilities
  client validate         Validate an .ovpn client profile and credentials policy
  client run              Start a standalone OpenVPN client with a Layer-3 tunnel
  server init             Write a safe minimal server.json configuration template
  server validate         Validate a server.json configuration and PKI material
  server run              Start a standalone OpenVPN server with a Layer-3 tunnel
  help [command]          Show help for openvpn-go or a subcommand

Global flags:
  -h, --help              Show help
  -v, --version           Show version

Exit codes:
  0  Success or help
  1  Runtime, network, privilege or tunnel error
  2  Invalid CLI usage, unknown flag or conflicting flags
  3  Configuration, profile or policy validation error
`

func run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, hooks runtimeHooks) int {
	if hooks.openTUN == nil {
		hooks.openTUN = defaultHooks().openTUN
	}
	if hooks.newHostBackend == nil {
		hooks.newHostBackend = newPlatformHostBackend
	}
	if hooks.scopeDir == nil {
		hooks.scopeDir = defaultPlatformScopeDir
	}
	if hooks.setLinkUp == nil {
		hooks.setLinkUp = setInterfaceLinkUp
	}
	if hooks.applyServerInterface == nil {
		hooks.applyServerInterface = applyPlatformServerInterface
		if hooks.precheckServerInterface == nil {
			hooks.precheckServerInterface = precheckPlatformServerInterface
		}
	}
	if hooks.clearServerInterface == nil {
		hooks.clearServerInterface = clearPlatformServerInterface
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, rootUsage)
		return exitUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		return runHelp(args[1:], stdout, stderr)
	case "-v", "--version":
		if len(args) > 1 {
			fmt.Fprintln(stderr, "openvpn-go: unexpected arguments after --version")
			return exitUsage
		}
		if err := writeVersion(stdout, false); err != nil {
			fmt.Fprintln(stderr, "openvpn-go: could not write output")
			return exitRuntime
		}
		return exitOK
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "doctor":
		return runDoctor(args[1:], stdout, stderr)
	case "inspect":
		return runInspect(args[1:], stdin, stdout, stderr)
	case "client":
		return runClient(ctx, args[1:], stdout, stderr, hooks)
	case "server":
		return runServer(ctx, args[1:], stdout, stderr, hooks)
	default:
		fmt.Fprintf(stderr, "openvpn-go: unknown command %q\n\n%s", args[0], rootUsage)
		return exitUsage
	}
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stdout, rootUsage)
		return exitOK
	}
	switch args[0] {
	case "version":
		return runVersion([]string{"--help"}, stdout, stderr)
	case "doctor":
		return runDoctor([]string{"--help"}, stdout, stderr)
	case "inspect":
		return runInspect([]string{"--help"}, nil, stdout, stderr)
	case "client":
		if len(args) > 1 {
			return runClient(context.Background(), []string{args[1], "--help"}, stdout, stderr, defaultHooks())
		}
		return runClient(context.Background(), []string{"--help"}, stdout, stderr, defaultHooks())
	case "server":
		if len(args) > 1 {
			return runServer(context.Background(), []string{args[1], "--help"}, stdout, stderr, defaultHooks())
		}
		return runServer(context.Background(), []string{"--help"}, stdout, stderr, defaultHooks())
	default:
		fmt.Fprintf(stderr, "openvpn-go: unknown help topic %q\n", args[0])
		return exitUsage
	}
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openvpn-go version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "output structured JSON")
	usage := "Usage: openvpn-go version [--json]\n"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "openvpn-go version: %v\n%s", err, usage)
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "openvpn-go version: unexpected positional arguments\n%s", usage)
		return exitUsage
	}
	if err := writeVersion(stdout, *asJSON); err != nil {
		fmt.Fprintln(stderr, "openvpn-go version: could not write output")
		return exitRuntime
	}
	return exitOK
}

func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openvpn-go doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "output structured JSON")
	configPath := fs.String("config", "", "optional client .ovpn or server .json config to validate")
	wintunDLL := fs.String("wintun-dll", "", "optional explicit absolute path to official wintun.dll on Windows")
	usage := "Usage: openvpn-go doctor [--json] [--config PATH] [--wintun-dll PATH]\n"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "openvpn-go doctor: %v\n%s", err, usage)
		return exitUsage
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "openvpn-go doctor: unexpected positional arguments\n%s", usage)
		return exitUsage
	}
	report := buildDoctorReport(*configPath, *wintunDLL)
	if err := writeDoctor(stdout, report, *asJSON); err != nil {
		fmt.Fprintln(stderr, "openvpn-go doctor: could not write output")
		return exitRuntime
	}
	if !report.Ready {
		return exitRuntime
	}
	return exitOK
}

type profileFlags struct {
	rootDir            string
	credentialsFile    string
	allowPasswordOnly  bool
	allowCompatHints   bool
	allowLegacyUDPFrag bool
	allowStubFraming   bool
	allowCNPrefix      bool
	classicKM2         bool
	serverTrust        string
	serverName         string
}

func bindProfileFlags(fs *flag.FlagSet, pf *profileFlags, withCredentials bool) {
	defaultRoot := strings.TrimSpace(os.Getenv("OPENVPN_GO_PROFILE_ROOT"))
	fs.StringVar(&pf.rootDir, "root", defaultRoot, "authorized directory for external profile file references (default $OPENVPN_GO_PROFILE_ROOT)")
	if withCredentials {
		defaultCreds := strings.TrimSpace(os.Getenv("OPENVPN_GO_CREDENTIALS_FILE"))
		fs.StringVar(&pf.credentialsFile, "credentials-file", defaultCreds, "two-line OpenVPN username/password file (default $OPENVPN_GO_CREDENTIALS_FILE)")
	}
	fs.BoolVar(&pf.allowPasswordOnly, "allow-password-only", false, "authorize profiles without client certificate/key")
	fs.BoolVar(&pf.allowCompatHints, "allow-compat-hints", false, "ignore curated compatibility hints without enabling scripts, compression or CBC")
	fs.BoolVar(&pf.allowLegacyUDPFrag, "allow-legacy-udp-fragmentation", false, "allow explicit UDP fragment directives")
	fs.BoolVar(&pf.allowStubFraming, "allow-stub-framing", false, "allow uncompressed stub framing directives")
	fs.BoolVar(&pf.allowCNPrefix, "allow-cn-prefix-fallback", false, "allow CN prefix fallback with pinned CA and server EKU")
	fs.BoolVar(&pf.classicKM2, "classic-km2", false, "explicitly authorize classic key-method-2 AES-GCM negotiation")
	fs.StringVar(&pf.serverTrust, "server-trust", "auto", "server identity trust mode: auto, common-name, or remote-ip-san")
	fs.StringVar(&pf.serverName, "server-name", "", "exact server certificate common name for --server-trust common-name")
}

func (pf *profileFlags) toOptions() (profile.Options, error) {
	var trustMode profile.ServerTrustMode
	switch strings.ToLower(strings.TrimSpace(pf.serverTrust)) {
	case "", "auto":
		trustMode = profile.ServerTrustAuto
	case "common-name":
		trustMode = profile.ServerTrustCommonName
	case "remote-ip-san":
		trustMode = profile.ServerTrustRemoteIPSAN
	default:
		return profile.Options{}, fmt.Errorf("invalid --server-trust %q (expected auto, common-name or remote-ip-san)", pf.serverTrust)
	}
	opts := profile.Options{
		AllowPasswordOnly:           pf.allowPasswordOnly,
		AllowCompatHints:            pf.allowCompatHints,
		AllowLegacyUDPFragmentation: pf.allowLegacyUDPFrag,
		AllowStubFraming:            pf.allowStubFraming,
		AllowCNPrefixFallback:       pf.allowCNPrefix,
		ClassicKM2:                  pf.classicKM2,
		ServerTrustMode:             trustMode,
		ServerName:                  pf.serverName,
	}
	if err := opts.ValidateImportPolicy(); err != nil {
		return profile.Options{}, err
	}
	return opts, nil
}

func openProfileMaterial(pf *profileFlags, opts *profile.Options) (func(), error) {
	var closeRoot func()
	if pf.credentialsFile != "" {
		if strings.ContainsAny(pf.credentialsFile, "\r\n\x00") {
			return nil, errors.New("invalid credentials file path")
		}
		creds, err := profile.ReadCredentialsFile(pf.credentialsFile)
		if err != nil {
			return nil, err
		}
		opts.Credentials = creds
	}
	if pf.rootDir != "" {
		if strings.ContainsAny(pf.rootDir, "\r\n\x00") {
			return nil, errors.New("invalid authorized reference root directory")
		}
		root, err := os.OpenRoot(pf.rootDir)
		if err != nil {
			return nil, errors.New("could not open authorized reference root directory")
		}
		opts.Root = root
		closeRoot = func() { _ = root.Close() }
	}
	if closeRoot == nil {
		closeRoot = func() {}
	}
	return closeRoot, nil
}

func validateServiceClientConfig(cfg client.Config) error {
	if cfg.Authentication.Interactive() || cfg.Retry.AuthRetry == client.AuthRetryInteract {
		return errors.New("interactive authentication or challenge profiles are unsupported in non-interactive --service mode")
	}
	return nil
}

func runInspect(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openvpn-go inspect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "path to client .ovpn profile (or '-' for stdin)")
	asJSON := fs.Bool("json", false, "output redacted directive capability report as JSON")
	var pf profileFlags
	bindProfileFlags(fs, &pf, false)

	usage := "Usage: openvpn-go inspect --config client.ovpn|--config - [--json] [--root DIR] [capability flags]\n"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "openvpn-go inspect: %v\n%s", err, usage)
		return exitUsage
	}
	if fs.NArg() != 0 || *configPath == "" {
		fmt.Fprintf(stderr, "openvpn-go inspect: --config is required\n%s", usage)
		return exitUsage
	}
	opts, err := pf.toOptions()
	if err != nil {
		fmt.Fprintln(stderr, "openvpn-go inspect:", err)
		return exitConfig
	}
	var reader io.Reader
	if *configPath == "-" {
		if stdin == nil {
			fmt.Fprintln(stderr, "openvpn-go inspect: stdin unavailable")
			return exitConfig
		}
		reader = stdin
	} else {
		f, err := os.Open(*configPath)
		if err != nil {
			fmt.Fprintln(stderr, "openvpn-go inspect: could not open profile")
			return exitConfig
		}
		defer f.Close()
		reader = f
	}
	report, err := profile.InspectWithOptions(reader, opts)
	if *asJSON {
		if err != nil {
			if len(report.Entries) > 0 {
				_ = json.NewEncoder(stdout).Encode(report)
			}
			fmt.Fprintln(stderr, "openvpn-go inspect:", err)
			return exitConfig
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintln(stderr, "openvpn-go inspect: could not write output")
			return exitRuntime
		}
	} else {
		if err != nil {
			fmt.Fprintln(stderr, "openvpn-go inspect:", err)
			return exitConfig
		}
		var supported, ignored, rejected, disabled int
		for _, e := range report.Entries {
			switch e.Capability {
			case profile.Supported:
				supported++
			case profile.Ignored:
				ignored++
			case profile.Rejected:
				rejected++
			case profile.PolicyDisabled:
				disabled++
			}
		}
		fmt.Fprintf(stdout, "Entries: %d (supported=%d ignored=%d policy-disabled=%d rejected=%d incomplete=%t)\n",
			len(report.Entries), supported, ignored, disabled, rejected, report.Incomplete)
	}
	if report.Incomplete {
		return exitConfig
	}
	for _, entry := range report.Entries {
		if entry.Capability == profile.Rejected || entry.Capability == profile.PolicyDisabled {
			return exitConfig
		}
	}
	return exitOK
}

const clientUsage = `Usage: openvpn-go client <validate|run> [flags]

Subcommands:
  validate    Validate a client .ovpn profile and credentials without dialing
  run         Connect and forward Layer-3 IP packets through a host TUN interface
`

func runClient(ctx context.Context, args []string, stdout, stderr io.Writer, hooks runtimeHooks) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, clientUsage)
		return exitUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, clientUsage)
		return exitOK
	case "validate":
		return runClientValidate(args[1:], stdout, stderr)
	case "run":
		return runClientRun(ctx, args[1:], stdout, stderr, hooks)
	default:
		fmt.Fprintf(stderr, "openvpn-go client: unknown subcommand %q\n\n%s", args[0], clientUsage)
		return exitUsage
	}
}

func loadClientConfig(configPath string, pf *profileFlags) (client.Config, []profile.Diagnostic, error) {
	opts, err := pf.toOptions()
	if err != nil {
		return client.Config{}, nil, err
	}
	closeMaterial, err := openProfileMaterial(pf, &opts)
	if err != nil {
		return client.Config{}, nil, err
	}
	defer closeMaterial()
	f, err := os.Open(configPath)
	if err != nil {
		return client.Config{}, nil, errors.New("could not open client profile")
	}
	defer f.Close()
	cfg, warnings, err := profile.Parse(f, opts)
	if err != nil {
		return client.Config{}, warnings, err
	}
	c, err := client.New(cfg)
	if err != nil {
		return client.Config{}, warnings, err
	}
	_ = c.Close()
	return cfg, warnings, nil
}

func runClientValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openvpn-go client validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "path to client .ovpn profile")
	asJSON := fs.Bool("json", false, "output structured JSON summary")
	useService := fs.Bool("service", false, "enforce non-interactive service-mode profile restrictions")
	var pf profileFlags
	bindProfileFlags(fs, &pf, true)
	usage := "Usage: openvpn-go client validate --config client.ovpn [--credentials-file FILE] [--root DIR] [--service] [--json] [capability flags]\n"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "openvpn-go client validate: %v\n%s", err, usage)
		return exitUsage
	}
	if fs.NArg() != 0 || *configPath == "" {
		fmt.Fprintf(stderr, "openvpn-go client validate: --config is required\n%s", usage)
		return exitUsage
	}
	cfg, warnings, err := loadClientConfig(*configPath, &pf)
	if err != nil {
		for _, w := range warnings {
			fmt.Fprintln(stderr, "warning:", w)
		}
		fmt.Fprintln(stderr, "openvpn-go client validate:", err)
		return exitConfig
	}
	if *useService {
		if err := validateServiceClientConfig(cfg); err != nil {
			fmt.Fprintln(stderr, "openvpn-go client validate:", err)
			return exitConfig
		}
	}
	if *asJSON {
		out := struct {
			Valid        bool                 `json:"valid"`
			Remotes      int                  `json:"remotes"`
			RemoteRandom bool                 `json:"remote_random"`
			Warnings     []profile.Diagnostic `json:"warnings,omitempty"`
		}{
			Valid:        true,
			Remotes:      len(cfg.Endpoints),
			RemoteRandom: cfg.RemoteRandom,
			Warnings:     warnings,
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "openvpn-go client validate: could not write output")
			return exitRuntime
		}
		return exitOK
	}
	for _, w := range warnings {
		fmt.Fprintln(stderr, "warning:", w)
	}
	fmt.Fprintf(stdout, "Valid client profile. Remotes: %d. Remote random: %t. Warnings: %d.\n",
		len(cfg.Endpoints), cfg.RemoteRandom, len(warnings))
	return exitOK
}

func defaultPrivateAddressAllow() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("100.64.0.0/10"),
		netip.MustParsePrefix("fc00::/7"),
	}
}

func parsePrefixCSV(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		pfx, err := netip.ParsePrefix(p)
		if err != nil || !pfx.IsValid() || pfx != pfx.Masked() {
			return nil, fmt.Errorf("invalid canonical CIDR prefix %q", p)
		}
		out = append(out, pfx)
	}
	return out, nil
}

func parseAddrCSV(raw string) ([]netip.Addr, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Addr, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		addr, err := netip.ParseAddr(p)
		if err != nil || !addr.IsValid() {
			return nil, fmt.Errorf("invalid IP address %q", p)
		}
		out = append(out, addr.Unmap())
	}
	return out, nil
}

func parseStringCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.ToLower(strings.TrimSpace(p))
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func parseEnvUint(name string) (uint, bool, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return 0, false, nil
	}
	val, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, true, fmt.Errorf("invalid %s=%q", name, raw)
	}
	return uint(val), true, nil
}

func runClientRun(ctx context.Context, args []string, stdout, stderr io.Writer, hooks runtimeHooks) int {
	envTable, hasEnvTable, envTableErr := parseEnvUint("OPENVPN_GO_ROUTE_TABLE")
	defaultTable := uint(1050)
	if hasEnvTable && envTableErr == nil {
		defaultTable = envTable
	}
	envPrio, hasEnvPrio, envPrioErr := parseEnvUint("OPENVPN_GO_RULE_PRIORITY")
	defaultPrio := uint(0)
	if hasEnvPrio && envPrioErr == nil {
		defaultPrio = envPrio
	}

	fs := flag.NewFlagSet("openvpn-go client run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "path to client .ovpn profile")
	tunName := fs.String("tun", "ovpn0", "fresh nonpersistent Layer-3 TUN interface name")
	mtu := fs.Int("mtu", tun.DefaultMTU, "TUN adapter packet ceiling")
	mode := fs.String("mode", "managed", "host network mode: managed (transactional IP/route/DNS) or manual (TUN device only)")
	table := fs.Uint("table", defaultTable, "dedicated host routing table / scope ID (1000..30000 default; >30000 requires --rule-priority; default $OPENVPN_GO_ROUTE_TABLE or 1050)")
	rulePriority := fs.Uint("rule-priority", defaultPrio, "explicit Linux policy rule priority (1000..30000; 0 uses --table injectively; default $OPENVPN_GO_RULE_PRIORITY)")
	addrAllowRaw := fs.String("address-allow", "", "comma-separated CIDR allowlist for assigned tunnel IPs (default RFC1918/CGNAT/ULA)")
	routeAllowRaw := fs.String("route-allow", "", "comma-separated CIDR allowlist for pushed on-link routes (empty ignores pushed routes)")
	dnsAllowRaw := fs.String("dns-allow", "", "comma-separated allowlist for pushed DNS server IPs (requires --dns-domain)")
	dnsDomainsRaw := fs.String("dns-domain", "", "comma-separated allowlist for split-DNS domains (requires --dns-allow)")
	journalDir := fs.String("journal-dir", "", "private directory for transactional hostnet recovery journal")
	wintunDLL := fs.String("wintun-dll", "", "explicit absolute path to verified official wintun.dll on Windows")
	useService := fs.Bool("service", false, "run under native OS service lifecycle (Windows SCM / non-interactive)")
	serviceName := fs.String("service-name", "openvpn-go-client", "Windows SCM service name when running with --service")
	var pf profileFlags
	bindProfileFlags(fs, &pf, true)

	usage := "Usage: openvpn-go client run --config client.ovpn [--credentials-file FILE] [--tun NAME] [--mtu N] [--mode managed|manual] [--table N] [--rule-priority N] [options]\n"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "openvpn-go client run: %v\n%s", err, usage)
		return exitUsage
	}
	if fs.NArg() != 0 || *configPath == "" {
		fmt.Fprintf(stderr, "openvpn-go client run: --config is required\n%s", usage)
		return exitUsage
	}
	tableFlagSet := false
	prioFlagSet := false
	fs.Visit(func(fl *flag.Flag) {
		switch fl.Name {
		case "table":
			tableFlagSet = true
		case "rule-priority":
			prioFlagSet = true
		}
	})
	if !tableFlagSet && envTableErr != nil {
		fmt.Fprintln(stderr, "openvpn-go client run:", envTableErr)
		return exitConfig
	}
	if !prioFlagSet && envPrioErr != nil {
		fmt.Fprintln(stderr, "openvpn-go client run:", envPrioErr)
		return exitConfig
	}
	netMode := strings.ToLower(strings.TrimSpace(*mode))
	if netMode != "managed" && netMode != "manual" {
		fmt.Fprintf(stderr, "openvpn-go client run: --mode must be managed or manual\n")
		return exitUsage
	}
	if !validInterfaceName(*tunName) {
		fmt.Fprintf(stderr, "openvpn-go client run: invalid --tun interface name %q\n", *tunName)
		return exitConfig
	}
	if !tunnel.ValidMTU(*mtu) || *mtu < 68 || *mtu > 16360 {
		fmt.Fprintf(stderr, "openvpn-go client run: invalid --mtu %d\n", *mtu)
		return exitConfig
	}
	if netMode == "managed" {
		if runtime.GOOS == "linux" && *useService && !tableFlagSet && !hasEnvTable {
			fmt.Fprintln(stderr, "openvpn-go client run: managed Linux --service mode requires an explicit unique --table or OPENVPN_GO_ROUTE_TABLE (1000..30000) per instance")
			return exitConfig
		}
		if *table < 1000 || *table > 2147483647 {
			fmt.Fprintf(stderr, "openvpn-go client run: --table must be in range 1000..2147483647\n")
			return exitConfig
		}
		if *rulePriority != 0 && (*rulePriority < 1000 || *rulePriority > 30000) {
			fmt.Fprintf(stderr, "openvpn-go client run: --rule-priority must be in range 1000..30000\n")
			return exitConfig
		}
		if *rulePriority == 0 && *table > 30000 {
			fmt.Fprintf(stderr, "openvpn-go client run: --table %d exceeds 30000; pass an explicit unique --rule-priority in 1000..30000\n", *table)
			return exitConfig
		}
	}

	addrAllow, err := parsePrefixCSV(*addrAllowRaw)
	if err != nil {
		fmt.Fprintln(stderr, "openvpn-go client run: --address-allow:", err)
		return exitConfig
	}
	if len(addrAllow) == 0 {
		addrAllow = defaultPrivateAddressAllow()
	}
	routeAllow, err := parsePrefixCSV(*routeAllowRaw)
	if err != nil {
		fmt.Fprintln(stderr, "openvpn-go client run: --route-allow:", err)
		return exitConfig
	}
	dnsAllow, err := parseAddrCSV(*dnsAllowRaw)
	if err != nil {
		fmt.Fprintln(stderr, "openvpn-go client run: --dns-allow:", err)
		return exitConfig
	}
	dnsDomains := parseStringCSV(*dnsDomainsRaw)
	if (len(dnsAllow) == 0) != (len(dnsDomains) == 0) {
		fmt.Fprintln(stderr, "openvpn-go client run: --dns-allow and --dns-domain must be configured together")
		return exitConfig
	}

	// Validate profile and credentials strictly BEFORE opening any TUN or host resources.
	cfg, warnings, err := loadClientConfig(*configPath, &pf)
	if err != nil {
		for _, w := range warnings {
			fmt.Fprintln(stderr, "warning:", w)
		}
		fmt.Fprintln(stderr, "openvpn-go client run:", err)
		return exitConfig
	}
	if *useService {
		if err := validateServiceClientConfig(cfg); err != nil {
			fmt.Fprintln(stderr, "openvpn-go client run:", err)
			return exitConfig
		}
	}
	for _, w := range warnings {
		fmt.Fprintln(stderr, "warning:", w)
	}
	if netMode == "managed" {
		if len(routeAllow) == 0 && !cfg.PushPolicy.RouteNoPull && cfg.PushPolicy.Routes == tunnel.PushAccept {
			// Ignore pushed routes when --route-allow is empty while preserving
			// route-gateway and route-ipv6-gateway metadata needed for tunnel
			// peer/gateway reachability, and leaving redirect-gateway visible
			// so hostnet rejects it fail-closed.
			var filterErr error
			cfg.PushPolicy, filterErr = cfg.PushPolicy.WithPullFilter(tunnel.PushIgnore, "route ")
			if filterErr == nil {
				cfg.PushPolicy, filterErr = cfg.PushPolicy.WithPullFilter(tunnel.PushIgnore, "route-ipv6 ")
			}
			if filterErr != nil {
				fmt.Fprintln(stderr, "openvpn-go client run: configure route policy:", filterErr)
				return exitConfig
			}
		}
		if len(dnsAllow) == 0 {
			cfg.PushPolicy.DNS = tunnel.PushIgnore
		} else if !cfg.PushPolicy.RouteNoPull && cfg.PushPolicy.DNS == tunnel.PushAccept {
			cfg.AdvertiseDNS = true
		}
	}

	runErr := runWithServiceLifecycle(ctx, *useService, *serviceName, stderr, func(runCtx context.Context) error {
		var scopeRelease func()
		var jDir string
		if netMode == "managed" {
			jDir = *journalDir
			if jDir == "" {
				var dirErr error
				jDir, dirErr = defaultPlatformJournalDir(*tunName)
				if dirErr != nil {
					return fmt.Errorf("resolve hostnet journal path: %w", dirErr)
				}
			}
			scopeDir, scopeErr := hooks.scopeDir()
			if scopeErr != nil {
				return fmt.Errorf("resolve hostnet scope reservation directory: %w", scopeErr)
			}
			effPrio := uint32(*rulePriority)
			if effPrio == 0 {
				effPrio = uint32(*table)
			}
			scopeLock, lockErr := reservePlatformScope(scopeDir, uint32(*table), effPrio)
			if lockErr != nil {
				return fmt.Errorf("reserve hostnet routing table %d / priority %d: %w", *table, effPrio, lockErr)
			}
			scopeRelease = func() { _ = scopeLock.Close() }
			defer scopeRelease()
		}

		dev, devName, err := hooks.openTUN(tun.Config{
			Name:      *tunName,
			MTU:       *mtu,
			WintunDLL: *wintunDLL,
		})
		if err != nil {
			return fmt.Errorf("open TUN %q: %w", *tunName, err)
		}
		defer func() { _ = dev.Close() }()

		c, err := client.New(cfg)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()

		if err := c.Connect(runCtx); err != nil {
			return err
		}
		info, _ := c.ControlInfo()
		if netMode == "manual" {
			fmt.Fprintf(stdout, "connected: cipher=%s tun=%s ipv4=%s ipv6=%s mtu=%d\n",
				info.DataCipher, devName, info.Tunnel.IPv4, info.Tunnel.IPv6, info.MaxTunnelPacketSize)
			return c.Run(runCtx, dev)
		}

		journal, err := openPlatformJournal(jDir)
		if err != nil {
			return fmt.Errorf("open hostnet journal: %w", err)
		}
		defer func() { _ = journal.Close() }()

		enableDNS := len(dnsAllow) > 0
		backend, err := hooks.newHostBackend(devName, uint32(*table), enableDNS)
		if err != nil {
			return fmt.Errorf("create hostnet backend: %w", err)
		}
		policy := hostnet.Policy{
			Link:              devName,
			Table:             uint32(*table),
			RulePriority:      uint32(*rulePriority),
			AddressAllow:      addrAllow,
			RouteAllow:        routeAllow,
			DNSServers:        dnsAllow,
			DNSDomains:        dnsDomains,
			ManagePolicyRules: true,
		}
		ctrl, err := hostnet.New(policy, backend, journal)
		if err != nil {
			return fmt.Errorf("create hostnet controller: %w", err)
		}
		if err := ctrl.Recover(runCtx); err != nil {
			return fmt.Errorf("recover pending hostnet lease: %w", err)
		}

		var configureErr error
		configure := func(cfgCtx context.Context, gen client.TunnelGeneration) (func(), error) {
			effectiveMTU := *mtu
			if gen.Control.MaxTunnelPacketSize > 0 && gen.Control.MaxTunnelPacketSize < effectiveMTU {
				effectiveMTU = gen.Control.MaxTunnelPacketSize
			}
			hasIPv4, hasIPv6 := tunnelAddressFamilies(gen.Control.Tunnel)
			var rollback, linkDown func()
			var err error
			if runtime.GOOS == "windows" {
				// Wintun is already active; apply and journal hostnet state first so
				// required IPv4/IPv6 MTU setup failures trigger transactional rollback.
				rollback, err = ctrl.Configure(cfgCtx, gen)
				if err != nil {
					configureErr = err
					return nil, err
				}
				linkDown, err = hooks.setLinkUp(cfgCtx, devName, effectiveMTU, hasIPv4, hasIPv6)
				if err != nil {
					rollback()
					if cleanupErr := ctrl.CleanupError(); cleanupErr != nil {
						configureErr = errors.Join(err, cleanupErr)
						return nil, tunnelCleanupFailedError{err: configureErr}
					}
					configureErr = err
					return nil, err
				}
			} else {
				// On Linux, bring the TUN link up before iproute2 installs routes on it.
				linkDown, err = hooks.setLinkUp(cfgCtx, devName, effectiveMTU, hasIPv4, hasIPv6)
				if err != nil {
					configureErr = err
					return nil, err
				}
				rollback, err = ctrl.Configure(cfgCtx, gen)
				if err != nil {
					linkDown()
					configureErr = err
					return nil, err
				}
			}
			fmt.Fprintf(stdout, "connected: cipher=%s tun=%s ipv4=%s ipv6=%s mtu=%d\n",
				gen.Control.DataCipher, devName, gen.Control.Tunnel.IPv4, gen.Control.Tunnel.IPv6, gen.Control.MaxTunnelPacketSize)
			return func() {
				if runtime.GOOS == "windows" {
					linkDown()
					rollback()
				} else {
					rollback()
					linkDown()
				}
			}, nil
		}
		err = c.RunConfigured(runCtx, dev, configure)
		if err != nil && configureErr != nil {
			return fmt.Errorf("%w: %w", err, configureErr)
		}
		return err
	})
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		fmt.Fprintln(stderr, "openvpn-go client run:", runErr)
		return exitRuntime
	}
	fmt.Fprintln(stdout, "openvpn-go client stopped")
	return exitOK
}

const serverUsage = `Usage: openvpn-go server <init|validate|run> [flags]

Subcommands:
  init        Write a minimal, safe server.json template without overwriting existing files
  validate    Validate server.json, PKI material and server policy without binding sockets
  run         Start the native OpenVPN server with a Layer-3 TUN interface
`

func runServer(ctx context.Context, args []string, stdout, stderr io.Writer, hooks runtimeHooks) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, serverUsage)
		return exitUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Fprint(stdout, serverUsage)
		return exitOK
	case "init":
		return runServerInit(args[1:], stdout, stderr)
	case "validate":
		return runServerValidate(args[1:], stdout, stderr)
	case "run":
		return runServerRun(ctx, args[1:], stdout, stderr, hooks)
	default:
		fmt.Fprintf(stderr, "openvpn-go server: unknown subcommand %q\n\n%s", args[0], serverUsage)
		return exitUsage
	}
}

func runServerInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openvpn-go server init", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	output := fs.String("output", "", "destination path for new server.json template")
	usage := "Usage: openvpn-go server init --output server.json\n"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "openvpn-go server init: %v\n%s", err, usage)
		return exitUsage
	}
	if fs.NArg() != 0 || *output == "" {
		fmt.Fprintf(stderr, "openvpn-go server init: --output is required\n%s", usage)
		return exitUsage
	}
	if err := writeServerTemplate(*output); err != nil {
		fmt.Fprintln(stderr, "openvpn-go server init:", err)
		return exitRuntime
	}
	fmt.Fprintf(stdout, "Wrote minimal server configuration template to %s.\nSupply your own CA, server certificate and key before running `openvpn-go server validate`.\n", *output)
	return exitOK
}

func runServerValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("openvpn-go server validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "path to server.json configuration file")
	asJSON := fs.Bool("json", false, "output structured JSON summary")
	usage := "Usage: openvpn-go server validate --config server.json [--json]\n"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "openvpn-go server validate: %v\n%s", err, usage)
		return exitUsage
	}
	if fs.NArg() != 0 || *configPath == "" {
		fmt.Fprintf(stderr, "openvpn-go server validate: --config is required\n%s", usage)
		return exitUsage
	}
	parsed, err := loadAndValidateServerConfig(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "openvpn-go server validate:", err)
		return exitConfig
	}
	// Dry-validate server.Config through the real constructor rules using a closed dummy transport.
	if err := dryValidateServer(parsed); err != nil {
		fmt.Fprintln(stderr, "openvpn-go server validate:", err)
		return exitConfig
	}
	if *asJSON {
		out := struct {
			Valid       bool   `json:"valid"`
			Network     string `json:"network"`
			Listen      string `json:"listen"`
			TunName     string `json:"tun_name"`
			TunnelMTU   int    `json:"tunnel_mtu"`
			Gateway     string `json:"gateway,omitempty"`
			GatewayIPv6 string `json:"gateway_ipv6,omitempty"`
			AuthMode    string `json:"auth_mode"`
		}{
			Valid:       true,
			Network:     parsed.Network,
			Listen:      parsed.Listen.String(),
			TunName:     parsed.TunName,
			TunnelMTU:   parsed.TunnelMTU,
			Gateway:     prefixString(parsed.ServerConfig.Gateway),
			GatewayIPv6: prefixString(parsed.ServerConfig.GatewayIPv6),
			AuthMode:    "certificate_only",
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "openvpn-go server validate: could not write output")
			return exitRuntime
		}
		return exitOK
	}
	fmt.Fprintf(stdout, "Valid server configuration. Network: %s. Listen: %s. TUN: %s (MTU %d). Auth: certificate_only.\n",
		parsed.Network, parsed.Listen, parsed.TunName, parsed.TunnelMTU)
	return exitOK
}

func prefixString(p netip.Prefix) string {
	if !p.IsValid() {
		return ""
	}
	return p.String()
}

func dryValidateServer(parsed parsedServerConfig) error {
	if parsed.Network == "tcp" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		srv, err := openserver.NewTCP(parsed.ServerConfig, ln)
		if err != nil {
			_ = ln.Close()
			return err
		}
		return srv.Close()
	}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	srv, err := openserver.NewUDP(parsed.ServerConfig, pc)
	if err != nil {
		_ = pc.Close()
		return err
	}
	return srv.Close()
}

func configureServerInterfaceWithJournal(
	ctx context.Context,
	journal hostnet.Journal,
	plan hostnet.Plan,
	mtu int,
	precheckFn func(context.Context, hostnet.Plan) error,
	applyFn func(context.Context, hostnet.Plan, int) error,
	clearFn func(context.Context, hostnet.Plan) error,
) (func() error, error) {
	if journal == nil || applyFn == nil || clearFn == nil {
		return nil, errors.New("server interface lease dependencies unavailable")
	}
	// Recover any stale gateway addresses left behind by a prior crash on this
	// uniquely owned OpenVPN-Go adapter before applying fresh settings.
	prev, err := journal.Load()
	if err != nil {
		return nil, fmt.Errorf("load server interface journal: %w", err)
	}
	if prev != nil {
		if prev.Link != plan.Link {
			return nil, fmt.Errorf("server interface journal belongs to link %q, refusing to reconcile %q", prev.Link, plan.Link)
		}
		recCtx, cancelRec := context.WithTimeout(ctx, 5*time.Second)
		recErr := clearFn(recCtx, *prev)
		cancelRec()
		if recErr != nil {
			return nil, fmt.Errorf("recover stale server interface lease on %q: %w", prev.Link, recErr)
		}
		if err := journal.Delete(); err != nil {
			return nil, fmt.Errorf("clear recovered server interface journal: %w", err)
		}
	}

	if precheckFn != nil {
		if err := precheckFn(ctx, plan); err != nil {
			return nil, err
		}
	}

	if err := journal.Save(plan); err != nil {
		return nil, fmt.Errorf("persist server interface journal: %w", err)
	}
	if err := applyFn(ctx, plan, mtu); err != nil {
		rbCtx, cancelRB := context.WithTimeout(context.Background(), 5*time.Second)
		clearErr := clearFn(rbCtx, plan)
		cancelRB()
		if clearErr != nil {
			return nil, errors.Join(err, fmt.Errorf("rollback server interface %q: %w", plan.Link, clearErr))
		}
		if delErr := journal.Delete(); delErr != nil {
			return nil, errors.Join(err, fmt.Errorf("clear server interface journal: %w", delErr))
		}
		return nil, err
	}

	return func() error {
		downCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if clearErr := clearFn(downCtx, plan); clearErr != nil {
			return fmt.Errorf("cleanup server interface %q: %w", plan.Link, clearErr)
		}
		if delErr := journal.Delete(); delErr != nil {
			return fmt.Errorf("delete server interface journal: %w", delErr)
		}
		return nil
	}, nil
}

func runServerRun(ctx context.Context, args []string, stdout, stderr io.Writer, hooks runtimeHooks) int {
	fs := flag.NewFlagSet("openvpn-go server run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	configPath := fs.String("config", "", "path to server.json configuration file")
	journalDir := fs.String("journal-dir", "", "private directory for server interface crash-recovery journal")
	wintunDLL := fs.String("wintun-dll", "", "explicit absolute path to verified official wintun.dll on Windows")
	useService := fs.Bool("service", false, "run under native OS service lifecycle (Windows SCM / non-interactive)")
	serviceName := fs.String("service-name", "openvpn-go-server", "Windows SCM service name when running with --service")
	usage := "Usage: openvpn-go server run --config server.json [--journal-dir DIR] [--wintun-dll PATH] [--service] [--service-name NAME]\n"
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		fmt.Fprintf(stderr, "openvpn-go server run: %v\n%s", err, usage)
		return exitUsage
	}
	if fs.NArg() != 0 || *configPath == "" {
		fmt.Fprintf(stderr, "openvpn-go server run: --config is required\n%s", usage)
		return exitUsage
	}
	parsed, err := loadAndValidateServerConfig(*configPath)
	if err != nil {
		fmt.Fprintln(stderr, "openvpn-go server run:", err)
		return exitConfig
	}

	runErr := runWithServiceLifecycle(ctx, *useService, *serviceName, stderr, func(runCtx context.Context) error {
		if runtime.GOOS == "windows" && parsed.ConfigureInterface {
			// Windows modifies the global host routing table without per-table
			// isolation, so server instances configuring host interfaces must
			// hold the same host-level managed reservation as managed clients.
			scopeDir, scopeErr := hooks.scopeDir()
			if scopeErr != nil {
				return fmt.Errorf("resolve hostnet scope reservation directory: %w", scopeErr)
			}
			scopeLock, lockErr := reservePlatformScope(scopeDir, 1050, 0)
			if lockErr != nil {
				return fmt.Errorf("reserve Windows managed host networking: %w", lockErr)
			}
			defer func() { _ = scopeLock.Close() }()
		}
		netFamily := parsed.Network + "4"
		if parsed.Listen.Addr().Is6() {
			netFamily = parsed.Network + "6"
		}
		var srv *openserver.Server
		if parsed.Network == "tcp" {
			ln, listenErr := net.Listen(netFamily, parsed.Listen.String())
			if listenErr != nil {
				return fmt.Errorf("listen %s: %w", parsed.Listen, listenErr)
			}
			srv, err = openserver.NewTCP(parsed.ServerConfig, ln)
			if err != nil {
				_ = ln.Close()
				return err
			}
		} else {
			pc, listenErr := net.ListenPacket(netFamily, parsed.Listen.String())
			if listenErr != nil {
				return fmt.Errorf("listen %s: %w", parsed.Listen, listenErr)
			}
			srv, err = openserver.NewUDP(parsed.ServerConfig, pc)
			if err != nil {
				_ = pc.Close()
				return err
			}
		}

		dev, devName, err := hooks.openTUN(tun.Config{
			Name:      parsed.TunName,
			MTU:       parsed.TunnelMTU,
			WintunDLL: *wintunDLL,
		})
		if err != nil {
			_ = srv.Close()
			return fmt.Errorf("open TUN %q: %w", parsed.TunName, err)
		}

		rollbackIface := func() error { return nil }
		var srvJournalCloser func() error
		if parsed.ConfigureInterface {
			sjDir := *journalDir
			if sjDir == "" {
				sjDir, err = defaultPlatformJournalDir("server-" + devName)
				if err != nil {
					_ = srv.Close()
					_ = dev.Close()
					return fmt.Errorf("resolve server journal path: %w", err)
				}
			}
			sj, jErr := openPlatformJournal(sjDir)
			if jErr != nil {
				_ = srv.Close()
				_ = dev.Close()
				return fmt.Errorf("open server interface journal: %w", jErr)
			}
			srvJournalCloser = sj.Close

			var addrs []netip.Prefix
			for _, pfx := range []netip.Prefix{parsed.ServerConfig.Gateway, parsed.ServerConfig.GatewayIPv6} {
				if pfx.IsValid() {
					addrs = append(addrs, pfx)
				}
			}
			plan := hostnet.Plan{
				Link:      devName,
				Table:     1050,
				Addresses: addrs,
			}
			rb, cfgErr := configureServerInterfaceWithJournal(
				runCtx, sj, plan, parsed.TunnelMTU,
				hooks.precheckServerInterface, hooks.applyServerInterface, hooks.clearServerInterface,
			)
			if cfgErr != nil {
				_ = sj.Close()
				_ = srv.Close()
				_ = dev.Close()
				return cfgErr
			}
			rollbackIface = rb
		}

		fmt.Fprintf(stdout, "starting OpenVPN server on %s (%s), TUN %s (MTU %d)\n",
			parsed.Listen, parsed.Network, devName, parsed.TunnelMTU)
		startErr := srv.Start(runCtx, dev)
		closeErr := srv.Close()
		rbErr := rollbackIface()
		var jCloseErr error
		if srvJournalCloser != nil {
			jCloseErr = srvJournalCloser()
		}
		devErr := dev.Close()

		var errs []error
		if startErr != nil && !(runCtx.Err() != nil && errors.Is(startErr, runCtx.Err())) {
			errs = append(errs, startErr)
		}
		if closeErr != nil {
			errs = append(errs, closeErr)
		}
		if rbErr != nil {
			errs = append(errs, rbErr)
		}
		if jCloseErr != nil {
			errs = append(errs, jCloseErr)
		}
		if devErr != nil {
			errs = append(errs, fmt.Errorf("close TUN: %w", devErr))
		}
		return errors.Join(errs...)
	})
	if runErr != nil && !errors.Is(runErr, context.Canceled) {
		fmt.Fprintln(stderr, "openvpn-go server run:", runErr)
		return exitRuntime
	}
	fmt.Fprintln(stdout, "openvpn-go server stopped")
	return exitOK
}

type tunnelCleanupFailedError struct {
	err error
}

func (e tunnelCleanupFailedError) Error() string             { return e.err.Error() }
func (e tunnelCleanupFailedError) Unwrap() error             { return e.err }
func (e tunnelCleanupFailedError) TunnelCleanupFailed() bool { return true }

func tunnelAddressFamilies(cfg tunnel.Configuration) (ipv4, ipv6 bool) {
	ipv4 = cfg.IPv4.IsValid() || cfg.GatewayIPv4.IsValid()
	ipv6 = cfg.IPv6.IsValid() || cfg.IPv6Peer.IsValid() || cfg.GatewayIPv6.IsValid()
	for _, r := range cfg.Routes() {
		if !r.Destination.IsValid() {
			continue
		}
		if r.Destination.Addr().Is4() {
			ipv4 = true
		} else if r.Destination.Addr().Is6() {
			ipv6 = true
		}
	}
	return ipv4, ipv6
}

func planAddressFamilies(plan hostnet.Plan) (ipv4, ipv6 bool) {
	for _, pfx := range plan.Addresses {
		if !pfx.IsValid() {
			continue
		}
		if pfx.Addr().Is4() {
			ipv4 = true
		} else if pfx.Addr().Is6() {
			ipv6 = true
		}
	}
	for _, pfx := range plan.Routes {
		if !pfx.IsValid() {
			continue
		}
		if pfx.Addr().Is4() {
			ipv4 = true
		} else if pfx.Addr().Is6() {
			ipv6 = true
		}
	}
	return ipv4, ipv6
}
