# OpenVPN-Go CLI Reference

`openvpn-go` (`openvpn-go.exe` on Windows) is a standalone pure-Go OpenVPN
client, server and profile-inspection executable built on the project's
public SDK. It requires no Go toolchain, CGO, OpenSSL or external OpenVPN
daemon on the target host.

## Exit codes

| Exit code | Meaning |
|---|---|
| `0` | Success or `--help` / `--version` |
| `1` | Runtime, network, privilege, tunnel-driver or service failure |
| `2` | Invalid CLI usage, unknown command/flag, conflicting flags or extra arguments |
| `3` | Configuration, `.ovpn` profile or policy validation failure |

In `--json` mode, `stdout` receives only valid JSON with no banners and
`stderr` receives redacted diagnostics.

## Commands

```text
openvpn-go --help
openvpn-go --version
openvpn-go version [--json]
openvpn-go doctor [--json] [--config PATH] [--wintun-dll PATH]
openvpn-go inspect --config client.ovpn [--json] [--root DIR] [capability flags]
openvpn-go client validate --config client.ovpn [--credentials-file FILE] [--root DIR] [--service] [--json] [capability flags]
openvpn-go client run --config client.ovpn [--credentials-file FILE] [--root DIR] [--tun NAME] [--mtu N] [--mode managed|manual] [options]
openvpn-go server init --output server.json
openvpn-go server validate --config server.json [--json]
openvpn-go server run --config server.json [--journal-dir DIR] [--wintun-dll PATH] [--service] [--service-name NAME]
```

## Platform role matrix

| Platform | `inspect` / `validate` / `server init` | `client run` (Layer-3 TUN) | `server run` (Layer-3 TUN) | Native service manager |
|---|---|---|---|---|
| Linux `amd64` | Supported | Verified in isolated Linux netns (`/dev/net/tun` + `iproute2` policy rules + bidirectional traffic) | TUN interface lifecycle (creation, gateway address/MTU, crash-recovery journal, rollback) verified in isolated Linux netns; real server-side TUN packet forwarding pending | `systemd` (`Type=simple` templates; live `systemd` daemon qualification pending) |
| Linux `arm64` | Supported (CI verified) | Implemented (`/dev/net/tun` + `iproute2`; live `arm64` TUN qualification pending) | Implemented (`/dev/net/tun` + `iproute2`; live `arm64` TUN qualification pending) | `systemd` (`Type=simple` templates; live daemon qualification pending) |
| Windows `amd64` | Supported | Implemented (verified Wintun 0.14.1 + `netsh`; elevated live Wintun traffic qualification pending) | Implemented (verified Wintun 0.14.1 + `netsh`; elevated live Wintun traffic qualification pending) | Native Windows SCM (`--service`; elevated live SCM start/stop qualification pending) |
| Windows `arm64` | Cross-build verified only | Wintun 0.14.1 digest pinned; hardware runtime unverified | Wintun 0.14.1 digest pinned; hardware runtime unverified | Not yet shipped in release matrix |
| macOS `darwin/arm64` | Supported | Unsupported (`ErrUnsupported`) | Unsupported (`ErrUnsupported`) | Unsupported |

Existing specialized tools remain unchanged and backward-compatible:
`ovpn-inspect` (all targets) and `ovpn-xray` (Linux only).

## Client capability flags

Shared across `inspect`, `client validate` and `client run`:

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | required | Path to client `.ovpn` profile (`-` reads `stdin` for `inspect`) |
| `--root DIR` | `$OPENVPN_GO_PROFILE_ROOT` | Authorized directory for referenced files via `os.OpenRoot` (path-only env fallback for service units) |
| `--credentials-file FILE` | `$OPENVPN_GO_CREDENTIALS_FILE` | Two-line credential file (username on line 1, password on line 2). Never place secrets on the command line or in environment variable values. |
| `--allow-password-only` | `false` | Authorize profiles with `auth-user-pass` and no client cert/key |
| `--allow-compat-hints` | `false` | Ignore curated export hints without enabling scripts, compression or CBC |
| `--allow-legacy-udp-fragmentation` | `false` | Allow explicit UDP `fragment` directives |
| `--allow-stub-framing` | `false` | Allow uncompressed `compress stub`, `compress stub-v2` or `comp-lzo no` |
| `--allow-cn-prefix-fallback` | `false` | Allow CN prefix fallback with pinned CA and required server EKU |
| `--classic-km2` | `false` | Explicitly authorize classic key-method-2 AES-GCM negotiation |
| `--server-trust MODE` | `auto` | Identity verification policy: `auto`, `common-name` or `remote-ip-san` |
| `--server-name NAME` | empty | Exact server certificate CN for `--server-trust common-name` |

Additional `client run` flags:

| Flag | Default | Description |
|---|---|---|
| `--tun NAME` | `ovpn0` | Fresh nonpersistent Layer-3 TUN name (`[a-z][a-z0-9_-]{0,14}`) |
| `--mtu N` | `1500` | Adapter packet ceiling (`68..16360`) |
| `--mode managed\|manual` | `managed` | `managed` applies transactional IP/route/DNS configuration with rollback; `manual` opens only the TUN device |
| `--table N` | `$OPENVPN_GO_ROUTE_TABLE` or `1050` | Dedicated Linux routing table / scope ID (`1000..30000` maps injectively to Linux rule priority `N`; `>30000` requires explicit `--rule-priority`; required per instance in Linux `--service` mode). On Windows, `--table` does **not** create an isolated routing table; Windows uses the global active routing table under one shared host-level managed reservation. |
| `--rule-priority N` | `$OPENVPN_GO_RULE_PRIORITY` or `0` | Explicit Linux policy rule priority (`1000..30000`; `0` uses `--table` injectively). Atomically reserved per lease; pre-existing foreign rules at priority `N` fail closed |
| `--address-allow CIDRS` | RFC1918, CGNAT, ULA | Comma-separated canonical CIDRs authorized for pushed interface addresses |
| `--route-allow CIDRS` | empty | Comma-separated canonical CIDRs authorized for pushed routes (empty ignores pushed routes) |
| `--dns-allow IPS` | empty | Comma-separated DNS server IPs authorized for split DNS (requires `--dns-domain`) |
| `--dns-domain DOMAINS` | empty | Comma-separated DNS domains authorized for split DNS (requires `--dns-allow`) |
| `--journal-dir DIR` | private per-user or system state dir | Private, non-symlink/non-reparse journal directory (`/var/lib/openvpn-go/journal-<tun>` or `$XDG_STATE_HOME/openvpn-go/journal-<tun>` / `~/.local/state/openvpn-go/journal-<tun>` on Linux; `%ProgramData%\openvpn-go\state\journal-<tun>` or `%LOCALAPPDATA%\openvpn-go\state\journal-<tun>` on Windows). Scope lock reservations are stored independently in the shared platform state directory (`.../scopes`), never derived from `--journal-dir`. |
| `--wintun-dll PATH` | auto fixed paths | Explicit absolute path to verified official `wintun.dll` on Windows |
| `--service` | `false` | Run under native OS service lifecycle (Windows SCM / non-interactive); also accepted by `client validate` to enforce non-interactive checks (interactive `SCRV1`/`CRV1`/`OPEN_URL` challenge profiles are rejected) |
| `--service-name NAME` | `openvpn-go-client` | Windows SCM service name when `--service` is set |

### Managed `hostnet` routing and DNS limitations

#### Linux managed routing model

In `--mode managed` on Linux, `openvpn-go client run` owns its dedicated TUN
interface, its atomically reserved routing table (`--table`), narrowly scoped
IPv4/IPv6 RPDB policy rules at its reserved injective priority
(`--rule-priority` or `--table` in `1000..30000`, strictly between Linux
`local` and `main`), minimal `/32` and `/128` host routes for authenticated
peer/gateway reachability (`noprefixroute` prevents implicit subnet routes),
and explicitly allowlisted routes/split-DNS:

- Two concurrent managed Linux clients cannot share the same `--table` or rule
  priority; atomic per-table/per-priority `flock` reservations and pre-apply
  foreign-route and foreign-rule checks fail closed before saving a journal or
  touching any host interface or route. Pre-existing foreign IPv4/IPv6 routes
  in the selected routing table are never flushed, deleted or replaced.
- Distinct Linux managed clients with distinct `--table` and rule-priority IDs
  coexist safely in isolated routing tables.

#### Windows managed routing model

Windows does **not** implement Linux-style per-client routing-table and RPDB
policy-rule isolation; routes and connected interface subnets belong to the
host's global active routing table (`ActiveStore`):

- `--table` does **not** create an isolated routing table on Windows.
- All Windows managed clients (`--mode managed`) and Windows servers with
  `configure_interface: true` acquire the same shared host-level `LockFileEx`
  reservation (`windows-managed-host.lock`), so only **one active managed
  Windows tunnel** is permitted at a time until safe concurrent routing is
  implemented. Passing different `--table` values does not bypass this
  host-level reservation. `--mode manual` clients and `configure_interface:
  false` servers are unaffected.
- Before saving a journal or mutating any host setting (for both managed
  clients and `configure_interface: true` servers), the Windows backend queries
  active IPv4 and IPv6 routes via PowerShell `Get-NetRoute -PolicyStore
  ActiveStore` and validates both explicit routes and the connected subnet
  routes automatically created by `netsh interface ipv4/ipv6 add address`
  (Windows has no `noprefixroute` equivalent). Any existing foreign route with
  the same prefix or a more-specific overlapping prefix that would win
  longest-prefix selection fails closed with `ErrScopeConflict` without
  modifying or deleting foreign routes; harmless less-specific routes
  (including `0.0.0.0/0` and `::/0` default routes) and non-overlapping routes
  are allowed. Route-query failures, malformed JSON, invalid prefixes or
  missing required route fields fail closed.
- On Windows, IPv4 MTU configuration is applied when IPv4 is active and IPv6
  MTU configuration is applied and strictly enforced whenever IPv6 is active
  for the client or server tunnel; required IPv6 MTU errors fail closed and
  roll back hostnet/interface changes without reporting a connected state,
  while IPv4-only tunnels do not require IPv6 availability.

#### Shared scope reservation paths and policy limits

- Scope reservations are resolved from one stable shared platform state
  directory independent of `--journal-dir`: `/var/lib/openvpn-go/scopes` for
  root/systemd system services on Linux, `%ProgramData%\openvpn-go\state\scopes`
  for elevated/SCM system services on Windows, and the caller's private
  per-user state directory (`$XDG_STATE_HOME/openvpn-go/scopes` or
  `~/.local/state/openvpn-go/scopes` on Linux; `%LOCALAPPDATA%\openvpn-go\state\scopes`
  on Windows) for non-privileged user invocations. All system-service instances
  share the host-level reservation directory; user-level reservations coordinate
  instances running under that user account, while pre-apply kernel/OS route
  and rule checks still fail closed across users.
- Outer OpenVPN transport endpoints are excluded using the exact active socket
  remote IP reported by the dialer (`TunnelGeneration.RemoteAddr`, with no
  second DNS lookup); if an active remote socket IP cannot be identified (such
  as with an opaque custom/proxy dialer without explicit `ExcludeEndpoints`) or
  a proposed route (including a connected subnet route on Windows) would capture
  it, route installation fails closed with `ErrPolicy`.
- Pushed routes carrying an explicit `gateway` or `metric` are unsupported and
  rejected fail-closed in managed mode (only on-link routes without gateway or
  metric matching `--route-allow` are accepted).
- `redirect-gateway`, `redirect-private`, `excluded-routes`, `block-outside-dns`
  and default `/0` routes are unsupported in managed mode and rejected
  fail-closed (host `main` / active routing tables are never flushed or
  replaced).
- Only explicit split DNS (`--dns-allow` together with `--dns-domain`, matching
  server `resolve_domains`) is supported; unrestricted global DNS metadata
  (`domain`, `search_domains`, or servers without `resolve_domains`) is
  rejected.

## Server configuration schema (`server.json`)

`openvpn-go server init --output server.json` writes a minimal template and
refuses to overwrite existing files. Unknown JSON fields fail validation with
exit code `3`. Standalone server mode supports only `certificate_only`
authentication (the library's secure default); custom password verifiers,
account databases and panel billing remain Go SDK responsibilities.

| Field | Type | Default / constraint | Description |
|---|---|---|---|
| `network` | string | `"udp"` | `"udp"` or `"tcp"` |
| `listen` | string | required | Explicit numeric `host:port` (no hostnames) |
| `certificate_file` | string | required | Server PEM certificate path (relative paths resolve against the directory containing `server.json`; default template `"pki/server.crt"`) |
| `key_file` | string | required | Server PEM private key path (relative to `server.json` dir or absolute; default template `"pki/server.key"`) |
| `client_ca_file` | string | required | Client trust CA PEM bundle path (relative to `server.json` dir or absolute; default template `"pki/ca.crt"`) |
| `client_crl_file` | string | optional | Construction-time PEM CRL snapshot (relative to `server.json` dir or absolute) |
| `client_fingerprints` | `[]string` | optional | Additive colon-separated SHA-256 client leaf pins |
| `require_client_purpose` | `*bool` | `true` (when omitted) | Require DigitalSignature KU and ClientAuth EKU on client certs; omitting the field defaults to `true` (explicit `false` required to opt out) |
| `auth_mode` | string | `"certificate_only"` | Only `"certificate_only"` is supported in the standalone CLI |
| `duplicate_policy` | string | `"reject"` | `"reject"` or `"allow"` duplicate concurrent client identities |
| `gateway` | string | required* | IPv4 gateway prefix (e.g. `"10.49.0.1/24"`); at least one of `gateway` or `gateway_ipv6` is required |
| `gateway_ipv6` | string | optional | IPv6 gateway prefix (e.g. `"fd00:49::1/64"`) |
| `topology` | string | `"subnet"` | `"subnet"`, `"net30"` or `"p2p"` |
| `tunnel_mtu` | int | `1500` | Inner IP MTU (`68..16360`; `>= 1280` when IPv6 is enabled) |
| `tun_name` | string | `"ovpn0"` | Fresh nonpersistent TUN interface name |
| `configure_interface` | bool | `true` | Configure gateway address/MTU/link state on the owned TUN and roll back on exit |
| `max_sessions` | int | `64` | Maximum concurrent authenticated sessions |
| `max_pending` | int | `32` | Maximum in-flight pre-auth handshakes |
| `allow_udp_float` | bool | `false` | Opt-in authenticated UDP source-endpoint migration (UDP only) |
| `data_ciphers` | `[]string` | default AEAD offer | Optional ordered allow-list (`AES-256-GCM`, `AES-192-GCM`, `AES-128-GCM`, `CHACHA20-POLY1305`) |
| `control_protection` | object | `{"mode":"none"}` | `mode` (`none`, `tls-auth`, `tls-crypt`, `tls-crypt-v2`), `key_file` (relative to `server.json` dir or absolute), optional `direction` (`0`, `1`, `bidirectional`), optional `digest` |
| `routes` | `[]object` | `[]` | Pushed client routes (`destination`, optional `gateway`, optional `metric`; note managed `openvpn-go` clients accept only on-link routes without explicit `gateway`/`metric`) |
| `dns` | object | empty | Split-DNS configuration (`servers` and required `resolve_domains`, mapped to `tunnel.DNSServer.ResolveDomains`); global DNS metadata (`domain`, `search_domains`) and `servers` without `resolve_domains` are rejected in standalone mode |
| `redirect_ipv4`, `redirect_ipv6` | bool | `false` | Emit compatible `redirect-gateway` metadata for external clients (rejected by managed `openvpn-go` clients) |

## Preflight checks (`doctor`)

Run `openvpn-go doctor` (or `openvpn-go doctor --json --config PATH`) before
starting a tunnel. `doctor` checks OS/arch, `CAP_NET_ADMIN` or Windows
Administrator elevation, `/dev/net/tun` or verified pinned Wintun 0.14.1 DLL
(SHA-256 + Windows Authenticode), required host tools (`iproute2`,
`resolvectl`, `netsh.exe`, and system `powershell.exe` / `NetTCPIP`
`Get-NetRoute` for managed Windows routing), service manager availability, and
optional config validity.
