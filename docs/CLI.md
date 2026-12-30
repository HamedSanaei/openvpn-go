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
openvpn-go client validate --config client.ovpn [--credentials-file FILE] [--root DIR] [--json] [capability flags]
openvpn-go client run --config client.ovpn [--credentials-file FILE] [--root DIR] [--tun NAME] [--mtu N] [--mode managed|manual] [options]
openvpn-go server init --output server.json
openvpn-go server validate --config server.json [--json]
openvpn-go server run --config server.json [--wintun-dll PATH] [--service] [--service-name NAME]
```

## Platform role matrix

| Platform | `inspect` / `validate` / `server init` | `client run` (Layer-3 TUN) | `server run` (Layer-3 TUN) | Native service manager |
|---|---|---|---|---|
| Linux `amd64`, `arm64` | Supported | Supported (`/dev/net/tun` + `iproute2`) | Supported (`/dev/net/tun` + `iproute2`) | `systemd` (`Type=simple` unit templates) |
| Windows `amd64` | Supported | Supported (verified official Wintun 0.14.1 + `netsh`) | Supported (verified official Wintun 0.14.1 + `netsh`) | Native Windows SCM (`--service`) |
| Windows `arm64` | Cross-build verified only | Wintun 0.14.1 digest pinned; hardware runtime unverified | Wintun 0.14.1 digest pinned; hardware runtime unverified | Not yet shipped in release matrix |
| macOS `darwin/arm64` | Supported | Unsupported (`ErrUnsupported`) | Unsupported (`ErrUnsupported`) | Unsupported |

Existing specialized tools remain unchanged and backward-compatible:
`ovpn-inspect` (all targets) and `ovpn-xray` (Linux only).

## Client capability flags

Shared across `inspect`, `client validate` and `client run`:

| Flag | Default | Description |
|---|---|---|
| `--config PATH` | required | Path to client `.ovpn` profile (`-` reads `stdin` for `inspect`) |
| `--root DIR` | empty | Authorized directory for referenced files via `os.OpenRoot` |
| `--credentials-file FILE` | empty | Two-line credential file (username on line 1, password on line 2). Never pass secrets on the command line. |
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
| `--table N` | `1050` | Dedicated routing table / host scope ID (`1000..2147483647`) for `managed` mode |
| `--address-allow CIDRS` | RFC1918, CGNAT, ULA | Comma-separated canonical CIDRs authorized for pushed interface addresses |
| `--route-allow CIDRS` | empty | Comma-separated canonical CIDRs authorized for pushed routes (empty ignores pushed routes) |
| `--dns-allow IPS` | empty | Comma-separated DNS server IPs authorized for split DNS (requires `--dns-domain`) |
| `--dns-domain DOMAINS` | empty | Comma-separated DNS domains authorized for split DNS (requires `--dns-allow`) |
| `--journal-dir DIR` | temp per-TUN dir | Private journal directory for transactional lease crash recovery |
| `--wintun-dll PATH` | auto fixed paths | Explicit absolute path to verified official `wintun.dll` on Windows |
| `--service` | `false` | Run under native OS service lifecycle (Windows SCM / non-interactive) |
| `--service-name NAME` | `openvpn-go-client` | Windows SCM service name when `--service` is set |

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
| `certificate_file` | string | required | Server PEM certificate path |
| `key_file` | string | required | Server PEM private key path |
| `client_ca_file` | string | required | Client trust CA PEM bundle path |
| `client_crl_file` | string | optional | Construction-time PEM CRL snapshot |
| `client_fingerprints` | `[]string` | optional | Additive colon-separated SHA-256 client leaf pins |
| `require_client_purpose` | bool | `true` | Require DigitalSignature KU and ClientAuth EKU on client certs |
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
| `control_protection` | object | `{"mode":"none"}` | `mode` (`none`, `tls-auth`, `tls-crypt`, `tls-crypt-v2`), `key_file`, optional `direction` (`0`, `1`, `bidirectional`), optional `digest` |
| `routes` | `[]object` | `[]` | Pushed client routes (`destination`, optional `gateway`, optional `metric`) |
| `dns` | object | empty | Pushed client DNS metadata (`servers`, `domain`, `search_domains`) |
| `redirect_ipv4`, `redirect_ipv6` | bool | `false` | Emit compatible `redirect-gateway` metadata for clients |

## Preflight checks (`doctor`)

Run `openvpn-go doctor` (or `openvpn-go doctor --json --config PATH`) before
starting a tunnel. `doctor` checks OS/arch, `CAP_NET_ADMIN` or Windows
Administrator elevation, `/dev/net/tun` or verified pinned Wintun 0.14.1 DLL
(SHA-256 + Windows Authenticode), required host tools (`iproute2`,
`resolvectl`, `netsh.exe`), service manager availability, and optional config
validity.
