# Quick Start: Standalone Client and Server

This guide walks through validating configuration, generating isolated PKI,
running a real Layer-3 VPN client or server on Linux and Windows, verifying
bidirectional IP traffic, and cleaning up safely.

See [docs/INSTALL.md](INSTALL.md) for verified installation and
[docs/CLI.md](CLI.md) for the complete CLI and schema reference.

## 1. Preflight check

Linux (Bash):

```sh
openvpn-go --version
openvpn-go doctor
```

Windows (PowerShell):

```powershell
& "$env:ProgramFiles\openvpn-go\openvpn-go.exe" --version
& "$env:ProgramFiles\openvpn-go\openvpn-go.exe" doctor
```

Confirm `tunnel_backend` is `OK` (`/dev/net/tun` on Linux; verified Wintun
`0.14.1` on Windows) and that you have `CAP_NET_ADMIN` (Linux) or an elevated
Administrator shell (Windows) before starting a tunnel.

## 2. Run a standalone OpenVPN client

### Validate and inspect your `.ovpn` profile first

Never embed passwords on the command line. Store credentials in a chmod `0600`
(or ACL-restricted) two-line file (`username` on line 1, `password` on line 2).

Linux (Bash):

```sh
openvpn-go inspect --config /etc/openvpn-go/client.ovpn --json
openvpn-go client validate --config /etc/openvpn-go/client.ovpn --credentials-file /etc/openvpn-go/auth.txt
```

Windows (PowerShell):

```powershell
& "$env:ProgramFiles\openvpn-go\openvpn-go.exe" inspect --config "$env:ProgramData\openvpn-go\client.ovpn" --json
& "$env:ProgramFiles\openvpn-go\openvpn-go.exe" client validate --config "$env:ProgramData\openvpn-go\client.ovpn"
```

If your provider profile contains harmless export hints (such as `fast-io`,
`persist-key`, `block-outside-dns` or `cipher AES-256-CBC` alongside AEAD),
pass `--allow-compat-hints` (and `--allow-password-only` if applicable). See
[docs/PROFILE.md](PROFILE.md#import-capabilities).

### Connect with transactional IP, route and split-DNS rollback

By default, `--mode managed` applies the pushed tunnel IP address (within
private RFC1918/CGNAT/ULA ranges), minimal `/32`/`/128` peer/gateway host
routes, and narrowly scoped IPv4/IPv6 policy rules targeting `--table` while
excluding the outer OpenVPN transport endpoint. Pushed routes and split DNS
remain ignored until you explicitly allowlist them (`--route-allow`,
`--dns-allow` + `--dns-domain`). Managed mode rejects routes with explicit
gateways or metrics, `redirect-gateway`, `excluded-routes`, `block-outside-dns`
and unrestricted global DNS fail-closed (see [docs/CLI.md](CLI.md#managed-hostnet-routing-and-dns-limitations)).
On reconnect, failure or `Ctrl-C`, owned interface settings roll back
automatically.

Linux (Bash):

```sh
sudo openvpn-go client run \
  --config /etc/openvpn-go/client.ovpn \
  --tun ovpn0 \
  --route-allow 10.49.0.0/24 \
  --dns-allow 10.49.0.1 \
  --dns-domain vpn.internal
```

Windows (elevated PowerShell):

```powershell
& "$env:ProgramFiles\openvpn-go\openvpn-go.exe" client run `
  --config "$env:ProgramData\openvpn-go\client.ovpn" `
  --tun ovpn0 `
  --route-allow 10.49.0.0/24
```

Verify tunnel interface and gateway reachability from a second terminal:

- Linux: `ip addr show dev ovpn0` and `ping -c 3 10.49.0.1`
- Windows: `Get-NetIPAddress -InterfaceAlias ovpn0` and `Test-Connection -Count 3 10.49.0.1`

Stop cleanly with `Ctrl-C` (or `SIGTERM` / `Stop-Service`).

## 3. Run a standalone OpenVPN server (certificate-only)

### Generate isolated PKI with OpenSSL (no default/shared keys)

```sh
mkdir -p pki && chmod 700 pki
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 365 \
  -subj "/CN=OpenVPN-Go Test CA" -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign" -keyout pki/ca.key -out pki/ca.crt

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=vpn.example.internal" -keyout pki/server.key -out pki/server.csr
openssl x509 -req -in pki/server.csr -CA pki/ca.crt -CAkey pki/ca.key -CAcreateserial -days 365 \
  -extfile <(printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:vpn.example.internal,IP:127.0.0.1\n") \
  -out pki/server.crt

openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj "/CN=client-01" -keyout pki/client.key -out pki/client.csr
openssl x509 -req -in pki/client.csr -CA pki/ca.crt -CAkey pki/ca.key -CAcreateserial -days 365 \
  -extfile <(printf "basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n") \
  -out pki/client.crt
```

Keep `pki/ca.key`, `pki/server.key` and `pki/client.key` chmod `0600` (or
ACL-restricted to SYSTEM/Administrators on Windows) and outside version control.

### Initialize, validate and start the server

`server init` writes portable relative PKI paths (`pki/server.crt`,
`pki/server.key`, `pki/ca.crt`) that resolve relative to the directory
containing `server.json` on both Linux and Windows (absolute paths are also
accepted). Omitting `require_client_purpose` defaults to `true`. To push
split DNS compatible with managed clients, configure both `dns.servers` and
`dns.resolve_domains` (global `dns.domain` and `dns.search_domains` are
rejected in standalone mode).

Linux (Bash):

```sh
openvpn-go server init --output /etc/openvpn-go/server.json
# Place server.crt, server.key and ca.crt under /etc/openvpn-go/pki/ (or set explicit paths)
openvpn-go server validate --config /etc/openvpn-go/server.json
sudo openvpn-go server run --config /etc/openvpn-go/server.json
```

Windows (elevated PowerShell):

```powershell
# Use a dedicated per-service directory under ProgramData when registering a Windows service
New-Item -ItemType Directory -Force -Path "$env:ProgramData\openvpn-go\services\openvpn-go-server\pki" | Out-Null
& "$env:ProgramFiles\openvpn-go\openvpn-go.exe" server init --output "$env:ProgramData\openvpn-go\services\openvpn-go-server\server.json"
# Place server.crt, server.key and ca.crt under that service directory's pki\ folder
& "$env:ProgramFiles\openvpn-go\openvpn-go.exe" server validate --config "$env:ProgramData\openvpn-go\services\openvpn-go-server\server.json"
& "$env:ProgramFiles\openvpn-go\openvpn-go.exe" server run --config "$env:ProgramData\openvpn-go\services\openvpn-go-server\server.json"
```

### Optional server forwarding and NAT (explicit operator opt-in)

`openvpn-go` configures only the gateway IP, MTU and link state of its own TUN
interface. It **never** enables kernel IP forwarding, modifies firewall rules,
or alters unrelated interfaces. To route client traffic beyond the server host,
enable forwarding and scoped NAT explicitly on your host:

Linux (example scoped to `10.49.0.0/24` egressing `eth0`):

```sh
sudo sysctl -w net.ipv4.ip_forward=1
sudo nft add table ip ovpn_nat
sudo nft 'add chain ip ovpn_nat postrouting { type nat hook postrouting priority 100 ; }'
sudo nft add rule ip ovpn_nat postrouting ip saddr 10.49.0.0/24 oifname "eth0" masquerade
# Rollback:
sudo nft delete table ip ovpn_nat
```

Windows (routed subnet): enable forwarding only on the owned interface via
`Set-NetIPInterface -InterfaceAlias ovpn0 -Forwarding Enabled`, and configure
Internet NAT separately through Windows `New-NetNat` only if explicitly needed.

## 4. Troubleshooting

- **`doctor` reports missing Wintun on Windows:** run
  `install.ps1 -InstallWintun` or pass `--wintun-dll C:\absolute\path\to\wintun.dll`
  pointing to an official signed Wintun 0.14.1 binary.
- **Exit code `3` on `.ovpn` profile:** run
  `openvpn-go inspect --config client.ovpn --json` to see exact line numbers
  and redacted capability codes (`policy-disabled`, `rejected`).
- **Permission denied opening TUN:** ensure `CAP_NET_ADMIN` (Linux) or an
  elevated Administrator PowerShell / Windows SCM service (Windows).
- **Pending hostnet lease error after crash:** re-running `client run` with
  the same `--journal-dir` automatically runs `Recover` to clear the previous
  lease before establishing a new tunnel.
