# OpenVPN-Go

[![CI](https://github.com/HamedSanaei/openvpn-go/actions/workflows/ci.yml/badge.svg)](https://github.com/HamedSanaei/openvpn-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/hamedsanaei/openvpn-go.svg)](https://pkg.go.dev/github.com/hamedsanaei/openvpn-go)
[![GitHub Release](https://img.shields.io/github/v/release/HamedSanaei/openvpn-go)](https://github.com/HamedSanaei/openvpn-go/releases)
[![Go version](https://img.shields.io/badge/go-1.26.11-00ADD8.svg)](https://go.dev/dl/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Independent, MIT-licensed, pure-Go OpenVPN client and experimental
multi-client server — usable both as an **embeddable Go SDK** (zero CGO,
OpenSSL or external OpenVPN daemon) and as a **standalone Linux and Windows
CLI** (`openvpn-go`).

> **Release status** — The project is in pre-1.0 operational evaluation.
> The latest published Go module release on `proxy.golang.org` and GitHub
> Releases is **`v0.2.0`** (client/profile SDK only; no standalone CLI binary
> assets). The experimental `server/` package, standalone `openvpn-go` CLI and
> Windows/Linux installers are on `main` and will ship in the next tagged
> SemVer release. No independent external security audit, production
> certification or sustained server capacity figures
> ([#263](https://github.com/HamedSanaei/openvpn-go/issues/263),
> [#265](https://github.com/HamedSanaei/openvpn-go/issues/265)) are claimed.

[Install](docs/INSTALL.md) · [Quick Start](docs/QUICKSTART.md) · [CLI Reference](docs/CLI.md) · [Compatibility Matrix](docs/COMPATIBILITY_MATRIX.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Code of Conduct](CODE_OF_CONDUCT.md) · [Issues](https://github.com/HamedSanaei/openvpn-go/issues)

## Platform & role support

| Target | Standalone CLI (`openvpn-go`) | Layer-3 TUN runtime | Native service |
|---|---|---|---|
| Linux `amd64` | Client, server, inspect, doctor | Client `/dev/net/tun` + `iproute2` policy rules & traffic verified in isolated netns; server TUN lifecycle verified (real server-side TUN forwarding pending) | `systemd` templates (live daemon qualification pending) |
| Linux `arm64` | Client, server, inspect, doctor | Implemented (`/dev/net/tun` + `iproute2`; live `arm64` TUN qualification pending) | `systemd` templates (live daemon qualification pending) |
| Windows `amd64` | Client, server, inspect, doctor | Implemented (verified Wintun 0.14.1 + `netsh`; elevated live Wintun traffic qualification pending) | Native Windows SCM (`--service`; elevated live SCM qualification pending) |
| macOS `darwin/arm64` | Inspect, validate, `server init`, doctor | Unsupported (`ErrUnsupported`) | Unsupported |

## Install standalone binaries

> **Availability note:** Standalone `openvpn-go` release archives and
> `install.sh` / `install.ps1` ship starting with the next SemVer release built
> from the generalized release workflow (`v0.2.0` is a Go-module-only release
> without standalone CLI artifacts). Until that tag is published, build the CLI
> from `main` with Go `1.26.11`: `CGO_ENABLED=0 go build ./cmd/openvpn-go`.

For releases published through the generalized pipeline, download a verified
release artifact (no Go toolchain or external OpenVPN daemon needed on the
target host). Replace `VERSION` and `EXPECTED_SHA256` with the exact values
published in the GitHub Release summary, or use
[offline/manual archive installation](docs/INSTALL.md).

**Linux (amd64 / arm64):**

```sh
curl -fsSL --proto '=https' --tlsv1.2 -o install.sh \
  "https://github.com/HamedSanaei/openvpn-go/releases/download/${VERSION}/install.sh" \
  && printf '%s  install.sh\n' "$EXPECTED_SHA256" | sha256sum -c - \
  && sudo bash install.sh --version "$VERSION" --verify-attestation --install-systemd
```

**Windows (PowerShell, amd64):**

```powershell
Invoke-WebRequest -Uri "https://github.com/HamedSanaei/openvpn-go/releases/download/$Version/install.ps1" -OutFile install.ps1 -UseBasicParsing
if ((Get-FileHash install.ps1 -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ExpectedSha) { throw "installer hash mismatch" }
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version $Version -VerifyAttestation -InstallWintun -AddToPath
```

Windows Layer-3 TUN uses the signed official [Wintun 0.14.1](https://www.wintun.net/)
DLL via explicit opt-in (`-InstallWintun`), verified by pinned SHA-256 and
Windows Authenticode before loading. See [docs/INSTALL.md](docs/INSTALL.md)
for trust verification, upgrade/rollback and uninstall.

## Quick Start (CLI)

Verify prerequisites first (`openvpn-go doctor`), then validate before starting
a tunnel:

```sh
# Linux client (transactional IP + explicitly allowlisted routes/DNS)
openvpn-go client validate --config /etc/openvpn-go/client.ovpn
sudo openvpn-go client run --config /etc/openvpn-go/client.ovpn --tun ovpn0 --route-allow 10.49.0.0/24

# Linux server (certificate-only default; supply your own PKI)
openvpn-go server init --output /etc/openvpn-go/server.json
openvpn-go server validate --config /etc/openvpn-go/server.json
sudo openvpn-go server run --config /etc/openvpn-go/server.json
```

For Windows PowerShell commands, PKI generation, optional server forwarding/NAT,
`systemd` units (`systemctl enable --now openvpn-go-client@<name>`) and
Windows SCM (`service.ps1`, `Start-Service`/`Stop-Service`), see
[docs/QUICKSTART.md](docs/QUICKSTART.md) and [docs/INSTALL.md](docs/INSTALL.md).

## Embeddable Go SDK

Canonical module path: `github.com/hamedsanaei/openvpn-go` (pure Go,
`CGO_ENABLED=0`, no dependency on CLI, installers or OS networking). Latest
published module tag on `proxy.golang.org` and `pkg.go.dev`: `v0.2.0` (client
and profile packages). The `server/` package and `cmd/openvpn-go` live on
`main` and await the next public SemVer tag for tagged `pkg.go.dev` indexing.
The nested `integrations/netstack` module is versioned separately and remains
untagged.

```sh
go get github.com/hamedsanaei/openvpn-go
```

```go
func forward(ctx context.Context, cfg client.Config, device tunnel.PacketConn) error {
	c, err := client.New(cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Connect(ctx); err != nil {
		return err
	}
	return c.Run(ctx, device)
}
```

- **Client & profiles:** `client/`, `profile/` ([profile guide](docs/PROFILE.md), [lifecycle & retries](docs/LIFECYCLE.md), [connection policies](docs/CONNECTION_POLICIES.md), [tunnel contract](docs/TUNNEL.md)).
- **Experimental server:** `server/` ([server contract](server/doc.go), [isolated Linux example](examples/server/README.md), [3x-ui/panel embedding](docs/INTEGRATIONS.md#embedding-the-native-openvpn-server-in-a-management-panel)).
- **Optional adapters (outside core):** `integrations/tun` (Linux/Windows Layer-3 TUN), `integrations/hostnet` (transactional routes/DNS), `integrations/xray` (Linux 3x-ui/Xray egress), `integrations/proxy`, `integrations/sessions`, `integrations/platform`, and the separate `integrations/netstack` Go module.

## Security defaults & non-goals

- Strict TLS 1.2/1.3 certificate-chain and server-identity verification by default; AEAD-only data channels (`AES-256-GCM`, `AES-128-GCM`, `CHACHA20-POLY1305`, opt-in `AES-192-GCM`), replay protection and bounded queues.
- Core never executes profile/server scripts, alters host firewalls/routes, or embeds credentials in logs or CLI arguments.
- **Outside scope:** TAP/Layer-2 bridging, active compression, AES-CBC / obsolete ciphers, AEAD epoch data channels, Linux DCO, and unverified production capacity claims.

## Documentation & governance

- **Architecture & specs:** [ARCHITECTURE.md](docs/ARCHITECTURE.md) · [SECURITY_MODEL.md](docs/SECURITY_MODEL.md) · [FEATURE_LEDGER.md](docs/FEATURE_LEDGER.md) · [RESOURCE_EVIDENCE.md](docs/RESOURCE_EVIDENCE.md)
- **Provenance & releases:** [CLEAN_ROOM.md](docs/CLEAN_ROOM.md) · [PROVENANCE.md](docs/PROVENANCE.md) · [RELEASE.md](docs/RELEASE.md) · [CHANGELOG.md](CHANGELOG.md)
- **Contributing & security:** Read [CONTRIBUTING.md](CONTRIBUTING.md) (pinned Go `1.26.11`, DCO sign-off, local checks). Report vulnerabilities privately via [SECURITY.md](SECURITY.md). Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- **License:** [MIT License](LICENSE) (`SPDX-License-Identifier: MIT`). Independent spec-driven implementation; not a continuation of legacy MPL-2.0 repositories.
