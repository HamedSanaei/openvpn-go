# OpenVPN-Go: an independent pure-Go OpenVPN SDK and standalone CLI

> **Status: launch draft — DO NOT PUBLISH YET.** Do not post these drafts or
> announce standalone CLI binaries until a release containing the current
> `main`-branch CLI and `server/` packages is built, automatically verified
> (exact tag-to-commit binding, `SHA256SUMS`, SPDX SBOM, SLSA provenance
> attestations and canonical asset/installer validation) and explicitly
> published by the maintainer through
> [`.github/workflows/release.yml`](../.github/workflows/release.yml).

## Why another OpenVPN implementation?

OpenVPN remains widely deployed, yet Go applications that need an OpenVPN
client or embeddable VPN transport typically shell out to an external C daemon
or link OpenSSL via CGO. That couples application lifecycles to subprocess
management, platform C toolchains and host-wide route/script side effects.

OpenVPN-Go is an independent, MIT-licensed pure-Go implementation written from
public OpenVPN protocol specifications, official manuals and independently
authored tests. It provides both an **embeddable Go Client and experimental
Server SDK** (`CGO_ENABLED=0`) and a **standalone Linux and Windows CLI**
(`openvpn-go`).

The project is a spec-driven independent implementation—not a port of the
legacy MPL-2.0 repository—and does **not** claim formal legal clean-room
certification or an independent external security audit. Source provenance,
dependencies and boundaries are documented in [CLEAN_ROOM.md](CLEAN_ROOM.md)
and [PROVENANCE.md](PROVENANCE.md).

## Pure-Go boundary and privilege model

"Pure Go" means the protocol core (`client/`, `server/`, `profile/`,
`transport/`, `tunnel/`, `internal/`) compiles with `CGO_ENABLED=0` and depends
only on the Go standard library plus `golang.org/x/crypto` and
`golang.org/x/sys`.

Pure Go does **not** eliminate OS privileges for host networking:

- **Protocol core:** exchanges IP packets over a caller-owned
  `tunnel.PacketConn` and network packets over `transport.Dialer`; it never
  creates TUN devices, mutates routes/DNS/firewalls, executes profile or
  server-supplied scripts, or requires CGO/OpenSSL/external OpenVPN binaries.
- **OS TUN and host adapters (`integrations/tun`, `integrations/hostnet`):**
  optional packages outside the core. Creating a live Layer-3 TUN interface
  still requires `CAP_NET_ADMIN` on Linux or Administrator privileges plus a
  SHA-256-pinned, Authenticode-verified official Wintun 0.14.1 DLL on Windows.
- **Optional Xray/gVisor adapters (`integrations/xray`, `integrations/netstack`):**
  strictly optional and never imported by the core SDK. `integrations/netstack`
  is a separate, untagged Go module with its own `go.mod`.

## Architecture

- `client/`: client lifecycle, endpoint failover, bounded retries, push-option
  filtering, transactional tunnel setup and redacted reports.
- `server/`: experimental bounded multi-client TCP/UDP server with address
  pools, admission controls, auth policy hooks, accounting and opt-in UDP Float.
- `profile/`: bounded `.ovpn` parsing with a unified capability-based directive
  registry, redacted line-numbered reports and confined file loading via
  `os.Root`.
- `transport/` & `tunnel/`: packet-oriented interfaces decoupled from OS
  networking.
- `integrations/`: optional OS and gateway adapters (`tun`, `hostnet`, `xray`,
  `proxy`, `sessions`, `platform`, plus the separate `integrations/netstack`
  module).
- `cmd/openvpn-go`: standalone CLI (`version`, `doctor`, `inspect`, `client`,
  `server`) with Linux `systemd` templates and Windows SCM service support
  (alongside `cmd/ovpn-inspect` and Linux `cmd/ovpn-xray`).

## Installation and reproducible quick start

### Published Go SDK (`v0.2.0`)

The latest published Go module version on `proxy.golang.org` and `pkg.go.dev`
is **`v0.2.0`** (client, profile, transport, tunnel and optional client
adapters; `v0.2.0` does **not** include `server/` or standalone CLI binaries):

```sh
CGO_ENABLED=0 go get github.com/hamedsanaei/openvpn-go@v0.2.0
```

### Standalone CLI and `server/` (currently on `main`, awaiting next tag)

Standalone `openvpn-go` release binaries and `install.sh` / `install.ps1`
installers will ship starting with the next SemVer release published through
`.github/workflows/release.yml`. Until that release is published, build and
inspect from `main` with pinned Go `1.26.11`:

```sh
git clone https://github.com/HamedSanaei/openvpn-go.git
cd openvpn-go
CGO_ENABLED=0 go build ./cmd/openvpn-go
./openvpn-go doctor
./openvpn-go inspect --config packaging/examples/client.ovpn.example --json
```

See [README.md](../README.md), [QUICKSTART.md](QUICKSTART.md),
[INSTALL.md](INSTALL.md), [CLI.md](CLI.md), [RELEASE.md](RELEASE.md),
[PROFILE.md](PROFILE.md), [TUNNEL.md](TUNNEL.md) and
[INTEGRATIONS.md](INTEGRATIONS.md). Never put credentials or private keys in
CLI arguments, source files or issue reports.

## Verified interoperability evidence

Every compatibility claim links to exact tested revisions and pinned binary
digests in [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md),
[EXTERNAL_INTEROP.md](EXTERNAL_INTEROP.md) and
[RESOURCE_EVIDENCE.md](RESOURCE_EVIDENCE.md):

- **OpenVPN Community 2.6.22, 2.6.23 and 2.7.9:** 120-case IPv4 control/data
  matrix (UDP/TCP, TLS 1.2/1.3, plain/`tls-auth`/`tls-crypt`/`tls-crypt-v2`
  with cookies, AEAD `AES-256-GCM`/`AES-128-GCM`/`CHACHA20-POLY1305` and
  opt-in `AES-192-GCM`), IPv6, rekey and MTU boundaries, interactive `SCRV1`/
  `CRV1`/`OPEN_URL` authentication, fragmentation/stub framing, and native
  server suites including opt-in UDP Float.
- **OpenVPN Community 2.4.12 and 2.5.11:** explicit opt-in `ClassicKM2`
  AES-GCM interoperability and strict-default rejection.
- **OpenVPN 3 Core 3.11.8:** differential conformance on positive and negative
  cases.
- **Authorized provider & appliance labs:** scoped Proton VPN, ExpressVPN,
  Pritunl, Access Server 3.2.4 and virtual MikroTik CHR 7.25.2 cases.
- **Linux Xray 26.10.21:** routed egress, reconnect and generation-bound DNS.
- **Implemented, awaiting privileged live qualification:** elevated live
  Windows Wintun/SCM runtime traffic and live `systemd` daemon qualification
  are tracked separately from unit, mocked and isolated Linux netns tests.

## Security model, maturity and limitations

- Strict TLS 1.2/1.3 certificate-chain and server-identity verification by
  default; AEAD-only data channels, replay protection, bounded queues and
  fail-closed rejection of unsupported security-sensitive directives.
- Automated CI covers unit tests, race detection, fuzz smoke tests, static
  analysis, dependency/license checks, reproducible archives, `SHA256SUMS`,
  SPDX SBOM, SLSA provenance and exact Git tag-to-commit verification.
- **Explicit limitations:**
  - **No independent external security audit** and **no formal production
    certification** are claimed; passing automated CI is not a third-party audit.
  - Sustained multi-session server capacity on independent hardware
    (`#263`, `#265`) remains unverified; short local benchmarks are development
    evidence only.
  - **Unsupported by design:** AEAD epoch framing (`#264`), Linux DCO (`#118`),
    TAP/Layer-2 bridging, active compression, AES-CBC (`#244`) and key method 1.

Read [SECURITY.md](../SECURITY.md) for private vulnerability disclosure and
[SECURITY_MODEL.md](SECURITY_MODEL.md) for threat boundaries.

## Channel drafts

### Reddit `r/golang`

Title: **OpenVPN-Go: an independent pure-Go OpenVPN SDK and standalone CLI (`CGO_ENABLED=0`)**

I have been building an independent, MIT-licensed OpenVPN implementation in
pure Go (`CGO_ENABLED=0`, stdlib + `x/crypto` + `x/sys`, zero OpenSSL or
external OpenVPN daemon) for Go services that need an embeddable packet-level
client or experimental multi-client server, plus a standalone Linux/Windows CLI.
The protocol core (`client/`, `server/`, `profile/`) stays decoupled from
optional OS adapters (`integrations/tun`, `integrations/hostnet`,
`integrations/xray`)—creating a real TUN device still needs OS privileges.
You can inspect the published `v0.2.0` client SDK via
`go get github.com/hamedsanaei/openvpn-go@v0.2.0` or build the CLI from `main`
with `CGO_ENABLED=0 go build ./cmd/openvpn-go`. Interop evidence covers pinned
OpenVPN Community 2.4–2.7 and OpenVPN 3 Core 3.11.8 peers alongside explicit
limitations: no independent external security audit, no production
certification, and sustained server capacity benchmarks remain open. Feedback
on the Go API ergonomics, cancellation/resource ownership and test design is
very welcome. [repository] [pkg.go.dev] [compatibility matrix]

### Go Forum / Go community

Title: **Independent pure-Go OpenVPN SDK: API boundaries, cancellation and reproducible interop**

OpenVPN-Go provides a pure-Go `client.Client`, experimental `server.Server`,
capability-based `profile.Parse`, and caller-owned `tunnel.PacketConn`
contract with `CGO_ENABLED=0` and only `x/crypto` + `x/sys` as dependencies
(optional Xray and gVisor adapters live outside the core). To try the current
published client module without CGO:
`CGO_ENABLED=0 go get github.com/hamedsanaei/openvpn-go@v0.2.0` (the `server/`
package and standalone CLI are on `main` awaiting the next tagged release).
I would appreciate review on the public API boundaries, transactional
`RunConfigured` host rollback, bounded queues and deterministic test coverage.
Exact tested peer versions, unsupported features (TAP, CBC, compression, DCO,
epoch) and open limitations (no third-party security audit; sustained server
capacity unverified) are documented in the repository.
[repository] [pkg.go.dev] [quick start] [compatibility matrix]

### OpenVPN Community Forum

Title: **Independent pure-Go OpenVPN client & experimental server: scoped 2.4–2.7 interop evidence**

I maintain an independent MIT-licensed pure-Go OpenVPN implementation and
would appreciate protocol feedback on our scoped interoperability matrix
against pinned OpenVPN Community 2.4.12, 2.5.11, 2.6.22, 2.6.23 and 2.7.9
peers plus OpenVPN 3 Core 3.11.8 (covering TLS exporter AEAD, opt-in classic
KM2, AES-192-GCM, SCRV1/CRV1/OPEN_URL, rekey, MTU boundaries, UDP
fragmentation/stub framing and server UDP Float). You can inspect `.ovpn`
directive support deterministically with
`CGO_ENABLED=0 go run ./cmd/openvpn-go inspect --config <profile> --json`.
The project does not claim full compatibility or replace the reference
implementations; unsupported features (epoch, DCO, TAP, AES-CBC, active
compression, KM1), unverified capacity gates and the absence of a third-party
security audit are explicitly documented.
[repository] [compatibility matrix] [cli]

### Hacker News (Show HN)

Title: **Show HN: OpenVPN-Go – Independent pure-Go OpenVPN SDK and CLI (no CGO/OpenSSL)**

I built an independent MIT-licensed OpenVPN implementation in pure Go
(`CGO_ENABLED=0`) for embedding in Go gateways (including optional Xray/3x-ui
integration) and standalone Linux/Windows deployments without OpenSSL or
shelling out to an external daemon. The protocol core enforces strict TLS
verification, AEAD-only data channels, replay protection and bounded queues,
while keeping privileged TUN/routing adapters outside the core. You can try
the published client SDK (`go get github.com/hamedsanaei/openvpn-go@v0.2.0`)
or build the CLI from source (`CGO_ENABLED=0 go build ./cmd/openvpn-go`). The
repo includes deterministic tests, fuzz targets, reproducible release tooling
and pinned Community 2.4–2.7 / OpenVPN 3 Core interop evidence; there is no
independent external security audit, no production certification, and elevated
live Windows Wintun/SCM and sustained server capacity checks remain open.
Technical feedback on protocol security boundaries and API design is welcome.
[repository] [cli] [compatibility matrix]

### DEV Community

Title: **Building an embeddable pure-Go OpenVPN engine without CGO or OpenSSL**

This walkthrough covers the architecture of OpenVPN-Go: decoupling the pure-Go
protocol core (`client/`, `server/`, `profile/`) from OS networking via
`tunnel.PacketConn`, capability-based `.ovpn` parsing with `os.Root`
confinement, transactional route/DNS rollback, verified Wintun 0.14.1 loading,
and how we build and test a spec-driven independent implementation against
pinned OpenVPN 2.4–2.7 and OpenVPN 3 Core peers (with full provenance and
clean-room boundaries documented in `CLEAN_ROOM.md` and `PROVENANCE.md`).
Includes reproducible `CGO_ENABLED=0` examples and honest limitations—no
external security audit or unverified capacity claims.
[repository] [quick start] [install] [compatibility matrix]

[repository]: https://github.com/HamedSanaei/openvpn-go
[pkg.go.dev]: https://pkg.go.dev/github.com/hamedsanaei/openvpn-go
[quick start]: https://github.com/HamedSanaei/openvpn-go/blob/main/docs/QUICKSTART.md
[install]: https://github.com/HamedSanaei/openvpn-go/blob/main/docs/INSTALL.md
[cli]: https://github.com/HamedSanaei/openvpn-go/blob/main/docs/CLI.md
[compatibility matrix]: https://github.com/HamedSanaei/openvpn-go/blob/main/docs/COMPATIBILITY_MATRIX.md

## Publication checklist

- [ ] Release tag built from intended `main` source and verified by `.github/workflows/release.yml` (exact tag-to-commit binding via `tools/verify_release_tag.py`, reproducible archives, `SHA256SUMS`, SPDX SBOM, SLSA provenance attestations and canonical asset/installer validation).
- [ ] Maintainer explicitly publishes the verified release via `workflow_dispatch` (`publish=true`) on `refs/tags/<VERSION>`.
- [ ] Tagged `pkg.go.dev` indexing verified for the published release (including `server/` under the new SemVer tag; `v0.1.0-beta` and `v0.2.0` root/client already verified).
- [ ] Repository About description, homepage and topics applied (`#203`).
- [ ] Canonical repository, Quick Start, Install, CLI and evidence links rechecked on the published tag.
- [ ] Channel-specific rules and moderation guidelines reviewed.
- [ ] No unsupported performance, compatibility, audit or production-readiness claims.
- [ ] Final post URLs and publication dates recorded here.

Product Hunt remains optional and is not part of the required launch sequence.
