# OpenVPN-Go: an independent pure-Go OpenVPN SDK and standalone CLI

> **Status: launch draft — DO NOT PUBLISH YET.** Do not post these drafts or
> present a new release as approved until the independent security and
> provenance approvals required by [RELEASE.md](RELEASE.md) and
> [issue #3](https://github.com/HamedSanaei/openvpn-go/issues/3) are complete
> and an approved release candidate has been published through the release
> workflow.

## Why another OpenVPN implementation?

OpenVPN is operationally important, yet Go services that need OpenVPN usually
shell out to an external C daemon or bind to OpenSSL via CGO. OpenVPN-Go is an
independent, MIT-licensed pure-Go implementation written against public
protocol specifications, official manuals and independently authored tests. It
runs both as an **embeddable Go Client and experimental Server SDK** (`CGO_ENABLED=0`)
and as a **standalone Linux and Windows CLI** (`openvpn-go`).

The project is not a port of the legacy MPL-2.0 repository and does not claim
formal legal clean-room certification. Source provenance and boundaries are
recorded in [CLEAN_ROOM.md](CLEAN_ROOM.md) and [PROVENANCE.md](PROVENANCE.md).

## Runtime boundary

"Pure Go" means the protocol core (`client/`, `server/`, `profile/`,
`transport/`, `tunnel/`, `internal/`) compiles with `CGO_ENABLED=0` and uses
only the Go standard library plus reviewed `golang.org/x/crypto` and
`golang.org/x/sys`. It does **not** mean host networking is unprivileged:
opening a real Layer-3 TUN interface still requires `CAP_NET_ADMIN` on Linux
or Administrator privileges plus a verified official signed Wintun 0.14.1 DLL
on Windows.

The protocol core never:

- creates host TUN devices or mutates routes, DNS or firewall rules;
- requires CGO, OpenSSL or an external OpenVPN runtime;
- executes profile or server-supplied scripts;
- claims complete OpenVPN compatibility or unverified production capacity.

## Architecture

- `client/`: public client lifecycle, failover, retries, transactional tunnel setup and redacted reports.
- `server/`: experimental bounded multi-client TCP/UDP server with address pools, policy hooks, accounting and opt-in UDP Float.
- `profile/`: bounded `.ovpn` parsing with a unified capability-based directive registry, redacted JSON capability reports and confined file loading via `os.Root`.
- `transport/` & `tunnel/`: packet-oriented interfaces decoupled from OS networking.
- `integrations/`: optional adapters outside the core (`tun` for Linux/Windows Layer-3 TUN, `hostnet` for transactional IP/route/DNS rollback, `xray` for Linux 3x-ui egress, `proxy`, `sessions`, `platform`, and the separate `integrations/netstack` Go module).
- `cmd/openvpn-go`: standalone CLI (`version`, `doctor`, `inspect`, `client`, `server`) with native Linux `systemd` templates and Windows SCM service support.

## Reproducible quick start

Go SDK consumer (verified on `proxy.golang.org` and `pkg.go.dev` for `v0.1.0-beta` and `v0.2.0`):

```sh
go get github.com/hamedsanaei/openvpn-go
```

Standalone CLI (once an approved release with standalone artifacts is published):

```sh
openvpn-go doctor
openvpn-go inspect --config client.ovpn --json
openvpn-go client validate --config client.ovpn
```

See [README.md](../README.md), [RELEASE.md](RELEASE.md),
[PROFILE.md](PROFILE.md), [TUNNEL.md](TUNNEL.md) and
[INTEGRATIONS.md](INTEGRATIONS.md) (dedicated standalone CLI and installer
guides `docs/INSTALL.md`, `docs/QUICKSTART.md` and `docs/CLI.md` are tracked
in PR #302 and will be linked here once merged to `main`). Never put
credentials or private keys in CLI arguments, source files or bug reports.

## Verified interoperability evidence

Every compatibility claim in the repository links to exact tested revisions
and pinned binary digests:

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

See [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md),
[EXTERNAL_INTEROP.md](EXTERNAL_INTEROP.md) and
[RESOURCE_EVIDENCE.md](RESOURCE_EVIDENCE.md).

## Security model and current limitations

- Strict TLS certificate-chain and server-identity verification is the default;
  security and authentication errors fail closed without silent downgrade.
- **Current limitations:**
  - Independent security and provenance release approvals (`#3`) remain open.
  - Sustained multi-session production capacity on independent server hardware
    (`#263`, `#265`) remains unverified; short local benchmarks are development
    evidence only.
  - Native Windows Wintun/SCM implementation passes unit/mock tests and
    encrypted CLI loopback tests, while elevated live-driver and SCM runtime
    qualification awaits an authorized Windows Administrator test host.
  - AEAD epoch framing (`#264`), Linux DCO (`#118`), TAP, active compression,
    AES-CBC (`#244`) and key method 1 are outside supported policy.

Read [SECURITY.md](../SECURITY.md) for private vulnerability disclosure and
[SECURITY_MODEL.md](SECURITY_MODEL.md) for threat boundaries.

## Channel drafts

### Reddit `r/golang`

Title: **OpenVPN-Go: an independent pure-Go OpenVPN SDK and standalone CLI (no CGO/OpenSSL)**

I have been building an independent MIT-licensed OpenVPN implementation in pure
Go (`CGO_ENABLED=0`, zero OpenSSL or external OpenVPN daemon) aimed at Go
services that need an embeddable packet-oriented client or experimental
multi-client server, plus a standalone Linux/Windows CLI. The core separates
protocol state (`client/`, `server/`, `profile/`) from optional OS adapters
(`integrations/tun`, `integrations/hostnet`, `integrations/xray`). The repo
records pinned Community 2.4–2.7 and OpenVPN 3 Core interoperability evidence
alongside explicit limitations—independent security review and sustained
server capacity qualification are still open. Feedback on the Go API
ergonomics, cancellation/resource ownership and test design is very welcome.
[repository] [pkg.go.dev]

### Go Forum / Go community

Title: **Independent pure-Go OpenVPN SDK: API boundaries, cancellation and reproducible interop**

OpenVPN-Go provides a pure-Go `client.Client`, experimental `server.Server`,
capability-based `profile.Parse`, and a caller-owned `tunnel.PacketConn`
contract with `CGO_ENABLED=0` and only `x/crypto` + `x/sys` as dependencies.
I am looking for review on the public API boundaries, transactional
`RunConfigured` host rollback, bounded queues and deterministic `synctest`
coverage. Exact tested peer versions and remaining open qualification gates are
documented in the compatibility matrix. [repository] [pkg.go.dev] [quick start]

### OpenVPN Community Forum

Title: **Independent pure-Go OpenVPN client & experimental server: scoped 2.4–2.7 interop evidence**

I maintain an independent pure-Go OpenVPN implementation and would appreciate
protocol review of our scoped interoperability matrix against pinned Community
2.4.12, 2.5.11, 2.6.22, 2.6.23 and 2.7.9 peers plus OpenVPN 3 Core 3.11.8
(covering TLS exporter AEAD, opt-in classic KM2, AES-192-GCM, SCRV1/CRV1,
rekey, MTU boundaries, UDP fragmentation/stub framing and server UDP Float).
The project does not claim complete compatibility or replace the reference
implementations; unsupported features (epoch, DCO, TAP, CBC, compression) are
explicitly documented. [repository] [compatibility matrix]

### Hacker News (Show HN)

Title: **Show HN: OpenVPN-Go – Independent pure-Go OpenVPN SDK and CLI (no CGO/OpenSSL)**

I built an independent MIT-licensed OpenVPN implementation in pure Go for
embedding in server-side services (like Xray/3x-ui gateways) and standalone
Linux/Windows deployments without CGO, OpenSSL or shelling out to an external
daemon. The protocol core enforces strict TLS verification, AEAD-only data
channels, replay protection and bounded queues, while keeping TUN/routing
adapters outside the core. The repository ships deterministic tests, fuzz
targets and pinned Community/Core interop evidence; independent security review
and sustained production capacity benchmarks remain open. Feedback on security
boundaries and API ergonomics is welcome. [repository] [cli]

### DEV Community

Title: **Building an embeddable pure-Go OpenVPN engine without CGO or OpenSSL**

This walkthrough covers the architecture of OpenVPN-Go: keeping the protocol
core independent from OS networking (`tunnel.PacketConn`), capability-based
`.ovpn` profile parsing with `os.Root` confinement, transactional route/DNS
rollback, verified Windows Wintun loading, and how we test against pinned
OpenVPN 2.4–2.7 peers without copying GPL code. Includes reproducible examples
and honest scope boundaries. [repository] [quick start]

[repository]: https://github.com/HamedSanaei/openvpn-go
[pkg.go.dev]: https://pkg.go.dev/github.com/hamedsanaei/openvpn-go
[quick start]: https://github.com/HamedSanaei/openvpn-go/blob/main/README.md
[cli]: https://github.com/HamedSanaei/openvpn-go/blob/main/docs/INTEGRATIONS.md
[compatibility matrix]: https://github.com/HamedSanaei/openvpn-go/blob/main/docs/COMPATIBILITY_MATRIX.md

## Publication checklist

- [ ] Independent security and provenance approvals complete under `#3`.
- [ ] Approved release candidate published via `.github/workflows/release.yml` with standalone binaries and attested installers.
- [x] `proxy.golang.org` and `pkg.go.dev` indexing verified for published root module (`v0.1.0-beta`, `v0.2.0`; re-verify after new tag so `server/` is indexed).
- [ ] Canonical repository, Quick Start, CLI and evidence links rechecked on the published tag.
- [ ] Channel-specific rules and moderation guidelines reviewed.
- [ ] No unsupported performance, compatibility or production-readiness claims.
- [ ] Final URLs and publication dates recorded here.

Product Hunt remains optional and is not part of the required launch sequence.
