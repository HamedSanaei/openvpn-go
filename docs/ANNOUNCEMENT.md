# OpenVPN-Go: an independent pure-Go client engine

> **Status: beta candidate under review.** This article is a launch draft, not
> a release announcement. Do not publish it until the independent security and
> provenance approvals required by [RELEASE.md](RELEASE.md) and issue #3 are
> complete and an approved candidate has actually been published.

## Why another OpenVPN client?

OpenVPN is operationally important but commonly embedded through C libraries,
external runtimes or provider-specific wrappers. OpenVPN-Go is an independent,
MIT-licensed implementation written against public protocol documentation and
independently authored tests. The goal is a small Go engine that a server-side
service can embed without CGO, OpenSSL or an external OpenVPN executable.

The project is not a port of the legacy MPL-2.0 implementation and does not
claim formal clean-room certification. Provenance and separation are recorded
in [CLEAN_ROOM.md](CLEAN_ROOM.md) and [PROVENANCE.md](PROVENANCE.md).

## Runtime boundary

"Pure Go" means the protocol core builds with `CGO_ENABLED=0` and uses Go
standard-library TLS, X.509 and cryptographic primitives. It does **not** mean
that every deployment is unprivileged: a real host TUN device still requires
platform networking, routes, DNS and firewall policy from the embedding
application. The optional Xray and userspace adapters own those concerns.

The core does not:

- create or configure host TUN devices;
- install routes, DNS or firewall rules;
- require OpenSSL or the OpenVPN C runtime;
- execute profile or server-supplied commands;
- claim complete OpenVPN compatibility or production capacity.

## Architecture

- `client/`: public lifecycle, retries, failover, reports and packet forwarding.
- `profile/`: bounded OVPN parsing with explicit diagnostics and material policy.
- `transport/`: pure-Go TCP/UDP packet contracts and dialers.
- `tunnel/`: caller-owned packet interface for TUN or userspace adapters.
- `internal/`: control, data, TLS, replay, rekey and session machinery.
- `integrations/xray/`: optional Linux egress adapter, not a core dependency.

The public API is packet-oriented. `Client.Connect` establishes and verifies
the session; `Client.ControlInfo` reports negotiated settings; `Client.Run`
exchanges complete IP packets through a caller-owned `tunnel.PacketConn`.
`Stats`, `Events`, `AttemptReports`, `GenerationReports` and `RekeyReports`
provide bounded, redacted lifecycle and traffic telemetry.

## Quick start

From a checkout:

```sh
git clone https://github.com/HamedSanaei/openvpn-go.git
cd openvpn-go
go run ./examples/quickstart -profile ./client.ovpn -credentials ./auth.txt
```

The example loads a profile with `profile.Parse`, uses verified TLS identity,
connects, reads `ControlInfo`, prints lifecycle statistics, and demonstrates a
caller-owned demo tunnel. Its `discardTunnel` is intentionally a lifecycle
demonstration that discards packets; it is not a real traffic-forwarding
implementation. See the [Quick Start](../README.md#quick-start),
[profile example](../examples/profile), [profile documentation](PROFILE.md) and
[`ovpn-inspect`](../cmd/ovpn-inspect).

Supply credentials from a protected file or application callback. Never embed
credentials, private keys or unredacted profiles in source, logs or issues.

## Verified interoperability evidence

The repository records exact peer revisions and test limitations:

- OpenVPN Community 2.6.23 reference peer, commit
  `49620843c487a7fee58e3030b7c88681c115e24e`: control/data matrix covering
  UDP/TCP, TLS 1.2/1.3, certificate and password authentication, plain TLS,
  `tls-auth`, `tls-crypt`, `tls-crypt-v2`, AEAD ciphers and exporter keying.
- OpenVPN Community 2.6.22 and 2.7.9 signed peers for focused rekey, IPv6,
  failure and large-packet behavior.
- OpenVPN 3 Core 3.11.8 differential cases for negotiation and failure
  categories.
- Authorized provider and Access Server lab cases, scoped to the recorded
  profiles and revisions.
- Isolated MikroTik CHR 7.25.2 fixed-AEAD cases; physical RouterOS hardware
  remains unverified.

See the [compatibility matrix](COMPATIBILITY_MATRIX.md),
[external interoperability record](EXTERNAL_INTEROP.md) and
[resource evidence](RESOURCE_EVIDENCE.md). These are scoped lab results, not a
claim of complete OpenVPN compatibility, universal provider support, production
capacity or leak freedom.

## Security model

Strict certificate-chain and server-identity verification is the default. TLS
server identity, SNI and configured trust do not follow an untrusted resolved
address. Authentication, certificate, control-protection and negotiated
security failures are terminal; they are not retried with weaker options.
Replay protection, AEAD authentication, bounded queues, bounded rekey overlap
and finite receive buffers are part of the protocol core.

Read [SECURITY.md](../SECURITY.md) for private vulnerability reporting and
[SECURITY_MODEL.md](SECURITY_MODEL.md) for assets, threats and acceptance gates.
Do not include credentials, private keys or customer traffic in reports.

## Optional Xray integration

The [Xray adapter](https://github.com/HamedSanaei/openvpn-go/tree/main/integrations/xray)
demonstrates one host-network integration for Linux. It is optional and is not
required to use the core. The protocol module remains independent of 3x-ui,
Xray and OS-specific networking.

## Current limitations

- Beta candidate: independent security/provenance review and release approval
  remain pending.
- No production capacity number is claimed; independent long-duration,
  high-concurrency and representative-host gates remain open.
- Historical Community 2.4/2.5 AEAD negotiation probes failed; they are not
  supported defaults.
- Epoch data framing, DCO, TAP, legacy compression, CBC and key method 1 remain
  outside the supported profile and default policy.
- Physical RouterOS hardware, additional providers and unrecorded platforms are
  not claimed as verified.
- Optional adapters own routing, DNS, firewall and privilege decisions.

## Feedback wanted

Concrete reports about API usability, reproducible interoperability gaps,
platform integration and independently reproduced measurements are welcome.
Use GitHub issues with sanitized logs and the templates in
[`.github/ISSUE_TEMPLATE`](../.github/ISSUE_TEMPLATE). Report vulnerabilities
privately through [SECURITY.md](../SECURITY.md).

## Channel drafts

### Reddit r/golang

Title: **OpenVPN-Go: an independent pure-Go OpenVPN client engine**

I am building an independent MIT-licensed OpenVPN client in Go that embeds in
server-side services without CGO, OpenSSL or an external OpenVPN runtime. The
core has a packet-oriented public API, bounded queues and rekey/replay handling;
the repo includes runnable examples and pinned Community/Core interoperability
evidence. It is a beta candidate under independent review, not a production
capacity claim. I would value feedback on API ergonomics and Go embedding
patterns. [repository]

### Go Forum / Go community

Title: **Independent pure-Go OpenVPN client: API and interoperability feedback**

OpenVPN-Go is an independent Go implementation with a `Client` lifecycle,
`profile.Parse`, verified TLS defaults and a caller-owned `tunnel.PacketConn`.
I am looking for feedback on the embedding API, cancellation/resource ownership
and deterministic test design. The repository records exact peer revisions,
including negative cases and current limitations. [repository] [quick start]

### OpenVPN Community Forum

Title: **Independent Go client: scoped interoperability evidence and gaps**

I maintain an independent pure-Go OpenVPN client and would appreciate review of
our scoped Community 2.6.22/2.6.23/2.7.9 evidence, especially rekey, IPv6 and
failure behavior. The project does not claim complete compatibility or replace
the reference implementations; unsupported cases are documented. [repository]
[compatibility matrix]

### Hacker News Show HN

Title: **Show HN: OpenVPN-Go, an independent pure-Go client engine**

I built an independent OpenVPN client in Go for services that need an embedded
packet-oriented engine without CGO/OpenSSL. It has strict TLS defaults, bounded
rekey/replay state, runnable examples and pinned lab evidence. It is a beta
candidate under review; I am interested in feedback on API design, security
boundaries and reproducible interoperability testing. [repository] [examples]

### DEV Community

Title: **Embedding an OpenVPN client in Go without CGO**

This article walks through the runtime boundary of an independent pure-Go
OpenVPN client: profile parsing, verified TLS, the `Client` lifecycle and a
caller-owned packet interface. It explains what the core does and does not
manage, with runnable examples and scoped interoperability evidence. The beta is
under review and does not claim production capacity. [repository] [quick start]

[repository]: https://github.com/HamedSanaei/openvpn-go
[quick start]: https://github.com/HamedSanaei/openvpn-go#quick-start
[compatibility matrix]: https://github.com/HamedSanaei/openvpn-go/blob/main/docs/COMPATIBILITY_MATRIX.md
[examples]: https://github.com/HamedSanaei/openvpn-go/tree/main/examples

## Publication checklist

- [ ] Independent security and provenance approvals complete.
- [ ] Approved release candidate published through the repository release process.
- [ ] Canonical repository, Quick Start and evidence links rechecked.
- [ ] pkg.go.dev indexing verified before linking it as documentation.
- [ ] Channel-specific rules and moderation requirements reviewed.
- [ ] No unsupported performance, compatibility or production-readiness claims.
- [ ] Final URLs and publication dates recorded here.

Product Hunt is intentionally optional and is not part of the required launch
sequence.
