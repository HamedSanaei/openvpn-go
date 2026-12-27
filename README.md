# OpenVPN Go

[![CI](https://github.com/HamedSanaei/openvpn-go/actions/workflows/ci.yml/badge.svg)](https://github.com/HamedSanaei/openvpn-go/actions/workflows/ci.yml)
[![Go version](https://img.shields.io/badge/go-1.26.11-00ADD8.svg)](https://go.dev/dl/)
[![Docs](https://img.shields.io/badge/docs-repository%20docs-2f81f7.svg)](docs/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

An independent, modular Go implementation of the OpenVPN client protocol.
A pure-Go OpenVPN client implementation with no CGO, OpenSSL, or external OpenVPN runtime dependency.

> **Status:** M6 engineering checks and the M7 Xray adapter passed. The beta candidate awaits independent review and release approval.

## Quick Start

The canonical module path is `github.com/hamedsanaei/openvpn-go`. From a
checkout, run the example directly:

```sh
git clone https://github.com/HamedSanaei/openvpn-go.git
cd openvpn-go
go run ./examples/quickstart -profile ./client.ovpn -credentials ./auth.txt
```

From another Go module, install the package and adapt the
[`examples/quickstart`](examples/quickstart) code into your application:

```sh
go get github.com/hamedsanaei/openvpn-go
```

The minimum embedding flow is:

```go
root, err := os.OpenRoot(filepath.Dir(profilePath))
// ... open profilePath and parse it with profile.Parse(file, profile.Options{Root: root})
// cfg.TLS contains the verified CA/client identity and cfg.Endpoints the ordered remotes.
c, err := client.New(cfg)
// ... connect and read ControlInfo ...
err = c.Run(ctx, device) // device is your caller-owned tunnel.PacketConn
```

`profile.Parse` validates the profile before any network activity. Supply
credentials from a protected file or environment via `profile.ReadCredentialsFile`
or `client.Authentication`; never embed them in source. TLS server identity is
verified by default. The protocol core does **not** create a TUN device,
configure routes, DNS or firewall rules, or request privileges: the embedding
application or a platform adapter owns those resources and closes `device`
after `Run` returns.

See [`examples/profile`](examples/profile) for local profile inspection,
[`docs/PROFILE.md`](docs/PROFILE.md) for supported directives, the
[`ovpn-inspect` tool](cmd/ovpn-inspect) for a ready-made local inspector and
[`docs/LIFECYCLE.md`](docs/LIFECYCLE.md) for retry and extension boundaries.
A custom transport implements `transport.Dialer` and is installed with
`cfg.Dialer`; the core does not require an Xray adapter.

## Project intent

Build a new implementation from public protocol documentation and independently written requirements. The project is not a continuation of the MPL-2.0 codebase in the legacy go-openvpn repository.

Applications can embed the OpenVPN client engine. The Linux 3x-ui/Xray
adapter attaches a host TUN through the public client API.
[Integration guide](integrations/xray/README.md)

The runtime statement covers the protocol core. The optional Linux host
network adapter uses `iproute2` and can use `resolvectl` for DNS. The
interoperability lab uses OpenVPN Community, OpenVPN 3 Core and OpenSSL as
external test tools. [Interop test guide](tests/interop/README.md)

## Production deployment target

OpenVPN-Go is intended to run **on servers as a long-lived VPN client engine**, embedded in server-side services such as 3x-ui and Xray gateways. An experimental bounded server package implements slices A02–A12 for evaluation only; the optional Linux TUN adapter (`integrations/tun`) and embedding contract are documented separately, while production server capacity and release qualification remain open. A production host may keep many outbound VPN sessions active at once and carry sustained, high-rate traffic through them.

That makes performance and operational stability product requirements, not optional polish. The design and release gates prioritize bounded memory and queues, low allocation rates, predictable CPU cost, packet throughput and latency, session fairness, and safe cancellation, reconnect, and rekey behavior under sustained load. High-concurrency and long-duration readiness must be demonstrated on independent client/peer hosts; loopback or same-host benchmarks are development evidence only.

The project does **not** claim a production capacity number until the 24h/72h soak and multi-session tests on representative server hardware have passed. Current lab results and their limitations are recorded in the evidence documents.

## Design principles

- Protocol correctness and interoperability before feature breadth.
- Strict certificate-chain and server-identity verification by default.
- Small public API; implementation details remain under internal packages.
- Transport, tunnel I/O, profile parsing, session management and cryptography have explicit boundaries.
- No silent acceptance of unsupported security-sensitive configuration.
- Deterministic tests, fuzzing, race testing and real-server interoperability.
- No code, tests, comments or implementation fragments copied from the legacy repository.

## Initial target scope

- Client mode using OpenVPN TLS mode.
- UDP and TCP transports, including OpenVPN TCP packet framing.
- TLS control channel and certificate verification.
- Certificate/key authentication, with username/password where configured.
- Interactive static (`SCRV1`) and dynamic (`CRV1`) challenge/response,
  `OPEN_URL`/`WEB_AUTH` HTTPS handoff, and bounded `auth-retry` modes with
  temporary `AUTH_FAILED,TEMP` backoff/advance hints.
- tls-auth, tls-crypt and tls-crypt-v2 profiles.
- AEAD data-channel negotiation and packet protection.
- Multiple remotes, per-remote transport/TLS identity, failover and reconnect.
- A packet-oriented API suitable for external tunnel and Xray integration.
- OVPN profile parsing with explicit diagnostics for unsupported directives.

## Explicit non-goals for the first release

- Production server release qualification. The `server` package currently implements the experimental bounded A02–A12 server slices (including the optional Linux TUN adapter and isolated qualification harness): TCP/UDP TLS 1.2/1.3, exporter keys, DATA_V2, an optional ordered explicit `Config.DataCiphers` allow-list (empty preserves AES-256-GCM, AES-128-GCM and CHACHA20-POLY1305; AES-192-GCM is explicit-only; validated/runtime-filtered and detached before socket ownership), explicit opt-in authentication modes (`CertificateOnly` default, `CertificateAndPassword`, `OptionalCertificateAndPassword`, `PasswordOnly`) via a caller-owned concurrency-safe context-aware callback, additive leaf pins, construction-time CRL snapshots, optional explicit client-purpose checks, duplicate-identity policy (`DuplicateReject` default, `DuplicateAllow`), immutable identity continuity across soft-reset rekeys, bounded in-memory IPv4/IPv6 address pools (`subnet`, `net30`, `p2p`, dual-stack, preserving a single usable slot when fixed `ClientIP`/`ClientIPv6` is configured), outer control protection (`plain`, `tls-auth`, `tls-crypt`, `tls-crypt-v2`) with stateless UDP cookies (`CookieAuto` default, `CookieForced`, `CookieDisabled`) and global pre-verification UDP crypto rate limiting, finite pending/session/rate budgets, persistent multi-client `Start` lifecycle (running until explicit shutdown or unrecoverable transport/tunnel error, deliberately replacing the A02 single-session return and 15 s global admission window with per-candidate timeouts and bounded persistent admission) with independent keepalive, key-ID rollover rekey and transient listener error resilience, authenticated IPv4/IPv6 inner-packet validation and current-owner source routing with bounded queue/drop accounting, validated typed route/DNS/redirect `PUSH_REPLY` generation with bounded continuation, detached session snapshots with monotonic payload and explicit drop counters, targeted session/user disconnect, a caller-owned admission/rekey policy hook, opt-in authenticated UDP outer source-endpoint migration (`AllowUDPFloat`, default disabled) for established DATA_V2 sessions, and a panic-safe exactly-once final accounting callback. Server-side classic key method 2, DATA_V1, compression, epoch, client-side server-endpoint migration, TCP/multipath migration, continuous CRL reloading, an embedded database/panel policy, host route/DNS/NAT provisioning and production capacity qualification remain separate roadmap work. The optional Linux TUN adapter and isolated native-server qualification harness are integration/evidence layers only; they do not add panel or database responsibilities to the SDK.
- TAP / layer-2 bridging.
- Legacy compression.
- Weak or obsolete non-AEAD data ciphers.
- Managing operating-system routes or firewall rules inside the protocol core.
- A dependency on 3x-ui or Xray from the core module.

## Architecture

The diagram presents the complete target architecture, assuming the planned
capabilities are implemented. It describes the intended design, not a
claim that every optional backend is available in the current release.
See the [compatibility matrix](docs/COMPATIBILITY_MATRIX.md) for verified
support and the [development backlog](https://github.com/HamedSanaei/openvpn-go/issues)
for implementation status.

```mermaid
flowchart TB
    X["3x-ui / Xray"]
    M["Mobile SDK"]
    G["Go applications"]

    SDK["Public Go SDK<br/>Configuration · Client · Events · Statistics"]
    S["Session management<br/>Lifecycle · Authentication · Retry · Failover"]

    subgraph CORE["Independent OpenVPN protocol core"]
        direction TB
        C["Control plane<br/>TLS · PKI · Authentication<br/>Negotiation · Reliability · Profile · Push options"]
        D["Data plane<br/>AEAD · Replay protection<br/>Rekey · Packet I/O · MTU · Optional DCO"]
    end

    T["Transport and tunnel interfaces<br/>TCP · UDP · PacketConn"]
    K["Kernel TUN"]
    U["Userspace network stack"]
    P["Platform adapters"]

    X --> SDK
    M --> SDK
    G --> SDK
    SDK --> S
    S --> C
    S --> D
    C <--> D
    C --> T
    D --> T
    T --> K
    T --> U
    T --> P

    classDef consumer fill:#e2e8f0,stroke:#64748b,color:#0f172a,stroke-width:1.2px
    classDef api fill:#dcfce7,stroke:#16a34a,color:#14532d,stroke-width:1.5px
    classDef plane fill:#dbeafe,stroke:#2563eb,color:#1e3a8a,stroke-width:1.3px
    classDef boundary fill:#f1f5f9,stroke:#64748b,color:#0f172a,stroke-width:1.2px
    class X,M,G consumer
    class SDK,K,U,P api
    class C,D plane
    class S,T boundary
```

The protocol core remains independent of Xray, 3x-ui, userspace network
stacks and operating-system-specific networking. Optional adapters own
platform integration, routes, DNS and privileges. The core owns verified
protocol negotiation, authenticated packet processing and session lifecycle.
The transport interface connects to the remote OpenVPN peer; the tunnel
interface connects to the local packet source and sink.

[Detailed architecture and API contracts](docs/ARCHITECTURE.md)

## Repository map

- client/: public client lifecycle and configuration API.
- profile/: public OVPN profile parsing and validation.
- transport/: public transport contracts and standard dialers.
- tunnel/: packet-oriented tunnel interfaces.
- internal/: protocol, control/data channels, cryptography, sessions and failover.
- integrations/xray/: Linux egress adapter and 3x-ui configuration example.
- integrations/tun/: optional Linux Layer 3 TUN `tunnel.PacketConn` adapter; no host network configuration.
- integrations/netstack/: [optional unprivileged TCP, UDP and DNS adapter](integrations/netstack/README.md) in a separate Go module.
- integrations/: [TCP proxies, session leases, host network policy and platform bridge](docs/INTEGRATIONS.md).
- examples/server/: runnable certificate-only native server embedding using the optional TUN adapter.
- tests/interop/: real OpenVPN interoperability scenarios.
- docs/: requirements, architecture, security, clean-room process and roadmap.

## Contributing, security and support

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the pinned Go toolchain, local
checks, pull-request expectations and clean-room/provenance rules. Report
vulnerabilities through the private path in [SECURITY.md](SECURITY.md), never
through a public issue containing exploit details or secrets. Participation is
governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Use the issue forms under
[`.github/ISSUE_TEMPLATE`](.github/ISSUE_TEMPLATE) for reproducible bugs and
focused feature proposals.

## License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE).

SPDX-License-Identifier: MIT

The MIT License permits commercial and proprietary use, modification, redistribution and sublicensing, subject to retaining the copyright and permission notice in copies or substantial portions of the Software. It does not impose a copyleft source-disclosure requirement.

The license applies only to material whose rights the project has authority to license. See [docs/CLEAN_ROOM.md](docs/CLEAN_ROOM.md) and [docs/PROVENANCE.md](docs/PROVENANCE.md) for source provenance and the separation from the legacy MPL-2.0 repository.

## Client API

Construct a client with `client.New` and an explicit list of endpoints. Each
endpoint carries a network, host, port and expected server identity. Set a
`transport.Dialer` in the configuration to supply a custom packet transport,
or use `transport.SocketDialer` directly for packet-level I/O.

Supply `client.TLSConfig` with a CA bundle or explicit system trust, a
client certificate, and its matching private key. Optional `Credentials`
add username/password authentication. `client.Authentication` supplies
post-verification credential, static/dynamic challenge and HTTPS web
callbacks; `RetryPolicy.AuthRetry` selects `none` (default), `interact` or
`nointeract`. `ControlProtection` selects `tls-auth`, `tls-crypt` or
`tls-crypt-v2`.
`Client.Connect` succeeds after verification, control negotiation and data
key derivation. `Client.ControlInfo` reports the negotiated cipher,
peer ID, key ID and assigned tunnel addresses when available. Supply a
caller-owned `tunnel.PacketConn` to `Client.Run` to exchange IP packets.
`Client.Close` cancels I/O and releases the session. The embedding
application configures its own tunnel interface and routes.
[Architecture and lifecycle contract](docs/ARCHITECTURE.md#m1-public-api)

`Client.Connect` tries the configured candidates under `Config.Retry`.
`Client.Run` reconnects after transport loss while forwarding. Use
`Client.Stats`, `Client.Events`, `Client.AttemptReports` and
`Client.GenerationReports` for redacted lifecycle and traffic
information. [Retry policy and custom transports](docs/LIFECYCLE.md) · [Report fields](docs/INTEGRATIONS.md#session-leases-and-reports)

Modern TLS-exporter negotiation is unchanged by default and offers
`AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`. List `AES-192-GCM` in
`Config.DataCiphers` (or an explicit profile `data-ciphers` offer) to enable it;
it is never added automatically. For verified peers that do not support the
exporter, set `Endpoint.ClassicKM2` explicitly. Classic mode offers
`AES-256-GCM:AES-128-GCM` by default, permits explicit `AES-192-GCM`, never
offers ChaCha20-Poly1305, requires DATA_V2 with a peer ID, and does not retry or
downgrade automatically. `Endpoint.DataCipherFallback` is an optional explicit
fallback for a classic peer that pushes no cipher; it must be in the offer, is
advertised as the classic key-method-2 cipher hint when configured, and is
selected only when the authenticated key-method-2 cipher hint matches.
Contradictory options
(fixed-AEAD or legacy framing conflicts, excluded/unsupported/ChaCha fallback,
or FIPS mode) are rejected before dialing.

Use `profile.Parse` to load an OVPN profile into `client.Config`. References
require an explicitly authorized filesystem root or resolver. Profiles may
declare `static-challenge` and `auth-retry`; the caller must supply the
challenge callback and explicit policy. Inspect a profile locally with
`go run ./cmd/ovpn-inspect client.ovpn`.
[Supported directives and examples](docs/PROFILE.md) ·
[Interactive authentication policy](docs/CONNECTION_POLICIES.md#interactive-authentication-and-federation) ·
[B03 AES-CBC assessment (NO-GO)](docs/B03_AES_CBC_ASSESSMENT.md)

## Server API (experimental)

`server.NewTCP` and `server.NewUDP` take a validated `server.Config` and own
the listener or socket after successful construction. `Server.Start` borrows
a caller-owned, context-cancelable `tunnel.PacketConn` and runs until
shutdown. Host TUN creation, route/DNS application, firewall rules, storage
and panel policy remain caller-owned. Typed routes, DNS, redirects and metric
bounds are validated before transport ownership; metric-bearing IPv6 routes
without an explicit gateway are normalized once to the assigned numeric IPv6
gateway for stock OpenVPN compatibility. `Config.DataCiphers` optionally sets
an ordered server allow-list; its empty default and validation/runtime rules
match the client, and `AES-192-GCM` must be listed explicitly.

The example below shows the ownership boundary for authentication, policy,
snapshots and final accounting. It is illustrative; adapt storage and error
handling to the embedding service.

```go
var policyMu sync.RWMutex
disabled := make(map[string]bool)

cfg := server.Config{
	Certificate: cert,
	ClientCAs:   roots,
	AuthMode:    server.CertificateAndPassword,
	Gateway:     netip.MustParsePrefix("10.49.0.1/24"),
	GatewayIPv6: netip.MustParsePrefix("fd00:49::1/64"),
	Routes: []tunnel.Route{
		{Destination: netip.MustParsePrefix("10.20.0.0/16"), Metric: 10, HasMetric: true},
		{Destination: netip.MustParsePrefix("fd55::/48"), Metric: 10, HasMetric: true},
	},
	DNS: tunnel.DNSConfig{Domain: "corp.example", SearchDomains: []string{"corp.example"}},
	Authenticate: func(ctx context.Context, req server.AuthRequest) (string, error) {
		// Application-owned credential verification. Return a stable opaque
		// account ID on success or an error on failure. Never retain req.Password:
		// the password slice is borrowed for this call only.
		return accounts.VerifyCredentials(ctx, req.Username, req.Password)
	},
	SessionPolicy: func(ctx context.Context, userID string) error {
		policyMu.RLock()
		blocked := disabled[userID]
		policyMu.RUnlock()
		if blocked {
			return errors.New("disabled")
		}
		return nil
	},
	OnSessionClosed: func(snapshot server.SessionSnapshot) {
		// Called synchronously and exactly once per activated session after
		// workers exit and with immutable final counters. Apply the same
		// caller-owned cumulative operation used for periodic snapshots below.
		// Callback delivery itself is not a durable persistence guarantee;
		// persistence, idempotency and retries remain caller-owned.
		store.ApplyCumulativeSnapshot(instanceID, snapshot)
	},
}
```

The library's secure default remains `CertificateOnly`; the example opts into
`CertificateAndPassword` explicitly while preserving certificate and CA
validation. `accounts.VerifyCredentials` is application-owned and is not
implemented by this SDK: it must verify the supplied credentials, return a
stable opaque account ID on success or an error on failure, and never retain
the borrowed `req.Password` slice.

Authenticated UDP outer source-endpoint migration (A10) is opt-in and disabled
by default. Enable it only on UDP servers that want established DATA_V2 AEAD
sessions to follow a client NAT/rebind source-port or source-address change:

```go
cfg.AllowUDPFloat = true // default false; NewTCP rejects true before ownership
```

This is authenticated OpenVPN-style floating for established UDP DATA_V2
sessions (IPv4, IPv6 and dual-stack source endpoints where the caller's UDP
socket supports them), not client-side server-endpoint migration. `NewTCP`
rejects `AllowUDPFloat: true` with `ErrConfig` before taking listener ownership.
Migration keeps the same session, local session ID, UserID, PeerID, inner
leases, keys, control/replay state, rekey lifecycle, accounting,
`ConnectedAt` and reservations; it changes only the existing `udpPeer`
destinations after a fresh authenticated current-generation packet. Pending or
retiring generations, replay/older unseen packet IDs, wrong or invalid
remotes, spoofed/invalid/oversized inner plaintext and endpoint collisions
(including same-user `DuplicateAllow` active, pending or closing peers) are
rejected; exact OpenVPN keepalive may authorize migration without RX/TX payload
accounting, while a valid assigned-source IP packet is forwarded once and
counted RX only after a successful tunnel write. Rejected candidates do not
refresh liveness or bill session counters. Candidate work is bounded by an
independent server-wide token bucket using the configured admission rate/burst,
a one-second candidate age limit, and at most one queued plus one in-flight
candidate per eligible session; there is no instantaneous cryptographic cutoff
claim. With the maximum 4096 sessions, worst-case retained candidate packet
bytes are bounded by two 16 KiB transport-limit packets per active session
(128 MiB excluding address, channel and allocator overhead); slots are not
preallocated packet buffers. Closing/canceled sessions stop accepting candidates, drain queued work
and account drops before the final snapshot/callback; current-generation traffic
may migrate during a pending rekey while a later rekey continues over the new
endpoint, and in-flight old-endpoint writes may finish. `Server.Stats()` exposes
`UDPFloatChecks`, `UDPFloatMigrations` and `UDPFloatDrops`.

Security limitation: DATA_V2 authenticates the packet/header, not the outer UDP
source address. A fresh valid unseen packet proves the cryptographic session,
not independent return-path reachability; there is no proprietary path
challenge and no general protection claim against on-path relays. A later
genuinely newer packet may legitimately migrate back to a previously used
endpoint. Host TUN, routes, NAT and firewall policy remain caller-owned.

`SessionSnapshot` values returned by `Server.Sessions()` are detached and
sorted by stable local session ID (`O(N log N)`). Session IDs are unique
during one server instance lifetime, not across different server instances;
identify persisted records by both the caller's server-instance identity and
the session ID. Session lifecycle states are pending, active and closing;
only activated sessions produce `OnSessionClosed`. Live counter fields are
independently sampled, while final snapshots freeze RX/TX and drop counters.
Cumulative counters must be aggregated per field with a caller-owned high-water
mark; ignore stale or out-of-order snapshots and never subtract an older value
from an unsigned counter. Apply the same caller-owned operation to periodic
snapshots and final session callbacks:

```go
for _, snapshot := range srv.Sessions() {
	store.ApplyCumulativeSnapshot(instanceID, snapshot)
}
```

`store.ApplyCumulativeSnapshot` is illustrative application code, not a
library API. It must identify sessions by server-instance identity and session
ID, calculate each counter delta against its previous high-water mark, ignore
stale or out-of-order values, and update aggregate traffic and the high-water
mark atomically in one caller-owned transaction or equivalent synchronized
operation. This prevents double counting during concurrent polling, final
callbacks and retries. Actual persistence, idempotency and retry/reconciliation
remain caller-owned.

`DisconnectSession(id)` and `DisconnectUser(userID)` only request
termination; they are not completion notifications. Completion is the final
`OnSessionClosed` callback (for an activated session) or lifecycle-record
removal from `Sessions()`. To disable an identity, mark it disabled in the
application-owned policy before calling `DisconnectUser`; the policy hook is
checked on initial admission and rekey, and any change between handshakes
requires a caller-driven disconnect. The library keeps no account blacklist,
database or persistent statistics history.

Callbacks may run concurrently for different sessions and execute outside
internal locks, but they are synchronous and must return promptly. Do not make
blocking or reentrant `Server.Close`/lifecycle calls, retain internal server
references, or treat callback invocation as a durable commit. Persistence,
idempotency, retries and quota/expiry decisions belong to the caller.
[Server configuration and API contract](server/doc.go)

The optional Linux Layer 3 TUN adapter lives in `integrations/tun` and
implements `tunnel.PacketConn` with fresh nonpersistent exclusive creation,
bounded packet buffers, context-cancelable nonblocking I/O and race-safe
close/rollback. It never configures host addresses, routes, DNS, forwarding,
NAT or firewall; those remain application-owned. A runnable certificate-only
embedding example is in [`examples/server`](examples/server/README.md), and
the application embedding/accounting/lifecycle contract is documented in
[`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md#embedding-the-native-openvpn-server-in-a-management-panel).

```sh
go run ./examples/server \
  -network udp -listen 127.0.0.1:1194 \
  -cert ./server.crt -key ./server.key -ca ./ca.crt \
  -gateway 10.49.0.1/24 -tun ovpn-test0 -mtu 1500
```

The `server` package remains experimental; A11/A12 adapter and qualification
evidence are scoped to the recorded tests and do not claim production capacity
or complete OpenVPN compatibility. Privileged real-TUN/real-adapter tests
require explicit `OPENVPN_TUN_TEST=1` or `OPENVPN_ADAPTER_TEST=1` inside a
disposable private network and mount namespace (opt-in is not isolation by
itself).

## Build checks

Use Go 1.26.11, the version pinned in `go.mod`. Use a supported C compiler
for the race detector. The interoperability suites use pinned OpenVPN
Community 2.6.22, 2.6.23 and 2.7.9 peers in isolated Linux test networks.
[Go downloads](https://go.dev/dl/) · [Compatibility matrix](docs/COMPATIBILITY_MATRIX.md) · [Interop test instructions](tests/interop/README.md)

```sh
gofmt -l .
go test ./...
go test -race ./...
go vet ./...
make fuzz-smoke
make audit
```

## Project documents

Start with docs/PROJECT_PLAN.md, then docs/REQUIREMENTS.md, docs/ARCHITECTURE.md, docs/SECURITY_MODEL.md, docs/INDEPENDENT_AUDIT_PLAN.md, docs/CLEAN_ROOM.md and docs/MILESTONES.md.

Launch materials and research are drafts pending release approval:
[technical announcement draft](docs/ANNOUNCEMENT.md),
[independent implementation research](docs/RESEARCH_GO_OPENVPN.md) and
[proposed repository metadata](docs/REPOSITORY_METADATA.md).

[Protocol feature ledger](docs/FEATURE_LEDGER.md) · [Stress and comparative resource evidence](docs/RESOURCE_EVIDENCE.md)
