# Engineering task register

Tasks are intentionally written before implementation. Mark an item complete only when its acceptance evidence exists. Link code changes and tests in the eventual issue/PR.

## M0 — Governance and specification

- [x] M0-001 Confirm project/repository name and module path. [Identity decision](adr/0006-m0-governance-and-scope.md)
- [x] M0-002 Select final license and approve patent policy. [MIT decision](adr/0005-license-selection.md)
- [x] M0-003 Decide whether formal legal clean-room separation is mandatory. [Owner decision](adr/0006-m0-governance-and-scope.md)
- [x] M0-004 Resolve contributor separation. An isolated appointment is inapplicable under the approved process. [Source separation](CLEAN_ROOM.md)
- [x] M0-005 Freeze the legacy reference separately. [Pinned public revision](PROVENANCE.md#frozen-legacy-reference)
- [x] M0-006 Approve OpenVPN server scope and client modes. [Scope decision](adr/0006-m0-governance-and-scope.md) · [Pinned compatibility matrix](COMPATIBILITY_MATRIX.md)
- [x] M0-007 Complete protocol packet and state specifications using public references. [Protocol baseline](PROTOCOL_BASELINE.md)
- [x] M0-008 Complete the threat model and security acceptance checklist. [Security model](SECURITY_MODEL.md)
- [x] M0-009 Establish the provenance ledger and dependency policy. [Provenance ledger](PROVENANCE.md)
- [x] M0-010 Review requirement-to-test traceability for every requirement. [Acceptance criteria](TEST_STRATEGY.md) · [Task mapping](#requirement-mapping)

## M1 — Foundation and API

- [x] M1-001 Verify Git initialization and protect main. Pull requests and the GitHub Actions check are required, including for administrators. [Branch protection](https://github.com/HamedSanaei/openvpn-go/settings/branches)
- [x] M1-002 Install and pin the Go toolchain and verify the module. [Go module](../go.mod)
- [x] M1-003 Define Config, Endpoint, ClientState and redacted typed errors. [API contract](ARCHITECTURE.md#m1-public-api)
- [x] M1-004 Define packet transport and ownership semantics. [Transport contract](../transport/transport.go)
- [x] M1-005 Define the packet tunnel and lifecycle semantics. [Tunnel contract](../tunnel/tunnel.go)
- [x] M1-006 Implement UDP packet transport. [UDP adapter](../transport/udp.go) · [Loopback tests](../transport/transport_test.go)
- [x] M1-007 Implement TCP length-prefixed packet transport. [TCP adapter](../transport/tcp.go) · [Framing tests](../transport/tcp_test.go)
- [x] M1-008 Bound transport frames and forwarding buffers. [Transport limits](../transport/transport.go) · [Forwarding](../client/run.go)
- [x] M1-009 Add an in-memory packet transport and manual test clock. [Test transport](../internal/testkit/packet.go) · [Manual clock](../internal/testkit/clock.go)
- [x] M1-010 Verify formatting, cgo-free build, test, race and vet gates. [CI workflow](../.github/workflows/ci.yml)

## M2 — Wire and control plane

- [x] M2-001 Specify and decode opcode/key IDs. [Wire codec](../internal/wire/control.go)
- [x] M2-002 Bound control header, ACK and payload parsing. [Wire tests](../internal/wire/control_test.go)
- [x] M2-003 Scope session IDs and reliable counters to the control session. [Protocol baseline](PROTOCOL_BASELINE.md) · [Reliable channel](../internal/control/reliable.go)
- [x] M2-004 Encode and decode control packets. [Wire codec](../internal/wire/control.go)
- [x] M2-005 Parse, aggregate and validate ACKs. [Reliability tests](../internal/control/reliable_test.go)
- [x] M2-006 Implement bounded UDP retransmission and timers. [Reliable channel](../internal/control/reliable.go)
- [x] M2-007 Enforce the protected outer replay window. [Replay window](../internal/control/replay.go)
- [x] M2-008 Sequence reset, TLS, key method 2 and authenticated push. [Client stages](ARCHITECTURE.md#m2-control-session)
- [x] M2-009 Carry TLS over the reliable packet transport. [Control stream](../internal/control/stream.go)
- [x] M2-010 Verify trust chains, certificate validity and the configured server name. [TLS tests](../internal/tlscontrol/handshake_test.go)
- [x] M2-011 Load and use the client certificate/key pair. [TLS configuration](../internal/tlscontrol/config.go)
- [x] M2-012 Exchange optional credentials inside verified TLS and return redacted errors. [Key method 2](../internal/tlscontrol/keymethod.go) · [Client API](../client/control.go)
- [x] M2-013 Implement directional tls-auth with an approved HMAC digest. [Control protection](../internal/control/protection.go)
- [x] M2-014 Implement tls-crypt and verify authentication before accepting clear payloads. [Control protection](../internal/control/protection.go)
- [x] M2-015 Parse tls-crypt-v2 client keys and handle wrapped-key continuation. Preserve server-owned metadata as opaque bytes. [v2 tests](../internal/control/reliable_test.go)
- [x] M2-016 Exercise against the pinned peer under loss, reordering and authentication failures. [Interop tests](../tests/interop/control_test.go)

## M3 — Data plane and crypto

- [x] M3-001 Derive data keys with verified TLS key material export and the directional OpenVPN layout. [Exporter](../internal/crypt/data.go)
- [x] M3-002 Generate independent TLS 1.2 and 1.3 exporter and packet vectors. [Generator](../internal/data/testdata/generate_vectors.py) · [Vector tests](../internal/data/channel_test.go)
- [x] M3-003 Enforce the supported AEAD cipher offer and authenticated negotiation. [Allow-list](../internal/crypt/data.go) · [Negotiation](../internal/tlscontrol/push.go)
- [x] M3-004 Implement AES-128-GCM and AES-256-GCM DATA_V2 packets. [Data channel](../internal/data/channel.go)
- [x] M3-005 Implement ChaCha20-Poly1305 using the pinned Go module. [Dependency record](PROVENANCE.md)
- [x] M3-006 Enforce packet IDs, nonce limits and per-generation replay protection. [Replay window](../internal/data/replay.go)
- [x] M3-007 Select negotiated generations by key ID and wrap from 7 to 1. [Generation logic](../internal/data/channel.go)
- [x] M3-008 Rekey from either endpoint and bound previous-key overlap and TCP transmit handoff. [Session lifecycle](../internal/session/rekey.go)
- [x] M3-009 Cover tampering, truncation, replay, key limits and rollover. [Data tests](../internal/data/channel_test.go)
- [x] M3-010 Pass bidirectional traffic and rekey tests against OpenVPN 2.6.23. [Interop evidence](COMPATIBILITY_MATRIX.md#evidence-records)
- [x] [B15](https://github.com/HamedSanaei/openvpn-go/issues/256) Support client session and inactivity deadlines across soft resets. [Policy](CONNECTION_POLICIES.md#session-expiry)
- [x] [#255](https://github.com/HamedSanaei/openvpn-go/issues/255) Add optional per-generation byte and packet rekey thresholds to both roles and client profiles under FR-013. [Admission, cancellation and rollover](../server/rekey_usage_test.go) · [Thresholds and allocation benchmark](../internal/data/rekey_threshold_test.go) · [Reference-peer continuity](FEATURE_LEDGER.md)

## M4 — Profile parser

- [x] M4-001 Define supported directive registry and precedence rules. [Profile contract](PROFILE.md)
- [x] M4-002 Parse client mode, proto, port and remote directives. [Directive tests](../profile/parse_test.go)
- [x] M4-003 Parse connection blocks and inherited defaults. [Precedence tests](../profile/parse_test.go)
- [x] M4-004 Parse remote-random and per-remote transport options. [Candidate ordering test](../client/shuffle_test.go)
- [x] M4-005 Parse inline CA/cert/key and external file references safely. [Material resolver](../profile/material.go)
- [x] M4-006 Parse auth-user-pass and key-direction. [Material and protection tests](../profile/parse_test.go)
- [x] M4-007 Parse tls-auth, tls-crypt and tls-crypt-v2. [Interop profiles](../tests/interop/profile_test.go)
- [x] M4-008 Parse data-ciphers and TLS verification options. [TLS identity tests](../internal/tlscontrol/identity_test.go)
- [x] M4-009 Reject unsupported security-sensitive directives and warn about explicitly allowed benign directives. [Diagnostic tests](../profile/parse_test.go)
- [x] M4-010 Add parser fuzzing and fixture coverage. [Fuzz instructions](../tests/fuzz/README.md) · [Interop evidence](COMPATIBILITY_MATRIX.md#evidence-records)

## M5 — Failover and lifecycle

- [x] M5-001 Implement deterministic endpoint ordering. [Order and retry budget tests](../client/retry_test.go)
- [x] M5-002 Exercise initial remote-random ordering across fallback attempts. [Shuffled failover test](../client/shuffle_test.go)
- [x] M5-003 Preserve per-endpoint SNI and verification settings. [TLS failover tests](../tests/interop/failover_test.go)
- [x] M5-004 Classify transport failure, peer restart and terminal security failures. [Retry tests](../client/retry_test.go)
- [x] M5-005 Implement bounded connect and handshake timeouts. [Deadline tests](../client/client_test.go)
- [x] M5-006 Implement exponential backoff with jitter. [Backoff tests](../internal/failover/retry_test.go)
- [x] M5-007 Implement reconnect and active endpoint reporting. [Live reconnect test](../tests/interop/failover_test.go)
- [x] M5-008 Implement custom dialer and proxy transport adapter contract. [Proxy adapter tests](../transport/proxy_test.go)
- [x] M5-009 Join forwarding and retry workers on shutdown. [Shutdown and cancellation tests](../client/retry_test.go)
- [x] M5-010 Add structured redacted events and stats. [Observability](LIFECYCLE.md#events-and-statistics)
- [x] [M5-011](https://github.com/HamedSanaei/openvpn-go/issues/254) Wait for tunnel readiness and restart a managed lease safely under cancellation, retry and concurrent shutdown. [Contract](INTEGRATIONS.md#session-leases-and-reports) · [Tests](../integrations/sessions/lifecycle_test.go)

## M6 — Hardening and release evidence

- [x] M6-001 Run Linux amd64/arm64 test matrix. [Platform evidence](HARDENING.md)
- [x] M6-002 Add Windows/macOS compile and test jobs. [CI jobs](../.github/workflows/ci.yml)
- [x] M6-003 Add fuzz targets for profile, framing and packet decoders. [Fuzz runner](../tests/fuzz/run.sh)
- [x] M6-004 Run sustained fuzz campaigns and triage findings. [Campaign results](HARDENING.md#fuzz-and-shutdown-coverage)
- [x] M6-005 Run race detector and goroutine leak checks. [Shutdown coverage](HARDENING.md#fuzz-and-shutdown-coverage)
- [x] M6-006 Add benchmarks for throughput, allocations and reconnect. [Performance budgets](HARDENING.md#performance-budgets)
- [x] M6-007 Add dependency vulnerability and license scans. [Dependency audit](HARDENING.md#supply-chain-and-review)
- [x] M6-008 Generate SPDX SBOM. [SPDX inventory](sbom.spdx.json)
- [ ] M6-009 Complete optional independent third-party security audit (distinct from automated CI/release verification; no external audit is claimed). [Review scope and status](HARDENING.md#supply-chain-and-review)
- [x] M6-010 Record compatibility results and known limitations. [Compatibility matrix](COMPATIBILITY_MATRIX.md)

## M7 — 3x-ui/Xray integration and beta

- [x] M7-001 Identify the pinned 3x-ui/Xray outbound extension point. [Integration decision](adr/0007-xray-linux-egress.md)
- [x] M7-002 Define ownership, address validation and lifecycle mapping. [Integration decision](adr/0007-xray-linux-egress.md)
- [x] M7-003 Implement the isolated adapter. [Adapter source](../integrations/xray/adapter.go)
- [x] M7-004 Test TCP and UDP forwarding, server restart and shutdown end to end. [Xray interoperability](../tests/interop/xray_test.go)
- [x] M7-005 Supply the outbound example and deployment instructions. [Integration guide](../integrations/xray/README.md)
- [x] M7-006 Automated SBOM, license audit and SLSA provenance verification enforced in release workflow (former manual `#3` sign-off gate closed as not planned under `#304`; no third-party legal/security audit is claimed). [Release policy](RELEASE.md)
- [x] M7-007 Historical `v0.1.0-beta`..`v0.2.0` releases published; generalized automated release workflow with exact tag-to-commit verification and explicit maintainer `workflow_dispatch` publication implemented. [Changelog](../CHANGELOG.md) · [Workflow](../.github/workflows/release.yml)
- [x] M7-008 Document upgrade and compatibility policy. [Release policy](RELEASE.md#upgrades-and-scope)

## Client and server SDK

- [x] [B09](https://github.com/HamedSanaei/openvpn-go/issues/250) Share TCP MSS clamping across adapters, support explicit profile limits and verify both directions with an isolated OpenVPN peer. [Policy](CONNECTION_POLICIES.md#inner-packet-size-and-mss) · [Interop test](../tests/interop/mss_test.go)

- [x] [A01](https://github.com/HamedSanaei/openvpn-go/issues/230) Define the server contract, inventory role-specific logic and enforce build dependencies. Verify both directions of shared data keys. [Decision and evidence](adr/0011-server-boundaries.md)
- [x] [A02](https://github.com/HamedSanaei/openvpn-go/issues/231) Implement the single-session TCP and UDP experimental server slice in [ADR 0011](adr/0011-server-boundaries.md). Official Community 2.6.23 and 2.7.9 clients passed all 12 matrix combinations per version; Go-client and negative lifecycle/data tests are included. [Server tests](../server/basic_test.go) · [Interop harness](../tests/interop/server_test.go)
- [x] [A03](https://github.com/HamedSanaei/openvpn-go/issues/232) Add opt-in inbound authentication modes, caller-owned callback, pins/CRL/purpose policy, immutable leaf-derived or caller-mapped identity, duplicate-identity policy and rekey identity continuity without schema changes. [Auth tests](../server/auth_test.go) · [Multi-client tests](../server/multiclient_test.go) · [Interop harness](../tests/interop/server_test.go)
- [x] [A04](https://github.com/HamedSanaei/openvpn-go/issues/233) Implement bounded in-memory IPv4/IPv6 address pools, subnet/net30/p2p topologies, configurable gateways, dual-stack forwarding and exhaustion/rollback handling. [Pool tests](../server/pool_test.go) · [Interop harness](../tests/interop/server_test.go)
- [x] [A05](https://github.com/HamedSanaei/openvpn-go/issues/234) Bound server pre-authentication work with finite pending/session/rate budgets, outer control protection (`tls-auth`, `tls-crypt`, `tls-crypt-v2`) and stateless UDP HMAC cookies (`CookieAuto`/`CookieForced`). [Protection tests](../internal/control/server_protection_test.go) · [Admission tests](../server/admission_test.go) · [Interop harness](../tests/interop/server_test.go)
- [x] [A06](https://github.com/HamedSanaei/openvpn-go/issues/235) Implement multi-client session lifecycle with stable internal/peer IDs, independent per-session queues, keepalive and soft-reset rekey (including key-ID rollover), stale session cleanup and transient listener error handling. [Multi-client tests](../server/multiclient_test.go) · [Interop harness](../tests/interop/server_test.go)
- [x] [C01](https://github.com/HamedSanaei/openvpn-go/issues/258) Compare bounded batching with single-packet delivery under equal authenticated workloads. Record the [decision to retain the current API](PERFORMANCE_BENCHMARKS.md#tunnel-delivery-c01).
- [x] [B06](https://github.com/HamedSanaei/openvpn-go/issues/247) Support opt-in authenticated client route and DNS updates under the [wire draft §8.4](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#section-8.4). Verify adapter rollback, stale generation isolation and rekey ordering. [Policy](TUNNEL.md#live-route-and-dns-updates) · [Constructed TLS peer](../tests/interop/push_update_test.go)
- [x] [C09](https://github.com/HamedSanaei/openvpn-go/issues/266) Record [legacy exclusions and future request criteria](FEATURE_LEDGER.md#legacy-feature-exclusions-c09). Audit rejection coverage and extend [profile](../profile/compat_policy_test.go) and [client](../client/control_test.go) tests.
- [x] [B07](https://github.com/HamedSanaei/openvpn-go/issues/248) Apply ordered client pull filters and route/DNS suppression across authenticated replies. Check profile inspection, precedence, mandatory options and Community server pushes. [Policy](TUNNEL.md#ordered-pull-filters) · [Peer tests](../tests/interop/pull_filter_test.go)
- [x] [B08](https://github.com/HamedSanaei/openvpn-go/issues/249) Retain dual-stack assignments, exclusions, redirects and DNS leak prevention requests in the authenticated tunnel snapshot. Check bounded push parsing and adapter rejection before forwarding. [Adapter contract](TUNNEL.md#routing-and-dns-policy) · [Peer tests](../tests/interop/tunnel_metadata_test.go)
- [x] [B12](https://github.com/HamedSanaei/openvpn-go/issues/253) Bound the client and server UDP data replay policy. Verify authenticated per-key decisions, control isolation and resource use across concurrent sessions. [Replay tests](../internal/data/replay_test.go) · [UDP loopback](../server/replay_test.go) · [Benchmarks](PERFORMANCE_BENCHMARKS.md#data-replay-windows)
- [x] [C05](https://github.com/HamedSanaei/openvpn-go/issues/262) Map [pinned peer tests and independent negative fixtures](../tests/interop/README.md#c05-negotiation-and-framing-matrix) and verify certificate validity even for matching pins.
- [x] [B16](https://github.com/HamedSanaei/openvpn-go/issues/257) Add explicit client KU/EKU, certificate and TLS negotiation restrictions. Check unsupported controls, FIPS, default trust and certificate rejection before credentials. [Supported policy](PROFILE.md#tls-restrictions) · [Peer tests](../tests/interop/tls_policy_test.go)

- [x] [#251](https://github.com/HamedSanaei/openvpn-go/issues/251) Support explicitly configured, bounded UDP fragmentation independently of provider, identity and uncompressed framing. [Reordering, expiry, overflow, replay and key change tests](../internal/session/framing_test.go)
- [x] [#252](https://github.com/HamedSanaei/openvpn-go/issues/252) Allow explicit uncompressed stub framing and reject compressed records. [Real-peer traffic with and without fragmentation](COMPATIBILITY_MATRIX.md#client-fragmentation-and-uncompressed-framing)

## Requirement mapping

The IDs below refer to the [requirements](REQUIREMENTS.md) and their
[acceptance criteria](TEST_STRATEGY.md). Use the listed requirements when
recording test evidence for a task.

| Tasks | Requirement IDs |
|---|---|
| A01 | NFR-001, NFR-002, NFR-004, NFR-015, FR-011–FR-013, SEC-004 |
| #251–#252 | FR-011–FR-014, FR-016, FR-023, SEC-004–SEC-006, NFR-012 |
| B09 | FR-014, FR-016, FR-020a, FR-023 |
| C01 | FR-020, NFR-001, NFR-005, SEC-005, SEC-008, SEC-010 |
| B06 | FR-013, FR-017, FR-020, FR-023, FR-025, SEC-002, SEC-003, SEC-005, SEC-006 |
| C09 | FR-006, FR-011, FR-023, SEC-001, SEC-006 |
| B07 | FR-011, FR-013, FR-014, FR-023, SEC-002, SEC-003, SEC-005, SEC-006 |
| B08 | FR-020, FR-023, FR-024, SEC-002, SEC-003, SEC-005, NFR-004 |
| B15 | FR-013, FR-017, FR-023, NFR-012 |
| B12 | FR-010, FR-012, FR-013, SEC-004, NFR-012 |
| C05 | FR-006, FR-011, FR-013, FR-014, FR-017, FR-023, FR-024, FR-025, SEC-001, SEC-006 |
| B16 | FR-005, FR-006, FR-014, FR-023, SEC-001, SEC-002, SEC-007, SEC-009 |
| M1-001–M1-002, M1-010 | NFR-002, NFR-009 |
| M1-003–M1-005 | FR-017, FR-019, FR-020, NFR-001, NFR-004 |
| M1-006–M1-009 | FR-002, FR-003, FR-017, SEC-003, SEC-005, SEC-010 |
| M2-001–M2-003 | FR-004, FR-010, SEC-003 |
| M2-004–M2-007 | FR-005, FR-010, SEC-004, SEC-005 |
| M2-008–M2-012 | FR-001, FR-005–FR-008, SEC-001, SEC-002 |
| M2-013–M2-016 | FR-005, FR-006, FR-009, FR-010, SEC-001, SEC-004 |
| M3-001–M3-005 | FR-011, FR-013, SEC-006–SEC-008 |
| M3-006–M3-010 | FR-011–FR-013, FR-020, SEC-004, SEC-008, NFR-006 |
| M4-001–M4-004 | FR-014, FR-015, FR-023, NFR-007 |
| M4-005–M4-010 | FR-006, FR-008, FR-009, FR-014, FR-023, SEC-001, SEC-003, SEC-005, SEC-006 |
| M5-001–M5-004 | FR-015, FR-016, FR-018, SEC-009 |
| M5-005–M5-010 | FR-017–FR-021, SEC-002, SEC-005, SEC-010, NFR-006 |
| M5-011 | FR-017, FR-018, FR-020, SEC-002, SEC-010, NFR-001, NFR-006 |
| M6-001–M6-006 | SEC-003, SEC-005, SEC-010, NFR-002, NFR-003, NFR-005, NFR-006, NFR-009 |
| M6-007–M6-010 | SEC-007, NFR-008–NFR-010 |
| M7-001–M7-005 | FR-019, FR-020, FR-022, SEC-009, SEC-010, NFR-001, NFR-004 |
| M7-006–M7-008 | NFR-008–NFR-010 |
