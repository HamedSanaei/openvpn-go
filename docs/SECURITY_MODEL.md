# Security model and acceptance gates

This model covers the M0 client scope and documents additional boundaries
for the experimental native server. Automated CI, hardening and
release-integrity checks (including exact tag-to-commit verification,
reproducible builds, `SHA256SUMS`, SPDX SBOM and SLSA provenance) remain
mandatory in the release workflow ([Release policy](RELEASE.md)). The former
issue `#3` manual two-reviewer GitHub Environment approval gate was removed
under `#304` and is no longer required to publish a release. No independent
third-party security audit has been completed; any future external security
audit is a separate optional engineering activity guided by the
[audit plan](INDEPENDENT_AUDIT_PLAN.md) that must explicitly record the
roles, adapters and exact commit reviewed.
[Scope decision](adr/0006-m0-governance-and-scope.md) · [Acceptance criteria](TEST_STRATEGY.md)

## Assets and assumptions

Protect VPN credentials, auth tokens, client keys, trust anchors, session
secrets, tunnel plaintext, local profile references and traffic metadata.
Preserve authenticated packet delivery, service availability and ownership
of sockets, tunnel handles, timers and goroutines.

Assume an attacker can modify, drop, delay and inject transport bytes,
control DNS responses, supply crafted profiles, and impersonate a server
using an unrelated certificate. Treat an authenticated server's pushes as
untrusted configuration. The embedding application is responsible for
selecting trusted roots, provisioning credentials and protecting its own
process, packet interface, OS routing and DNS settings. Host compromise,
traffic analysis and denial of all network access are outside the core's
guarantees.

## Threats, boundaries and controls

| Threat | Boundary | Required mitigation | Evidence |
|---|---|---|---|
| Rogue server, DNS redirection or wrong-endpoint failover | Resolver, dialer, TLS peer | Verify the chain, validity, server purpose and configured identity before sending secrets. Clone per-endpoint TLS settings and preserve identity across retries. | SEC-001, SEC-009, FR-006, FR-016 |
| Forged resets, ACKs or control records | Transport and TLS stream | Enforce generation/session binding, packet and sequence constraints, protection mode and ACK membership. Accept credentials and pushes only through verified TLS. | FR-004, FR-005, FR-009, FR-010 |
| Forged data, nonce reuse, replays or rekey races | Data-plane key state | Require negotiated AEAD, directional keys, verified tags, bounded receive windows and single replay commit. Stop using a key before limits and serialize generation changes. | FR-011–FR-013, SEC-004 |
| Malicious profiles, files or server pushes | Parser, caller-authorized filesystem and session configuration | Bound lengths and nesting. Read through an explicitly authorized root/resolver. Reject executable directives, unsafe paths, ambiguous protection and security downgrades. | FR-014, FR-023, SEC-003, SEC-005, SEC-006 |
| Floods, blocked I/O or retry storms | Transport, tunnel and scheduler | Bound storage and deadlines. Use cancellable backoff, bounded per-attempt work and explicit resource ownership. | FR-017–FR-020, SEC-005, SEC-010 |
| Sensitive diagnostics and retained credentials | Public API, logs, failures and fixtures | Report typed codes and allow-listed fields. Scope tokens and key material to the session or generation that owns them. | SEC-002, SEC-008 |
| Vulnerable or unlicensed code or generated inputs | Dependencies, tooling and fixtures | Review pinned dependencies, provenance and release inventory. Use maintained crypto implementations. | SEC-007, NFR-008, NFR-009 |

## Identity, profile and failure policy

- Require an explicitly provisioned CA pool or an explicit caller choice of
  system roots. Verify the chain, time and server authentication usage.
  Where the profile requests OpenVPN KU/EKU checks, also enforce those
  constraints on the verified leaf. The DNS name or IP address from the
  configured remote is the default SAN identity. An explicit override
  replaces the expected DNS/IP identity for that endpoint. SNI, where
  applicable, describes the configured server and never follows an untrusted
  resolved address.
- An explicit `verify-x509-name` policy makes the configured exact
  certificate name or subject an authorized identity with full chain and
  server-purpose checks. An explicit `name-prefix` match is an additional
  check alongside the exact DNS/IP identity. Reject empty, ambiguous or
  unrepresentable identity policy. Treat certificate, required control
  protection and negotiated security failures as terminal. Peer
  authentication failure is terminal by default; only explicit
  `RetryPolicy.AuthRetry` (`interact`/`nointeract`) permits bounded retries
  under the configured limits. Never retry TLS/certificate/crypto-policy or
  malformed negotiation failures, and never retry with weaker options or
  unrelated endpoint secrets.
- Untrusted profiles can supply inline material only when the embedding
  application accepts the profile as a credential and trust configuration.
  Disable referenced file access unless the caller supplies an authorized
  root or resolver. Accept relative references confined to that root.
  Reject traversal, root escapes including symlinks, absolute/device/UNC
  paths, and non-regular files. Validate and read through the same
  confined handle. If the caller owns resolution, document the same
  confinement and byte-budget contract. [Go filesystem root API](https://pkg.go.dev/os#Root)
- A connected proxy or custom transport can delay or alter packets and must
  honor the cancellation and packet ownership contract. TLS and AEAD
  validation remain in the core. Pushed route/DNS settings, when supported,
  are validated metadata for the embedding application. The core does not
  execute profile or server commands or mutate host settings.
- [Ordered pull filters](TUNNEL.md#ordered-pull-filters) apply to server
  options inside verified TLS. They cannot override a class rejection,
  `route-nopull`, byte limits or mandatory protocol and security checks.
  Prefixes are literal text. Applications requiring an address allow-list
  must check the canonical tunnel snapshot before forwarding packets.
- [Live route and DNS updates](TUNNEL.md#live-route-and-dns-updates)
  require explicit client opt-in and the active authenticated TLS reader.
  Apply the same policy to removals and replacements. Treat each snapshot
  as a new adapter generation and keep the host leak policy active across
  rollback. Updates cannot change keys, identity, framing or packet limits.
- Under route `PushAccept`, one `redirect-gateway` or `redirect-private` request may be empty or
  contain one occurrence of each supported flag. The recognized flags are
  `local`, `autolocal`, `def1`, `bypass-dhcp`, `bypass-dns`,
  `block-local`, `ipv6` and `!ipv4`. This parser treats `local` and
  `autolocal` as mutually exclusive and requires `ipv6` with `!ipv4`.
  The snapshot retains these flags without creating a route. A simultaneous
  `bypass-dns` and `block-outside-dns` fails negotiation. Adapters must
  authorize pre-VPN gateway exclusions and enforce required DNS protections
  before acknowledging setup. [Adapter contract](TUNNEL.md#routing-and-dns-policy) · [Community 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [Community 2.7 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/)
- Retry transport timeouts and I/O loss with bounded per-attempt resources.
  Treat a UDP packet rejected before authentication as an input drop.
  Authentication failure from a verified peer is terminal by default and
  becomes retryable only under explicit `AuthRetry` policy with finite auth
  and challenge budgets; challenges are single-use, peer-scoped and bounded
  (4 prompts, 1000-byte text, 256-byte state). The same cancellation path
  stops retry timers, in-flight transport operations, control loops and owned
  resources. Token or password-provider operations must honor the attempt
  context.

## Experimental native server

Treat every inbound endpoint as untrusted. Bound pending handshakes,
admission rate, active sessions, per-session queues and address leases.
Stateless UDP cookies limit pre-verification work. They cannot authenticate
an account. A blocked shared tunnel or caller callback can stall other
sessions or shutdown. Require cancelable I/O and prompt callbacks.

- Default to `CertificateOnly` and explicit client roots. Password modes
  require caller verification. Never retain or log `AuthRequest.Password`.
  Preserve the authenticated account across rekeys. For revocation, change
  caller policy before requesting disconnect. Replace the instance to pick
  up a new CRL snapshot.
- Check authenticated inner packet sources against assigned addresses.
  Route by current destination ownership. After lease reuse, the host must
  manage stale routes, NAT and connection tracking because a newly supplied
  IP packet carries no prior session identity.
- Leave `AllowUDPFloat` disabled unless endpoint changes are required.
  A fresh authenticated packet can authorize an outer address change.
  It does not prove return-path reachability or protect against every relay.
  See the [server contract](../server/doc.go) for freshness and resource limits.
- Treat final callbacks as one delivery attempt per activated session.
  The embedding service owns [durable accounting and reconciliation](INTEGRATIONS.md#accounting-integration).
  Verify these boundaries and [server limits](COMPATIBILITY_MATRIX.md#experimental-native-server-slices-a02a12)
  independently before using the server in a production deployment.

## Standalone CLI and Windows Wintun adapter boundaries

- `cmd/openvpn-go` validates CLI flags, `.ovpn` profiles and strict
  `server.json` schemas (unknown fields rejected) before opening any socket,
  TUN device or host network resource. Secrets are never accepted via CLI
  arguments and never emitted in diagnostics or JSON reports.
- Standalone server mode enforces `certificate_only` authentication and
  explicitly refuses fake or embedded password databases.
- On Windows, `integrations/tun` never loads `wintun.dll` from the current
  working directory or `PATH`, rejects UNC paths and reparse points, and
  enforces exact pinned SHA-256 plus `WinVerifyTrust` Authenticode validation
  before calling `LoadLibraryEx`. Installers enforce fail-closed HTTPS,
  `SHA256SUMS` checks, optional SLSA attestation verification, safe extraction
  against path traversal and symlinks, and atomic rollback without altering
  firewalls or global PowerShell execution policy.

## Bounds and cryptographic policy

Use standard Go TLS, X.509, randomness, AES, HMAC and AEAD primitives.
Introduce ChaCha20-Poly1305 only through a reviewed maintained Go module
if required by the chosen toolchain. Use TLS 1.2 and 1.3 under Go's secure
cipher defaults. A [client TLS policy](PROFILE.md#tls-restrictions) may
limit TLS 1.2 to ECDHE AEAD suites, select one exchange group, require
specific leaf usages or restrict certificate signatures and public keys.
Revocation and certificate restrictions must pass on the same verified
server path. TLS 1.3 suite selection remains with Go. Control wrappers and
AEAD tag/nonce formatting follow the
[protocol baseline](PROTOCOL_BASELINE.md). Disable compression, non-AEAD
data ciphers, replays without verification, SHA-1 certificate signatures
and automatic fallback to legacy key derivation. HMAC-SHA1 for an explicitly
selected or documented default tls-auth digest is distinct from signature
verification and cipher negotiation.

The following limits are initial client policy. Verify them against the
pinned peer before shipping. The encoded wire length and implementation
allocation cap are both enforced independently.

| Resource | Initial bound or rule |
|---|---|
| Transport frame | 16 KiB default receive cap, maximum configurable cap 65,535 bytes, subject to transport limits |
| Profile and references | 1 MiB each for the profile and aggregate referenced material, 64 KiB per line, 64 effective remotes, one connection-block level plus one inline material block |
| Reliable control | 12 retained transmit and 12 receive messages per generation, eight ACK IDs per packet, six UDP retransmissions per message, 16-second retransmit interval cap, and an overall deadline |
| TLS and pushed options | 10-second dial and 60-second control negotiation defaults with explicit finite ceilings on configurable values, 4 KiB per key-method string, 16 KiB aggregate push options and at most 16 push parts; authentication challenges bounded to 1000-byte text/state 256 bytes, single-use/peer-scoped, at most 4 prompts and 4 auth retries per sequence |
| Replay | Per-direction and per-generation data state. UDP defaults to 64 packet IDs and 15 seconds. Both limits may be tightened. TCP accepts strictly increasing data IDs. Protected outer control uses separate bounded counter/timestamp tracking scoped to the session. |
| Session generations | One active, at most one retiring and at most one pending. A replacement overlap never exceeds either generation's applicable hard key lifetime. |
| Early rekey ciphertext | At most 16 frames and 64 KiB per pending lane. The one-second residence deadline is checked before authentication. Valid frames still pass the new generation's replay and AEAD checks. |
| AEAD use | Schedule a rekey with headroom before the earlier of the cipher's usage limit and the packet counter limit. For AES-GCM, use an initial per-direction hard ceiling of 2^24 sent packets per key, or a lower documented cipher-specific limit. |
| Data queues and endpoints | Bounded queues, per-attempt timeouts and capped exponential backoff with jitter. Direct API callers can opt into unlimited retry. Imported profiles default to unlimited retry. Cancellation and terminal failures end either sequence. |

`client.Config.ReplayPolicy` and `server.Config.ReplayPolicy` set local UDP
receive limits. For example, `client.ReplayPolicy{Packets: 8, MaxAge: 2 * time.Second}`
allows an unseen ID at most seven positions behind the highest authenticated
ID, up to and including two seconds after the first higher ID arrived. Later
packets never extend a gap's deadline. Use `server.ReplayPolicy` the same way.
Both constructors validate the policy even on TCP. TCP always requires
strictly increasing IDs and permits gaps.

`Packets` accepts 1 through 64 and `MaxAge` accepts 1 through 15 whole seconds.
The [2.6](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/)
and [2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/)
manuals specify the `--replay-window` defaults and acceptance boundaries
without giving zero a special meaning. In this Go API each zero field selects
its default independently. A one-packet window rejects all reordering.
No policy accepts duplicates, data ID zero or counter wrap. Smaller windows
may drop valid late traffic. Larger windows would require measured reordering
and a new [memory assessment](PERFORMANCE_BENCHMARKS.md#data-replay-windows).
No setting is negotiated, imported from a profile or taken from a push.

Each active or retiring key owns its own receive history. Only authenticated
data commits a decision. The protected control counter and timestamp belong
to the link across soft resets and are separate from reliable message IDs.
Changing that window could discard legitimate retransmissions independently
of data reordering. It retains its fixed 64 counters and 15 seconds.
[Control replay rules](PROTOCOL_BASELINE.md) · [Wire draft §6](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#section-6)

Both client and server accept optional `RekeyBytes` and `RekeyPackets`
thresholds per session and key generation. These combine the two directions
and count sealed packets and successfully opened packets once each, including
keepalives and individual fragments. Bytes measure the AEAD plaintext.
Missing packet IDs, failed authentication and replay drops add nothing.
Promotion starts fresh counters even when a key ID repeats. Late packets
stay charged to their retiring generation. A threshold requests the existing
soft reset and leaves forwarding available during admission and exchange.
Zero disables only the corresponding request. A large setting cannot delay
the mandatory reserves or increase either hard limit.

The client's rate-based rekey samples the two directions every 250 ms.
The send reserve covers the handshake and admission deadline plus
500 ms of scheduling margin. The receive reserve adds a 65-second
allowance for peers that delay activation of their transmit key.
An authenticated packet on the new key restores the usual 30-second
maximum remaining overlap. The old key retains its original hard packet
limit. Timer-driven TCP exchanges with exporter keys can continue
transmitting with the preceding key for at most four seconds, using its
existing nonce counter and hard limit. It becomes receive-only as soon
as the new key authenticates a packet, the transmit grace expires, or the
previous send budget is consumed. Peer-initiated and usage-triggered
exchanges install the replacement transmit key immediately.
[OpenVPN wire draft §7.2.4](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#section-7.2.4)

Both reserves are capped at one quarter of the key limit and retain a
1,024-packet minimum. With AES-GCM and a four-second exchange budget, the
receive reserve can cover roughly 60,000 packets per second throughout
the full activation allowance. Faster bursts and slower handoffs can
reach the hard limit. Transmission stops with `CodeKeyExhausted` at its
limit. If the retiring receive key reaches its limit and the peer remains
silent until the liveness deadline, the same code identifies the cause.
Rekey reports include the time spent awaiting admission and the exchange
duration.

An invalid MAC or AEAD tag never moves an acceptance window, updates
liveness, releases plaintext or generates an ACK. Use constant-time
verification. A counter cannot roll over under the same data key. Clear
owned mutable secret buffers where practical, then discard references on
failure, rekey retirement and Close. Go, the TLS stack and the caller
may retain other copies. This process provides best-effort cleanup without
a memory-forensics guarantee.

Use only documented diagnostic fields, such as error code, session stage,
configured endpoint index and bounded aggregate counters. Never include
control messages, raw profile lines, credentials, keys, tokens, crypto
buffers, or tunneled payloads in events and errors. Generated artifacts
and test captures follow the same redaction requirements.
[Provenance and fixture policy](PROVENANCE.md)

## Implementation and release checklist

- [ ] **M2** Demonstrate negative chain, name, expiry, EKU and missing certificate cases, with zero credentials emitted before TLS verification. Verify wrong-key, malformed ACK, replay, loss/reorder and forbidden v2 resend cases. Evidence in FR-005–FR-010 and SEC-001–SEC-004.
- [x] **M3** Independent exporter and packet vectors pass. Replay tests reject forged high IDs. Generation tests verify bounded overlap, expiry and rollover with fresh keys. [Data tests](../internal/data/channel_test.go) · [Live rekey evidence](COMPATIBILITY_MATRIX.md#evidence-records)
- [x] **M4** Tests verify malformed profile diagnostics, unsafe file rejection, limit boundaries, and rejection of compression, insecure verification and unapproved ciphers. [Profile parser tests](../profile/parse_test.go) · [TLS identity tests](../internal/tlscontrol/identity_test.go) · [M4 evidence](MILESTONES.md#m4--profile-parser-and-configuration)
- [x] **M5** Mixed-endpoint tests verify SNI, identity and token isolation. Retry tests cover terminal security failures, cancellation, bounded redacted events and joining workers on shutdown. [Interop tests](../tests/interop/failover_test.go) · [Lifecycle tests](../client/retry_test.go)
- [x] **M6 (automated checks)** Fuzz, race, dependency, license and SBOM checks pass. [Hardening evidence](HARDENING.md)
- [ ] **M6 (optional external audit)** Independent third-party security audit has not been performed; this is an optional future engineering activity and is not required by the automated release workflow. [Audit plan](INDEPENDENT_AUDIT_PLAN.md)
- [x] **M7** The stock Xray integration exercises TCP and UDP through OpenVPN, reconnect, bounded shutdown and interface-bind failure. [Boundary](adr/0007-xray-linux-egress.md) · [Interop test](../tests/interop/xray_test.go)
