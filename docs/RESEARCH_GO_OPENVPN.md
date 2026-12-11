# Independent Go OpenVPN implementation research

Status: **revision-pinned desk research and gap analysis, not a benchmark or
interoperability certification.** No third-party source, tests or fixtures were
copied. No candidate implementation was executed or benchmarked for this report.
Claims below are separated into repository documentation/status claims and
independently verified project evidence.

Research date: 2026-12-12. Candidate revisions were resolved from each public
repository's default branch on that date. Licenses are reported as GitHub
reports them; `NOASSERTION` is not treated as a usable license grant.

## Candidates

| Repository | Pinned revision | Reported license | Treatment |
|---|---|---|---|
| `xen0bit/veepin` | `9a7c1624b3e0e753f0247827c7f60f9bac311be9` | MIT | Permissive candidate; review architecture/tests before any narrow reuse |
| `galang-rs/ovpn` | `081949c4e564be876d792a08a4a8a92736dc309d` | GitHub `NOASSERTION` (README says MIT) | Behavior/documentation only until license is independently verified |
| `n0madic/go-openvpn` | `3c1e5a762a40418ccdd4b9ed0afa49cb42bab850` | MPL-2.0 | Legacy behavioral reference only; no source or fixture reuse |
| `rm4n0s/gopenvpn-conn` | `13bc860d3c525d2b7a922b558a9887aaf7f5c30d` | GPL-2.0 | Behavioral comparison only; no code reuse |
| `ooni/minivpn` | `5254d6892315db9d6c9b325d2575f1d7700828ee` | GPL-3.0 | Public research/negative-test behavior only |
| `openlawsvpn/go-openlawsvpn` | `d19cc8b99e0150a20a777cff1b32aeb92be837c6` | LGPL-2.1 | Lower-priority AWS/SAML comparison only |
| `buengese/go-openvpn` | `dbe4687d19d1671ac969728a82c5cd26f02d45ba` | LGPL-2.1 | Lower-priority AWS/SAML comparison only |

Authoritative behavioral references remain pinned OpenVPN Community and OpenVPN
3 Core revisions recorded in [PROVENANCE.md](PROVENANCE.md).

## Capability and architecture matrix

This matrix records what each repository says or exposes publicly. It is not a
test result for those projects.

| Candidate | Public architecture/lifecycle claims | Interoperability claims | Security/negative-test claims | Resource/performance claims |
|---|---|---|---|---|
| veepin | Multi-protocol userspace VPN with separate client/server; protocol-specific packages behind shared userspace boundaries | README claims Docker verification against real third-party implementations, including OpenVPN | README describes tests and security boundaries; not independently audited here | No comparable OpenVPN packet-rate/RSS evidence collected |
| galang-rs/ovpn | Pure-Go client with userspace TUN, TCP/UDP, reliable transport, data channel and TLS layers | README claims full OpenVPN stack and multiple cipher/auth modes | Replay-protection and packet-ID claims; no independent audit here | No comparable evidence collected; license ambiguity blocks reuse |
| n0madic/go-openvpn | `net.Conn` over IP packets, injectable transport, reliability and key-method layers; designed for userspace stacks | README claims OpenVPN 2.6+ features including soft-reset rekey, TLS-EKM and tls-crypt-v2 | Sliding replay window, AUTH_FAILED and negotiation claims; tests not executed here | No comparable benchmark; MPL-2.0 legacy reference remains behavior-only |
| rm4n0s/gopenvpn-conn | Layered tunnel/profile/userspace network packages with standard-library-like APIs | README claims OpenVPN 2.7.9 on Linux/Windows/macOS, DCO and non-DCO server tests | Negative-test details not independently verified here | No comparable OpenVPN workload data collected |
| ooni/minivpn | Minimal client-oriented research implementation; UDPv4/TCPv4 and limited features | README limits compatibility and warns it is research-only | Explicitly documents serious flaws and missing tls-auth/tls-crypt work; useful for negative-test ideas | Not a production performance candidate |
| go-openlawsvpn | Pure-Go OpenVPN3/AWS CRV1 client with daemon/CLI and Android bindings | Claims AWS Client VPN/SAML end-to-end behavior | AWS compatibility boundary is explicitly documented | Not directly comparable to Community peer workloads |
| buengese/go-openvpn | Derived AWS/CRV1 implementation with gomobile support | Claims Linux/macOS/Android/iOS operation | README discloses substantial generative-AI assistance and reduced battle-testing | Not a performance baseline for this project |

## Verified local evidence (openvpn-go)

The following are project evidence, not candidate-implementation benchmarks:

- Community 2.6.22/2.6.23/2.7.9 control/data cases, TLS 1.2/1.3, AEAD,
  tls-auth/tls-crypt/tls-crypt-v2 and negative identity/password cases:
  [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md).
- OpenVPN 3 Core 3.11.8 differential negotiation/failure cases:
  [COMPATIBILITY_MATRIX.md](COMPATIBILITY_MATRIX.md#openvpn-3-core-differential-reference).
- Access Server, provider and MikroTik CHR lab scope and limitations:
  [EXTERNAL_INTEROP.md](EXTERNAL_INTEROP.md).
- Bounded soak, comparative userspace benchmark, allocation budgets and DCO
  decision:
  [RESOURCE_EVIDENCE.md](RESOURCE_EVIDENCE.md),
  [ADR 0008](adr/0008-linux-data-offload.md).
- Current reliability findings: default DNS candidate failover (#199), MTU
  advertisement/effective-ceiling consistency (#200), external UDP loss
  attribution (#209), bounded pending state (#212), drop-reason accounting
  (#213/#214) and capacity gates (#120).

No claim is made that any candidate implementation is faster, slower, safer or
more compatible than openvpn-go without a reproducible paired benchmark and
independent security review.

## Gap analysis and priorities

1. **Default direct DNS failover (#199).** A first TCP address that accepts the
   socket but fails the OpenVPN handshake can pin retries to that address.
   Fix with the existing bounded candidate cursor while preserving delegated
   resolution for custom/proxy dialers. Priority: availability, small change.
2. **MTU policy consistency (#200).** The advertised `tun-mtu` and effective
   local packet ceiling must describe the same policy, including default 1500,
   explicit MTU, pushed MTU, TCP/UDP frame limits, DATA_V1/V2 and fragmentation.
   Priority: interoperability/correctness, deterministic tests first.
3. **External loss attribution (#209).** Distinguish true loss from late,
   unmatched, peer-buffer and generator effects. Keep peer evidence and the
   strict 99% gate. Priority: measurement quality, already partly addressed by
   #215/#216/#217.
4. **Bounded pending/stage accounting (#212).** The load harness now has a
   fail-closed 1024 pending ceiling; explicit expiry/overflow stage counters and
   an independent reader remain separate work. Priority: harness robustness.
5. **Drop-path observability (#213/#214).** Receive-side reasons and
   control/transport discards are now exposed and gated; no speculative queue
   growth should be used to hide them.
6. **Capacity evidence (#120).** Paired 128/256/500/1000-session runs on
   representative independent hosts remain unverified; no production capacity
   claim follows from desk research.

## Potential improvements worth evaluating later

These are hypotheses requiring reproducible before/after evidence, not changes
to make now:

- Compare candidate batching/zero-copy ideas against the existing bounded packet
  API only on the same kernel, peer, packet mix and CPU budget.
- Reuse only independently authored negative-test ideas, never GPL/MPL/LGPL
  source or fixtures.
- Investigate per-core scheduling and socket batching only after the current
  native gate reports stable headroom.
- Evaluate userspace TUN integration ergonomics separately from core protocol
  performance.

## Provenance constraints

- No source, tests, comments or fixtures were copied from any candidate.
- MPL/GPL/LGPL projects are behavioral references only.
- Any future permissive snippet requires pinned-revision license review,
  compatibility analysis, notices where required and maintainer approval.
- This report does not claim formal clean-room certification.
- Unavailable candidate benchmarks, private lab runs and independent security
  audits are recorded as remaining work, not as passed checks.
