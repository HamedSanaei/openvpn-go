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

| Repository | Pinned source and license | Reported license | Treatment |
|---|---|---|---|
| [`xen0bit/veepin`](https://github.com/xen0bit/veepin/tree/9a7c1624b3e0e753f0247827c7f60f9bac311be9) | [`9a7c162`](https://github.com/xen0bit/veepin/commit/9a7c1624b3e0e753f0247827c7f60f9bac311be9) · [README](https://github.com/xen0bit/veepin/blob/9a7c1624b3e0e753f0247827c7f60f9bac311be9/README.md) · [LICENSE](https://github.com/xen0bit/veepin/blob/9a7c1624b3e0e753f0247827c7f60f9bac311be9/LICENSE) | MIT (GitHub-reported) | Permissive candidate; review architecture/tests before any narrow reuse |
| [`galang-rs/ovpn`](https://github.com/galang-rs/ovpn/tree/081949c4e564be876d792a08a4a8a92736dc309d) | [`081949c`](https://github.com/galang-rs/ovpn/commit/081949c4e564be876d792a08a4a8a92736dc309d) · [README](https://github.com/galang-rs/ovpn/blob/081949c4e564be876d792a08a4a8a92736dc309d/README.md) · [LICENSE](https://github.com/galang-rs/ovpn/blob/081949c4e564be876d792a08a4a8a92736dc309d/LICENSE) | GitHub `NOASSERTION`; README claims MIT | Behavior/documentation only until license is independently verified |
| [`n0madic/go-openvpn`](https://github.com/n0madic/go-openvpn/tree/3c1e5a762a40418ccdd4b9ed0afa49cb42bab850) | [`3c1e5a7`](https://github.com/n0madic/go-openvpn/commit/3c1e5a762a40418ccdd4b9ed0afa49cb42bab850) · [README](https://github.com/n0madic/go-openvpn/blob/3c1e5a762a40418ccdd4b9ed0afa49cb42bab850/README.md) · [LICENSE](https://github.com/n0madic/go-openvpn/blob/3c1e5a762a40418ccdd4b9ed0afa49cb42bab850/LICENSE) | MPL-2.0 | Legacy behavioral reference only; no source or fixture reuse |
| [`rm4n0s/gopenvpn-conn`](https://github.com/rm4n0s/gopenvpn-conn/tree/13bc860d3c525d2b7a922b558a9887aaf7f5c30d) | [`13bc860`](https://github.com/rm4n0s/gopenvpn-conn/commit/13bc860d3c525d2b7a922b558a9887aaf7f5c30d) · [README](https://github.com/rm4n0s/gopenvpn-conn/blob/13bc860d3c525d2b7a922b558a9887aaf7f5c30d/README.md) · [LICENSE](https://github.com/rm4n0s/gopenvpn-conn/blob/13bc860d3c525d2b7a922b558a9887aaf7f5c30d/LICENSE) | GPL-2.0 | Behavioral comparison only; no code reuse |
| [`ooni/minivpn`](https://github.com/ooni/minivpn/tree/5254d6892315db9d6c9b325d2575f1d7700828ee) | [`5254d68`](https://github.com/ooni/minivpn/commit/5254d6892315db9d6c9b325d2575f1d7700828ee) · [README](https://github.com/ooni/minivpn/blob/5254d6892315db9d6c9b325d2575f1d7700828ee/README.md) · [LICENSE](https://github.com/ooni/minivpn/blob/5254d6892315db9d6c9b325d2575f1d7700828ee/LICENSE) | GPL-3.0 | Public research/negative-test behavior only |
| [`openlawsvpn/go-openlawsvpn`](https://github.com/openlawsvpn/go-openlawsvpn/tree/d19cc8b99e0150a20a777cff1b32aeb92be837c6) | [`d19cc8b`](https://github.com/openlawsvpn/go-openlawsvpn/commit/d19cc8b99e0150a20a777cff1b32aeb92be837c6) · [README](https://github.com/openlawsvpn/go-openlawsvpn/blob/d19cc8b99e0150a20a777cff1b32aeb92be837c6/README.md) · [LICENSE](https://github.com/openlawsvpn/go-openlawsvpn/blob/d19cc8b99e0150a20a777cff1b32aeb92be837c6/LICENSE) | LGPL-2.1 | Lower-priority AWS/SAML comparison only |
| [`buengese/go-openvpn`](https://github.com/buengese/go-openvpn/tree/dbe4687d19d1671ac969728a82c5cd26f02d45ba) | [`dbe4687`](https://github.com/buengese/go-openvpn/commit/dbe4687d19d1671ac969728a82c5cd26f02d45ba) · [README](https://github.com/buengese/go-openvpn/blob/dbe4687d19d1671ac969728a82c5cd26f02d45ba/README.md) · [LICENSE](https://github.com/buengese/go-openvpn/blob/dbe4687d19d1671ac969728a82c5cd26f02d45ba/LICENSE) | LGPL-2.1 | Lower-priority AWS/SAML comparison only |

Revision values and license identifiers were resolved through GitHub's API on
the research date. The links above pin the source, README and license file so
reviewers can reproduce them; this report does not independently audit every
repository's history or grant. GitHub `NOASSERTION` is not treated as a usable
license. Authoritative behavioral references remain the pinned OpenVPN
Community and OpenVPN 3 Core revisions recorded in [PROVENANCE.md](PROVENANCE.md).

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
- Reliability work status: DNS failover and MTU policy implementation are in
  #218 and remain under review; external UDP loss attribution (#209) is closed
  `NOT_PLANNED`; bounded pending state (#212) and drop-reason accounting
  (#213/#214) retain open items; capacity gates (#120) remain unverified.

No claim is made that any candidate implementation is faster, slower, safer or
more compatible than openvpn-go without a reproducible paired benchmark and
independent security review.

## Gap analysis and priorities

1. **Default direct DNS failover (#199).** Implemented in #218: the first
   native TCP dial still delegates hostname resolution, records the actual
   connected peer, and rotates after that peer on an eligible post-dial retry
   with bounded per-candidate deadline sharing. Deterministic loopback/fake
   tests cover delegation, rotation, canceled contexts and custom dialers.
   Status: implemented, pending final review; no live-DNS benchmark is claimed.
2. **MTU policy consistency (#200).** Implemented in #218: the default 1500
   applies only when neither a local nor a pushed MTU is present; explicit
   caps, pushed values and frame/fragment bounds keep their precedence; the
   two public reports use the same effective value; soft-reset rekeys retain
   the initial proposal and accepted ceiling. Status: deterministic policy and
   packet-boundary tests added, but #200 remains open until the authorized
   pinned Community 2.6/2.7 lab runs are available.
3. **External loss attribution (#209).** Closed as `NOT_PLANNED` with a
   caveat; this report does not reopen it. True-loss attribution remains a
   measurement limitation, and #215/#216/#217 keep the peer evidence and
   strict 99% gate rather than relaxing it.
4. **Bounded pending/stage accounting (#212).** The load harness has a
   fail-closed 1024 pending ceiling. Explicit expiry/overflow stage counters
   and an independent reader remain open work; #212 is not claimed complete.
5. **Drop-path observability (#213/#214).** #217 exposes receive-side reasons
   and control/transport discards with schema/legacy checks. #213 remains open
   where the review identifies separate work; no speculative queue growth
   should hide drops.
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
