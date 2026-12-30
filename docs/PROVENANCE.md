# Provenance ledger

Record the origin, version, allowed use and maintainer review for every
external input used to build, specify or test the project. Retain source
references beside the affected requirement or behavior.

| Item | Origin and version | License or use | Evidence |
|---|---|---|---|
| TCP MSS policy (FR-020a, #250) | [OpenVPN 2.6 manual, mssfix](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [RFC 6691](https://www.rfc-editor.org/rfc/rfc6691) · [RFC 1624](https://www.rfc-editor.org/rfc/rfc1624) · [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293) | Protocol facts. Reuses this project's MIT Xray option parser and incremental checksum logic. New fixtures use generated SYNs and isolated test PKI. | [Policy and references](CONNECTION_POLICIES.md#inner-packet-size-and-mss) |
| Client TLS restrictions (B16, FR-006) | [OpenVPN 2.7 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/), certificate purpose, profile, group and suite options · [Go 1.26.11 TLS API](https://pkg.go.dev/crypto/tls@go1.26.11#Config) | Public option semantics and API constraints. Project-authored policy, profiles and synthetic PKI with a private-purpose test OID. No added dependencies or imported fixtures. | [Policy](PROFILE.md#tls-restrictions) · [Peer checks](../tests/interop/tls_policy_test.go) · [Feature ledger](FEATURE_LEDGER.md) |
| Client live updates (B06, FR-025) | [OpenVPN wire draft §6.7](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#section-6.7) and [§8.4](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html#section-8.4) | Public capability, replacement and removal semantics. The option subset, queue limit and rollback policy are project decisions. The synthetic peer uses project-generated certificates and independently constructed key-method fields and control commands. | [TLS fixture](../tests/interop/push_update_test.go) · [Adapter contract](TUNNEL.md#live-route-and-dns-updates) |
| UDP data replay policy (B12, FR-012) | OpenVPN [2.6](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) and [2.7](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/) manuals, `--replay-window`, and [wire draft §§6–7](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html) | Public protocol facts. Bounds and zero-value defaults are local API choices. Tests generate packet IDs, times and authenticated frames with project helpers. | [Security model](SECURITY_MODEL.md#bounds-and-cryptographic-policy) · [Replay tests](../internal/data/replay_test.go) |
| Session expiry (B15, FR-017) | [Community manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/), session-timeout, inactive and ping-timer-rem | Independently authored clock tests and generated PKI. Separate local and peer windows protect application policy. | [Peer evidence](../tests/interop/expiry_test.go) |
| Qualification fixtures (C05) | [RFC 5280 validity](https://www.rfc-editor.org/rfc/rfc5280#section-4.1.2.5) and the existing manual references above | Generated server leaves and pins, independently authored timer and malformed push cases. No external test code. | [Coverage and peer versions](../tests/interop/README.md#c05-negotiation-and-framing-matrix) |
| Optional rekey thresholds (FR-013, #255) | [OpenVPN 2.6 manual, Data Channel Renegotiation](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) | Public semantics of `reneg-bytes` and `reneg-pkts`. The `reneg-packets` alias and precise counter policy are project choices. Independently authored tests reuse synthetic PKI and generated packets. | [Feature ledger](FEATURE_LEDGER.md) · [Peer checks](../tests/interop/data_test.go) |
| Initial scaffold and project documents | Project-authored at commit `5b4dafc1a80198e6dca4f5eee57834ee19a4de7a` | MIT | Initial Git commit and [LICENSE](../LICENSE) |
| M0 specifications and policy | Independently authored for this project, 2026-11-26 | MIT | [M0 decision](adr/0006-m0-governance-and-scope.md) and [baseline](PROTOCOL_BASELINE.md) |
| Protocol references | OpenVPN's public wire draft, 2.6 manual and official generated protocol documentation | Technical references for wire facts | [Wire draft](https://openvpn.github.io/openvpn-rfc/openvpn-wire-protocol.html) · [Manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) · [Protocol documentation](https://build.openvpn.net/doxygen/network_protocol.html) |
| Client push filters (B07, FR-023) | [Community 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) (`pull-filter`) and [2.7 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/) (`route-nopull`) | Public option semantics. The precedence of application policy and the limits on filters are local decisions. Profiles, reply fragments and server push inputs are project-authored. | [Policy](TUNNEL.md#push-policy) · [Feature ledger](FEATURE_LEDGER.md) |
| Client tunnel metadata (B08, FR-024) | [Community 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/) and [2.7 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-7-manual/) on `ifconfig`, `ifconfig-ipv6`, `route`, `route-ipv6`, redirect flags and `block-outside-dns` | Public option semantics only. The snapshot API, conflict checks, synthetic push fragments and loopback peer configurations are project-authored. | [Adapter contract](TUNNEL.md#routing-and-dns-policy) · [Feature ledger](FEATURE_LEDGER.md) |
| Optional host, proxy and resource evaluation | IETF proxy standards, operating-system VPN and netlink documentation, and pinned OpenVPN Community and Core executables | Public references and locally generated lab inputs for issues #26–#34 | [Feature ledger](FEATURE_LEDGER.md) · [Optional integrations](INTEGRATIONS.md) · [Resource evidence](RESOURCE_EVIDENCE.md) |
| RouterOS CHR fixed AEAD, issue #16 | Official CHR 7.25.2 ZIP, signed Community 2.6.23, OpenVPN wire draft, published PRF parameters, and RFC 2246 §5 | Black-box packet observations and project-generated PKI only. OpenSSL TLS1-PRF generated the synthetic known-answer block. No upstream implementation or fixtures were copied. | [Lab results](EXTERNAL_INTEROP.md#mikrotik-routeros) · [Design](adr/0009-fixed-aead-compatibility.md) · [Vector generator](../internal/crypt/testdata/generate_classic.py) |
| Connection policies | OpenVPN management and web authentication documentation, official protocol flag definitions and public X.509/PMTU/MSS standards | Protocol facts for issues #18–#25. Test inputs are project-authored. | [Policy and references](CONNECTION_POLICIES.md) · [OpenVPN 2.6.23 flag definitions](https://github.com/OpenVPN/openvpn/blob/v2.6.23/src/openvpn/ssl.h) |
| OpenVPN 2.6.23 | Official tag `v2.6.23`, commit `49620843c487a7fee58e3030b7c88681c115e24e`; tested local binary SHA-256 `5387414f02db20870dfd1f8bfcbfc4ab498a27ca2f1c3d5b03a94110deed1481` | External reference peer. Tagged materials corroborate protocol facts where the draft is incomplete. | [Exact release](https://github.com/OpenVPN/openvpn/releases/tag/v2.6.23) · [Compatibility matrix](COMPATIBILITY_MATRIX.md) |
| OpenVPN 2.6.22 | Signed release `v2.6.22`, commit `c9b790f5b9e8ebca5da38c22f479c31bb8d33686` | Isolated interoperability peer. Source archive SHA-256 is pinned in the build script. | [Exact release](https://github.com/OpenVPN/openvpn/releases/tag/v2.6.22) · [Build script](../tests/interop/build-peer.sh) |
| OpenVPN 2.7.9 | Signed stable release at `7b60c2aa34992639691e3a2d651fe27301e2e9d5`; tested local binary SHA-256 `04816fc1b7350fdd96f3b5ac1717b46e1d346069570fd0b951563ab65aeac50c` | External classic data and epoch negotiation reference. | [Exact release](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.9) · [Signature and digest verification](../tests/interop/build-peer.sh) |
| OpenVPN 2.5.11 | Signed historical Community release, tag `v2.5.11` at `6fb2a2560845e15da8918c114fe020b4a06b3cef`; source archive SHA-256 `7e2672119bd4639819d560f332a8b9b7e28f562425c77899f36d419fe4265f56`; detached `.asc` retrieved and verified with the pinned release fingerprint `F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7`; tested local binary SHA-256 `4498b658ede23d174d3aa06127d46e0e33ed49e9a8f6bc7cc42f13c42498eff4` | External test peer for classic TLS 1.2 AEAD negotiation and explicit fallback. | [Observations](COMPATIBILITY_MATRIX.md#historical-community-peers-and-mikrotik-chr) · [Signature and digest verification](../tests/interop/build-peer.sh) |
| OpenVPN 2.4.12 | Historical Community tag `v2.4.12` at `058407a89cb812115b383570b12f4c2fde500d39`; source archive SHA-256 `66952d9c95490e5875f04c9f8fa313b5e816d1b7b4d6cda3fb2ff749ad405dee` matched the repository pin; detached `.asc` retrieved from `build.openvpn.net` and verified on 2026-12-27 with fingerprint `F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7`; tested local binary SHA-256 `790fc3e20ddfdcf0c7b737930fed0f04a2cc00950744737236e7da3a03574647` | External test peer for classic TLS 1.2 AEAD negotiation, explicit NCP no-`IV_NCP=2` and non-NCP fallback. | [Observations](COMPATIBILITY_MATRIX.md#historical-community-peers-and-mikrotik-chr) · [Signature and digest verification](../tests/interop/build-peer.sh) |
| OpenSSL 1.1.1w | Official source SHA-256 `cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8` | OpenSSL and original SSLeay licenses. Test-only static dependency of the 2.4.12 peer. | [Official release](https://github.com/openssl/openssl/releases/tag/OpenSSL_1_1_1w) |
| Explicit AES-192-GCM and classic KM2 compatibility (B01/B02) | Public OpenVPN 2.4.12/2.5.11/2.6.23/2.7.9 protocol behavior, wire draft and manuals; project-authored Python Cryptography AES-192-GCM vector | Independently authored implementation, negative matrices and tests. No upstream source, fixtures or implementation fragments were copied; generated peer binaries remain test-only. | [Compatibility matrix](COMPATIBILITY_MATRIX.md#explicit-aes-192-gcm-and-classic-km2-qualification-b01b02) · [AES-192-GCM vector generator](../internal/crypt/testdata/generate_aes192gcm.py) |
| Explicit AES-CBC assessment and interactive authentication (B03–B05) | Public OpenVPN 2.4–2.7 manuals, management protocol notes and web-authentication draft; public issues #226/#229/#244/#245/#246 | Independently authored assessment, parsers, serializers, profiles, negative fixtures and real-peer test scripts. No GPL implementation, tests or fixtures were copied or mechanically translated. The B03 outcome is a documented **NO-GO** with no code change; B04/B05 add no runtime dependency, database or third-party material. | [B03 assessment](B03_AES_CBC_ASSESSMENT.md) · [Connection policies](CONNECTION_POLICIES.md#interactive-authentication-and-federation) · [Compatibility matrix](COMPATIBILITY_MATRIX.md#interactive-authentication-qualification-b03-b05) |
| MikroTik CHR 7.25.2 | Vendor x86_64 image, SHA-256 pinned in the external test record | Proprietary VM image used as an external interoperability peer in an isolated lab. | [Image pin and results](EXTERNAL_INTEROP.md#mikrotik-routeros) |
| Proton VPN manual OpenVPN exports | Twelve authorized private exports and independently verified provider DNS, November 2026 | Black-box observations only. The ignored local test directory and lab files keep profiles, keys, account details and raw logs out of Git. Regression fixtures use independently generated PKI and credentials. | [Provider documentation](https://protonvpn.com/support/vpn-config-download) · [Redacted evidence](EXTERNAL_INTEROP.md#proton-vpn) |
| ExpressVPN manual OpenVPN exports | Two authorized private exports, signed Community reference peers, the public OpenVPN manual and tagged wire definitions | Independently authored framing, tests and generated PKI. Provider profiles, certificates, addresses, credentials and raw logs stay outside Git. | [Design](adr/0010-expressvpn-udp-framing.md) · [Redacted evidence](EXTERNAL_INTEROP.md#expressvpn) |
| Client UDP fragmentation and uncompressed framing (#251–#252) | [Community 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/), public [fragment fields](https://build.openvpn.net/doxygen/fragment_8h.html) and [framing flags](https://openvpn.github.io/openvpn/comp_8h.html), isolated Community 2.6.23 and 2.7.9 peers | Reuses this project's fragmenter. Independently authored markers, synthetic packets, profiles and generated test PKI. No compression library or new dependency. | [Decision](adr/0010-expressvpn-udp-framing.md#generic-client-framing) · [Peer tests](../tests/interop/framing_test.go) |
| Proton VPN Country and Secure Core exports | 25 additional authorized private exports. The first control response deadline is corroborated by the public OpenVPN 2.6 manual. | The raw profiles, account details, endpoint addresses, peer certificates and logs stay in the ignored local test area. Regression coverage uses generated IP SAN and DNS-only certificates. | [Provider export documentation](https://protonvpn.com/support/vpn-config-download) · [Redacted evidence](EXTERNAL_INTEROP.md#country-and-secure-core-exports) |
| OpenVPN Access Server 3.2.4 | Official Linux amd64 container, digest pinned in the external test record | External self-hosted lab using a disposable local user. Raw profiles and keys stay outside the repository. | [Image pin and results](EXTERNAL_INTEROP.md#provider-and-access-server-profiles) |
| OpenVPN 3 Core 3.11.8 | Release commit `4f3bdef73245d4ee9e8216c5d65baccc9568f6ef`, source archive SHA-256 `522faf3f7485117423a9c398606062105c4453c11d4d5ebab45e7c209cc3a9ef` | AGPL-3.0-only or MPL-2.0 upstream. The upstream executable runs as an external test client. Source and binary stay in the lab, and only normalized results and binary digests appear in test evidence. | [Upstream terms](https://github.com/OpenVPN/openvpn3/blob/4f3bdef73245d4ee9e8216c5d65baccc9568f6ef/LICENSE.md) · [Build script](../tests/interop/build-openvpn3.sh) |
| Xray-core 26.10.21 | Official Linux amd64 release, commit `1b1647cd9ddf0abc34b981d4611fc03bcac1ca74` | External interoperability peer. Its binary and assets stay outside the Go release archive. | [Exact release](https://github.com/XTLS/Xray-core/releases/tag/v26.10.21) · [Digest and setup](../tests/interop/build-xray-peer.sh) |
| 3x-ui target | Checkout revision `e50f949a04174e26de247b40baa2e260415174e9` | Configuration boundary reference. The adapter consumes its stock Xray outbound shape. | [Integration ADR](adr/0007-xray-linux-egress.md) |
| TLS and exporter standards | RFC 5705 and RFC 8446 | Specifications for protocol behavior | [RFC 5705](https://www.rfc-editor.org/info/rfc5705) · [RFC 8446](https://www.rfc-editor.org/info/rfc8446) |
| Go and standard library | Official Go 1.26.11, Windows and Linux amd64 archives verified against published SHA-256 values | BSD-3-Clause for the Go project. Review the toolchain's bundled notices when distributing artifacts. | [Go downloads](https://go.dev/dl/) · [Go license](https://go.dev/LICENSE) |
| GitHub Actions | Checkout v4 at `11d5960a326750d5838078e36cf38b85af677262` and setup-go v5 at `40f1582b2485089dde7abd97c1529aa768e1baff` | MIT, CI tooling | [Checkout license](https://github.com/actions/checkout/blob/11d5960a326750d5838078e36cf38b85af677262/LICENSE) · [Setup-go license](https://github.com/actions/setup-go/blob/40f1582b2485089dde7abd97c1529aa768e1baff/LICENSE) |
| actionlint | `github.com/rhysd/actionlint` v1.7.11 | MIT, local M0 workflow validation tool | [Release](https://github.com/rhysd/actionlint/releases/tag/v1.7.11) · [License](https://github.com/rhysd/actionlint/blob/v1.7.11/LICENSE.txt) |
| Govulncheck | `golang.org/x/vuln` v1.10.0 | BSD-3-Clause, dependency and standard-library analysis tool | [Command and version](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck@v1.10.0) |
| GitHub artifact actions | Upload v4 at `ea165f8d65b6e75b540449e92b4886f43607fa02` and download v4 at `d3f86a106a0bac45b974a628896c90dbdf5c8093` | MIT, CI evidence and prerelease package transport | [Upload license](https://github.com/actions/upload-artifact/blob/ea165f8d65b6e75b540449e92b4886f43607fa02/LICENSE) · [Download license](https://github.com/actions/download-artifact/blob/d3f86a106a0bac45b974a628896c90dbdf5c8093/LICENSE) |
| GitHub artifact attestation | Attest v4 at `1e69f48acb82d1966a394da916b4c1698aa569d6` | MIT, release build and SPDX attestation in CI | [Attestation action license](https://github.com/actions/attest/blob/1e69f48acb82d1966a394da916b4c1698aa569d6/LICENSE) |
| Wintun 0.14.1 (Windows Layer-3 TUN driver) | Official prebuilt archive `https://www.wintun.net/builds/wintun-0.14.1.zip`, archive SHA-256 `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`; `bin/amd64/wintun.dll` SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`; `bin/arm64/wintun.dll` SHA-256 `f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80`; `LICENSE.txt` SHA-256 `183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2`; Authenticode signed by `CN=WireGuard LLC` (DigiCert EV Code Signing CA, thumbprint `DF98E075A012ED8C86FBCF14854B8F9555CB3D45`) | WireGuard LLC Prebuilt Binaries License (source is GPLv2; prebuilt DLL permits integration via the Permitted API only). **Not committed to Git or bundled in MIT release archives.** `integrations/tun` is independently authored MIT Go code calling documented DLL exports via `golang.org/x/sys/windows` after verifying path confinement, exact SHA-256 and `WinVerifyTrust` Authenticode signature; `scripts/install.ps1 -InstallWintun` provides opt-in verified installation preserving `Wintun.LICENSE.txt`. | [Wintun site](https://www.wintun.net/) · [Windows adapter](../integrations/tun/tun_windows.go) · [Install guide](INSTALL.md#windows-wintun-0141-driver-provenance-and-opt-in-setup) |

The [A01 boundary review](adr/0011-server-boundaries.md) uses this
repository's production imports, the public wire draft and manual, existing
project-generated exporter vectors and black-box Community peers. The
role inventory and guard are project-authored. The prior-exposure
disclosure in [CLEAN_ROOM.md](CLEAN_ROOM.md) applies. A01 adds no
third-party source, fixtures or runtime dependencies. A02 reuses those public
references and existing generated PKI/packet helpers for an independently
authored server implementation; it adds no third-party source, fixtures,
runtime dependencies or database schema. A03–A06 extend only synthetic test
PKI and key-wrapping helpers and use the public OpenVPN manual, wire draft
and authentication concepts for certificate/password modes, topologies,
`tls-auth`/`tls-crypt`/`tls-crypt-v2`, stateless cookies and soft-reset
rekey behavior. They add no third-party source, runtime dependency, database
schema or copied implementation code. Official OpenVPN executables remain
test-only reference clients in the isolated interop harness. A11/A12 add an
independently authored Linux TUN adapter using the existing `golang.org/x/sys`
dependency and public Linux tuntap/kernel interface facts, plus a runnable
certificate-only server example and isolated black-box qualification harness.
No third-party adapter source, fixtures or copied implementation is used;
generated PKI/profiles stay in disposable test directories, and the adapter
does not provide or modify host networking, panel storage or production
qualification claims. B03–B05 use only public protocol documentation and
project-generated PKI/challenge fixtures; generated peer scripts and
certificates stay in disposable test directories and are never shipped. Peer builds remain test-only; `tests/interop/build-peer.sh`
may fall back to the official OpenVPN GitHub release asset when the canonical
host is unavailable, but still requires the pinned archive SHA-256 and verified
release signature (or an explicitly supplied key file for the pinned key
fingerprint).

The [server regressions for #259 and #260](evidence/server-regressions-259-260.md)
use project-authored packet layouts, ephemeral testkit PKI, locally generated
control keys and synthetic tunnel packets. The loss, duplicate and stale
packet cases reuse only frames generated within that test. Community clients
remain test-only black boxes. No external fixtures or dependencies were added.

The [C01 delivery experiment](../internal/session/tunnel_delivery_test.go)
uses synthetic IPv4 payloads, the existing in-memory session benchmark key
fixture and the project's packet pipe. No external traffic, source code,
test vectors or dependencies were added.

The [managed lifecycle tests](../integrations/sessions/lifecycle_test.go)
for [#254](https://github.com/HamedSanaei/openvpn-go/issues/254) use the
project's synthetic test PKI, packet pipes, native TCP loopback peer and
scripted dialers. The implementation and tests are project-authored under
MIT. Run `go test -race ./integrations/sessions ./integrations/platform`.

Protocol citations identify interoperable behavior. Keep upstream code,
expressive text, and tests out of project code and fixtures unless a
separate compatibility and rights review explicitly authorizes reuse.

## Frozen legacy reference

| Field | Value |
|---|---|
| Repository | `https://github.com/n0madic/go-openvpn.git` |
| Pinned public revision | `392ad88d39d9a2feebf9c828aa3eb0e79468c967` |
| Observation | Public upstream `master` HEAD, recorded on 2026-11-26 using `git ls-remote --symref` |
| License recorded in the initial review | MPL-2.0 |
| Disposition | Separate historical reference, excluded from specification and implementation inputs |

The original plan named a local legacy checkout at `Documents/go-openvpn`.
That directory was absent from the M0 workspace host. The pin identifies
public upstream and makes no claim about private legacy work. No legacy
source, tests, comments, fixtures or Git objects were imported. The
configured Git remote resolves to this project's own GitHub repository.
Keep the histories and workspaces separate and retain the prior-exposure
disclosure. [Source separation rules](CLEAN_ROOM.md)

## Dependency policy

M3 adds ChaCha20-Poly1305 through the maintained Go cryptography module,
because the public standard library does not expose that AEAD. The two
selected versions below were reviewed on 2026-11-26 and require no cgo.
`go mod verify` and Govulncheck 1.10.0 passed for this change.

| Module | Version | SPDX license | Scope |
|---|---|---|---|
| `golang.org/x/crypto` | v0.59.0 | BSD-3-Clause | Direct, ChaCha20-Poly1305 AEAD. [Upstream license](https://github.com/golang/crypto/blob/v0.59.0/LICENSE) |
| `golang.org/x/sys` | v0.50.0 | BSD-3-Clause | CPU detection in the core dependency graph and Linux TUN attachment in the adapter. [Upstream license](https://github.com/golang/sys/blob/v0.50.0/LICENSE) |

The beta archives carry the MIT license, Go and module notices,
available module patent terms and the SPDX inventory. The separate
reviewer verifies provenance and rights for the release revision.
[SPDX inventory](sbom.spdx.json) · [Release policy](RELEASE.md)

Run `python3 tools/release_audit.py --check docs/sbom.spdx.json` with the
pinned Go toolchain. The [audit](../tools/release_audit.py) checks both
SDK roles, profile, transport, tunnel and the inspector and Xray commands
against the [reviewed inventory](../tools/release-audit.json) for all four
targets. The SPDX file describes runtime dependencies. The exact source
commit, artifact hashes and independent decisions belong to the
[candidate record](RELEASE.md#sdk-candidate-evidence).

Review every direct addition and the transitive modules it introduces
before merging.

1. Prefer the standard library. State the requirement and why an external
   module is needed. Record the module path, exact selected version, upstream
   source, SPDX license, direct or transitive status, intended use, and any
   native or platform constraints.
2. Review maintenance activity, published vulnerabilities, transitive
   licenses and release authenticity. Record the review date and decision.
   Review updates by the same process and keep the selected versions and
   checksums in `go.mod`/`go.sum`. Record equivalent pins for generated tools
   and release images. A tool without a Go module receives its own ledger row.
3. Inspect resulting dependencies and notices during the change. Run
   `go mod verify` when dependencies are present and retain vulnerability
   scans and the SPDX SBOM at release. Revisit the pins when a relevant
   security fix is published.
4. Contributions containing generated output or third-party fragments
   record the generator/source version, input origin, license and rights
   review. Maintainers verify DCO sign-off on external commits. [Contribution process](../CONTRIBUTING.md)

## Optional userspace module

The userspace adapter needs a pure-Go TCP/IP stack with an IP packet
boundary. It uses the official gVisor Go branch, verified through Go
module checksums. Its Go 1.27.4 requirement and dependencies are
confined to the optional module. The core SPDX inventory and release
artifacts cover the core module.
[Upstream Go module](https://github.com/google/gvisor#go) · [Adapter module](../integrations/netstack/go.mod)

| Module | Version | SPDX license | Scope |
|---|---|---|---|
| `gvisor.dev/gvisor` | `v0.0.0-20261126070802-b1c44a434dad` | Apache-2.0 | Direct, userspace TCP/IP. [License](https://github.com/google/gvisor/blob/b1c44a434dada9e9eb802ab97a0d3d515b48ace5/LICENSE) |
| `github.com/google/btree` | `v1.1.2` | Apache-2.0 | Transitive. [License](https://github.com/google/btree/blob/v1.1.2/LICENSE) |
| `golang.org/x/exp` | `v0.0.0-20250711185948-6ae5c78190dc` | BSD-3-Clause | Transitive. [License](https://github.com/golang/exp/blob/6ae5c78190dc/LICENSE) |
| `golang.org/x/sys` | `v0.48.0` | BSD-3-Clause | Transitive. [License](https://github.com/golang/sys/blob/v0.48.0/LICENSE) |
| `golang.org/x/time` | `v0.15.0` | BSD-3-Clause | Transitive. [License](https://github.com/golang/time/blob/v0.15.0/LICENSE) |

Include the applicable upstream notices when distributing a binary that
embeds this adapter. Review the nested graph on dependency updates.

## Test fixture inventory

M2 generates synthetic CA and client/server certificates in
`internal/testkit/pki.go`. The interop suite uses the pinned OpenVPN CLI to
generate temporary static and wrapped client keys, including test-only
metadata, and creates its own test usernames and passwords. The SHA-256 of
the verified OpenVPN 2.6.23 source archive used for M2 was
`4041c709162bec1325abf5aa8cf27a255cc477c634b15ee310411c701fc40a96`.
[Fixture generator](../internal/testkit/pki.go) · [Interop test suite](../tests/interop/control_test.go) · [OpenVPN signature instructions](https://openvpn.net/community-docs/sig/)

M3's vector generator uses Python standard-library HMAC and hashing for
RFC 5705 and RFC 8446 test exports, and Python Cryptography 41.0.7 for AEAD.
All secrets and payloads in the fixture are synthetic. Regenerate the MIT
fixture with `python3 internal/data/testdata/generate_vectors.py`.
B01 extends that generator to eight vectors including an explicit 24-byte-key
`AES-192-GCM` entry, and adds the separate synthetic key/nonce/AAD vector in
`internal/crypt/testdata/generate_aes192gcm.py` for the 24-byte key and
unchanged implicit-IV offset checks. Both use synthetic generated inputs only.
[Generator](../internal/data/testdata/generate_vectors.py) · [Vectors](../internal/data/testdata/vectors.json) · [AES-192-GCM vector generator](../internal/crypt/testdata/generate_aes192gcm.py)

M4 builds example profiles at test time from project-authored directives,
the synthetic test PKI and ephemeral keys from the pinned OpenVPN CLI.
The unit and fuzz suites also use independently constructed Static Key V1
and wrapped-key syntax fixtures. These fixtures are solely test data and
contain no deployed keys or user credentials.
[Profile parser fixtures](../profile/parse_test.go) · [Interop profiles](../tests/interop/profile_test.go)

The Core comparison reuses the project's test PKI and OpenVPN key
generation, then passes one generated profile to both clients. The UDP
probe uses a project-authored payload and runs on isolated interfaces.
[Differential lab](../tests/interop/openvpn3_test.go)

The [#261 liveness cases](TEST_STRATEGY.md#transport-and-session-liveness)
use project-authored MIT fixtures generated by the tests at the revision
under test. [TCP abort tests](../transport/tcp_abort_test.go) split synthetic
frame bytes over Go pipes and script short writes. [Server close tests](../server/close_barrier_test.go)
gate a synthetic listener. [Session tests](../internal/session/liveness_test.go)
use [PacketPipe](../internal/testkit/packet.go), the test PKI above, and
synthetic IP packets. Go's `testing/synctest` advances protocol time and
waits for goroutines in each test. All fixture material stays in memory.
Reproduce the new tests from the module root with Go 1.26.11.

```sh
GOTOOLCHAIN=local go test -race ./transport ./internal/session ./server \
  -run '^Test(TCPTruncatedDiscard|TCPInterruptedFrameWrite|ConcurrentStartCloseSharesCleanup|RefusedResetACKStopsBeforeTLS|HandshakeInterruptedAfterTLS|WithheldPushACKRollsBackAdmissionInOrder|StalledKeepaliveReceivesAndCancels|RekeyRetiresControlBeforeDataOverlapEnds)$'
```

For each new fixture, record
the path, origin, generator and revision, synthetic inputs, intended
scenario, reproduction command and license or reuse terms. Use generated
keys, certificates and credentials, isolated test addresses and sanitized
traces. Keep ephemeral private material out of Git and clean it up after
the run. Independently generate crypto vectors and record how to reproduce
them without using the client's implementation as the oracle.
[Test strategy](TEST_STRATEGY.md)
