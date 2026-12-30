# Compatibility matrix

## SDK scope by role

| Area | Client | Experimental server |
|---|---|---|
| Common path | Verified TLS over UDP or TCP, exporter keys and AEAD DATA_V2 | TLS over UDP or TCP, exporter keys and AEAD DATA_V2, bounded multi-client admission |
| Explicit compatibility options | [Classic KM2 and AES-192-GCM](#explicit-aes-192-gcm-and-classic-km2-qualification-b01b02), [fragmentation and uncompressed framing](#client-fragmentation-and-uncompressed-framing) | AES-192-GCM and authenticated UDP client source changes are opt-in. Classic KM2 and DATA_V1 are unsupported. |
| Tunnel settings | [Live route and DNS updates](#client-live-updates-b06) with callback approval, constructed-peer evidence only | Typed initial pushes. No live update emission. |
| Standalone CLI & host adapters | `cmd/openvpn-go` (`client`/`server`/`inspect`/`doctor`) with Linux `/dev/net/tun` + `iproute2` policy rules (client real TUN bidirectional traffic, IPv4/IPv6 routing/rules, foreign-rule rejection, multi-table coexistence, crash recovery, cleanup, and server TUN interface lifecycle verified in isolated Linux `amd64` netns; real server-side TUN packet forwarding pending) and Windows verified Wintun 0.14.1 + `netsh`/SCM (`amd64`, implementation present with unit/lock/ACL/journal/rollback tests; elevated live Wintun traffic, Linux `arm64` TUN, Linux `systemd` daemon and Windows SCM start/stop qualification remain pending). | Certificate-only server mode in standalone CLI (`server.json`, `require_client_purpose` default `true`, split-DNS `resolve_domains`, durable server interface crash-recovery journal); custom password verifiers remain SDK-only. macOS (`darwin/arm64`) ships inspect/validate tooling only (`ErrUnsupported` for host TUN). |
| Outside scope | TAP, active compression, CBC data ciphers, epoch data, DCO and server endpoint migration | TAP, active compression, CBC data ciphers, epoch data, DCO, host provisioning and production capacity claims |

Use the individual peer results below to determine which combinations were
exercised. See the [server evidence](#experimental-native-server-slices-a02a12)
and [migration guide](MIGRATION.md) for role-specific limits.

## OpenVPN Community 2.6.23

The initial reference peer is OpenVPN Community **2.6.23**, tag `v2.6.23` at
commit `49620843c487a7fee58e3030b7c88681c115e24e`. Use the official release
source with its detached signature for the disposable Linux server. Build
with OpenSSL and run with DCO disabled to exercise the user-space protocol.
The M2 control and M3 data scenarios passed with this reference server. [Official release](https://github.com/OpenVPN/openvpn/releases/tag/v2.6.23) · [Release archives](https://build.openvpn.net/downloads/releases/) · [OpenVPN 2.6 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual/)

| Scenarios | Control protection | Transport | Client authentication | First positive evidence |
|---|---|---|---|---|
| OV26-TLS | TLS with plain outer control packets | UDP, TCP | Certificate only, certificate plus password | M2 handshake, M3 data |
| OV26-TA | `tls-auth`, with matched `auth` digest and key directions | UDP, TCP | Certificate only, certificate plus password | M2 handshake, M3 data |
| OV26-TC | `tls-crypt` | UDP, TCP | Certificate only, certificate plus password | M2 handshake, M3 data |
| OV26-V2 | `tls-crypt-v2` against a server allowing non-cookie peers | UDP, TCP | Certificate only, certificate plus password | M2 handshake, M3 data |
| OV26-V2C | `tls-crypt-v2` with server `force-cookie` | UDP, TCP | Certificate only, certificate plus password | M2 handshake, M3 data |

Each row was exercised with each transport and authentication mode, TLS 1.2
and 1.3, and each forced data cipher. The resulting 120 positive cases cover
`P_DATA_V2`, IPv4 tunnel traffic and key method 2 with TLS exporter derivation.
The ciphers were `AES-256-GCM`, `AES-128-GCM` and `CHACHA20-POLY1305`.
That default matrix is unchanged. `AES-192-GCM` is explicit-only and has
separate B01/B02 qualification below. Session, failover, IPv6 and negative
cases have separate acceptance criteria.
[Protocol baseline](PROTOCOL_BASELINE.md) · [Test strategy](TEST_STRATEGY.md)

Use generated server and client certificates, a test-only CA and a server
name with a matching DNS SAN. For `tls-auth`, run the matrix with SHA-256 and
client direction `1`/server direction `0`. Exercise the additional approved
digests and symmetric key-direction mode with focused cases. For the two
`tls-crypt-v2` rows verify the cookie path with `force-cookie` and cover the
non-cookie path with an independent wire fixture if the 2.6.23 server still
chooses a cookie under `allow-noncookie`.

The 120-case matrix covers the listed certificate and password modes.
Focused authentication tests cover pending text challenges and token expiry.
The matrix excludes static-key mode, key method 1, legacy PRF fallback, compression, legacy data
ciphers, TAP, DCO, dynamic control wrapping, epoch data
formats, client-side server-endpoint floating, and Access Server or other
OpenVPN releases without recorded results. Opt-in server-side UDP source
floating (A10) is covered by its own focused section and official-peer tests
below rather than this IPv4 matrix. The optional Linux TUN server adapter,
embedding contract and isolated qualification evidence (A11–A12) are scoped
to the native server section and
[evidence report](evidence/a11-a12-server-adapter-2026-12-26.md); production
server qualification is not claimed.
IPv6 transport and IPv6 tunnel traffic are focused tests, independent of the
IPv4 matrix. [Project scope](REQUIREMENTS.md) · [Legacy exclusions and request criteria](FEATURE_LEDGER.md#legacy-feature-exclusions-c09)

Focused TCP tests cover password-only authentication, server-side optional
client certificates with and without a client identity, and required
client certificates. Failure cases cover a wrong password and invalid
server identity. Password-only operation requires an explicit client
policy. The DNS integration suite exercises authenticated resolver
changes and rejects stale and pending configurations during reconnect.
[Password-authentication tests](../tests/interop/password_test.go) · [DNS reconnect test](../tests/interop/dns_test.go)

Focused OpenVPN Community tests cover rotating server pins, leaf CRLs,
external signers, deferred text authentication, token expiry followed by
fresh authentication, and negotiated UDP exit with server-side cleanup.
The optional federated browser path uses a mock provider. [Session policy tests](../tests/interop/session_policy_test.go) · [Connection policies](CONNECTION_POLICIES.md)

## OpenVPN 3 Core differential reference

The differential harness uses the upstream OpenVPN 3 Core `ovpncli` from
release `3.11.8`, commit `4f3bdef73245d4ee9e8216c5d65baccc9568f6ef`.
Each run builds the external CLI from the SHA-256-pinned release source and
verifies the resulting binary against its recorded digest before use.
The harness also records the Community 2.6.23 server executable digest.
Core and OpenVPN Go use the same generated profile for each case.
[Core release](https://github.com/OpenVPN/openvpn3/tree/release/3.11.8) · [Test instructions](../tests/interop/README.md#compare-openvpn-3-core-with-openvpn-go)

| Observed case | Result |
|---|---|
| UDP, TLS 1.2 and AES-128-GCM | Matching negotiation and bidirectional UDP payload |
| TCP, TLS 1.3, AES-256-GCM, tls-auth and valid password | Matching negotiation and bidirectional UDP payload |
| UDP, TLS 1.3, ChaCha20-Poly1305 and tls-crypt | Matching negotiation and bidirectional UDP payload |
| UDP, TLS 1.3, AES-256-GCM and tls-crypt-v2 with forced cookie | Matching negotiation and bidirectional UDP payload |
| Wrong certificate name, wrong CA and wrong password | Both reject each profile with the corresponding failure category |
| Profile `connect-retry-max` | Both clients accept the directive, connect and pass traffic. |

The report establishes the results for these generated cases. Add a case
for each new behavior before expanding compatibility claims.
[Differential tests](../tests/interop/openvpn3_test.go) · [Hardening workflow](../.github/workflows/hardening.yml)

## Historical Community peers and MikroTik CHR

The historical Community rows record isolated AEAD negotiation probes.
The MikroTik result applies to the isolated virtual CHR build. The 2.6.23
baseline remains the release reference. Exercise older server builds only in isolated
test environments. OpenVPN Community has ended upstream support for 2.4 and
2.5. [OpenVPN release support](https://community.openvpn.net/Pages/Supported%20versions)

| Peer | Profile | Observation or open question |
|---|---|---|
| OpenVPN Community 2.5.11, commit `6fb2a2560845e15da8918c114fe020b4a06b3cef` | Verified TLS 1.2 over TCP, TUN, AES-256-GCM and AES-128-GCM configured, OpenSSL 3.0.13 | The server pushed `peer-id` and `cipher AES-256-GCM` and omitted `tls-ekm`. The Go client returned a protocol error before activating the session. |
| OpenVPN Community 2.4.12, commit `058407a89cb812115b383570b12f4c2fde500d39` | Verified TLS 1.2 over TCP, TUN, AES-256-GCM and AES-128-GCM configured, private OpenSSL 1.1.1w | The server pushed `peer-id` and omitted both the negotiated cipher and `tls-ekm`. The Go client returned a protocol error before activating the session. |
| MikroTik CHR 7.25.2 x86_64 | TLS 1.2, certificate and PPP password, plain outer control, IPv4 TUN, TCP/UDP, fixed AES-256-GCM and AES-128-GCM | All four Go cases verified server identity, classic key method 2 derivation, peer-ID `DATA_V2` traffic, controlled reconnect and a separate intra-session rekey. The default-policy negative did not activate. Hardware target `RB5009UG+S+IN`, arm64, 7.25.2, is pending. [Lab results](EXTERNAL_INTEROP.md#mikrotik-routeros) |

[OpenVPN 2.5.11](https://github.com/OpenVPN/openvpn/releases/tag/v2.5.11) · [OpenVPN 2.4.12](https://github.com/OpenVPN/openvpn/releases/tag/v2.4.12) · [OpenVPN 2.5 manual](https://openvpn.net/community-docs/community-articles/openvpn-2-5-manual/) · [OpenVPN 2.6 changes](https://github.com/OpenVPN/openvpn/blob/v2.6.23/Changes.rst#overview-of-changes-in-26) · [MikroTik OpenVPN documentation](https://help.mikrotik.com/docs/spaces/ROS/pages/2031655/OpenVPN)

Both historical probes used generated certificates on an isolated Linux
amd64 host with compression and plugins omitted from the reference build.
The test captures the authenticated push and checks the rejection before
the client publishes control information or an active endpoint.
[Legacy probe](../tests/interop/version_policy_test.go) · [Signed reference builds](../tests/interop/build-peer.sh)

`compat-fixed-aead` selects one AES-GCM cipher for a specific endpoint.
It requires verified server identity, a client certificate, TLS 1.2 or
later, and `DATA_V2` with a peer ID. Classic key method 2 derivation is
confined to this policy or the separate explicit `Endpoint.ClassicKM2`
opt-in below. The default requires negotiated AEAD and the TLS exporter.
`cipher` remains advisory for eligible AEAD values. `data-ciphers-fallback`
remains unsupported under strict and fixed-AEAD policies; only explicit
`ClassicKM2` authorizes it. Older TLS, CBC, compression, and `DATA_V1`
remain outside both policies. The CHR results do not qualify RouterOS 6.x,
the historical Community peers in fixed mode, or other appliances.
[Profile syntax](PROFILE.md) · [Fixed-AEAD ADR](adr/0009-fixed-aead-compatibility.md)

## Explicit AES-192-GCM and classic KM2 qualification (B01/B02)

Initial author qualification on 2026-12-27 used code commits `27aa4b3` (crypt
keys and server allow-list), `19beef7` (client/profile classic opt-in) and
`0a360708873c49ec9a9267168644071df289b6b3` (interop coverage) from baseline
`cb798736c6827cd82866456c8bbd77a8aa16a008`. That historical author report
measured modern AES-192 13/13 leaves in 22.39s (2.6.23) / 21.50s (2.7.9),
legacy strict-default rejection plus 13/13 subtests in 66.67s (2.4.12) and
8/8 in 14.75s (2.5.11), with OpenSSL 3.0.13 build digests `5dfdebf2…`,
`56220c75…`, `ddd1c7ef…`, and a digest-only `62a20d55…` 2.4.12 binary;
provider/profile tests and paired allocations also passed (figures retained
below).

Review-fix qualification on 2026-12-28 tested exact head
`e8906c67dc954ff7c292e334359a58fd24243e1f` in WSL2 Ubuntu 26.04 LTS x86_64
(kernel `6.18.33.2-microsoft-standard-WSL2`, GCC 15.2.0, OpenSSL 3.5.5),
pinned Go 1.26.11 (Go 1.27.4 for the separate netstack module), and Windows
Go 1.27.0 for the Windows check. Interop peers ran in disposable
`unshare --net --mount --propagation private` namespaces with private mounts
and `/run/netns`. All certificates, keys, credentials, addresses and logs were
generated by the tests and removed by test cleanup; no production profile,
provider key or network was used.

| Peer | Binary SHA-256 tested | Source archive and signature provenance |
|---|---|---|
| OpenVPN Community 2.6.23 | `5387414f02db20870dfd1f8bfcbfc4ab498a27ca2f1c3d5b03a94110deed1481` | Signed `v2.6.23` archive SHA-256 `4041c709162bec1325abf5aa8cf27a255cc477c634b15ee310411c701fc40a96`; detached `.asc` verified with release fingerprint `F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7`; built with OpenSSL 3.5.5 and `--disable-dco --disable-plugin-auth-pam --disable-systemd`. |
| OpenVPN Community 2.7.9 | `04816fc1b7350fdd96f3b5ac1717b46e1d346069570fd0b951563ab65aeac50c` | Signed `v2.7.9` archive SHA-256 `c42a6ed892ddfe2d6e3317a5040f19bec5827564affb2fe3f2b3904a94daacb1`; detached `.asc` verified with the same release fingerprint; built with OpenSSL 3.5.5 and the same flags. |
| OpenVPN Community 2.5.11 | `4498b658ede23d174d3aa06127d46e0e33ed49e9a8f6bc7cc42f13c42498eff4` | Signed `v2.5.11` archive SHA-256 `7e2672119bd4639819d560f332a8b9b7e28f562425c77899f36d419fe4265f56`; detached `.asc` retrieved from `build.openvpn.net` and verified on 2026-12-27 with the same release fingerprint; built with OpenSSL 3.5.5 and `--disable-lzo --disable-lz4 --disable-plugins`. |
| OpenVPN Community 2.4.12 | `790fc3e20ddfdcf0c7b737930fed0f04a2cc00950744737236e7da3a03574647` | Historical tag `v2.4.12` at `058407a89cb812115b383570b12f4c2fde500d39`; source archive SHA-256 `66952d9c95490e5875f04c9f8fa313b5e816d1b7b4d6cda3fb2ff749ad405dee` matched the repository pin; detached `.asc` retrieved from `build.openvpn.net` and verified on 2026-12-27 with fingerprint `F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7`; built with `--enable-iproute2 --disable-lzo --disable-lz4 --disable-plugins` and private OpenSSL 1.1.1w source SHA-256 `cf3098950cb4d853ad95c0841f1f9c6d3dc102dccfcacd521d93925208b76ac8` (binary reports OpenSSL 1.1.1w). |

B01 covers explicit 24-byte-key AES-192-GCM data protection while preserving
GCM framing, exporter layout, implicit-IV offsets, nonce/AAD/tag construction,
packet limits and replay limits. B02 covers explicit classic key-method-2
AES-GCM compatibility: default modern offers remain unchanged; classic offers
default to `AES-256-GCM:AES-128-GCM`, permit explicit `AES-192-GCM`, never add
ChaCha20-Poly1305, send `IV_NCP=2` only when the offer contains both
AES-256-GCM and AES-128-GCM, require `DATA_V2` with a peer ID, reject exporter
push flags, and accept `Endpoint.DataCipherFallback` only when no cipher is
pushed and the authenticated key-method-2 `cipher` option matches. When
configured, the explicit fallback is advertised as the key-method-2 options
`cipher`/`keysize` hint without changing the ordered `IV_CIPHERS` offer. A
valid pushed cipher wins; unsupported or duplicate pushed ciphers never fall
back. Repeated `data-ciphers`/`ncp-ciphers` declarations conflict only under
explicit `ClassicKM2`; modern repeated declarations retain prior
last-valid-assignment behavior. The native server accepts an explicit
`Config.DataCiphers` allow-list with the same validation/runtime rules and
detached ownership; server classic mode is still unsupported.

| Qualification check | Command / pinned peer | Result |
|---|---|---|
| Modern AES-192-GCM client to official server, official client to native server, and negative default offers | `TestAES192GCMOpenVPN` with 2.6.23 | **PASS** 13/13 leaf cases in 22.07s: client-to-official TCP/UDP TLS 1.2/1.3 with AES-192-GCM payload before and after rekey; default and AES-256-only offers rejected by an AES-192 official server; official-to-native server TCP/UDP TLS 1.2/1.3 with explicit server allow-list and server-initiated rekey traffic; default native server rejected official AES-192 TCP. |
| Same modern matrix | `TestAES192GCMOpenVPN` with 2.7.9 | **PASS** 13/13 leaf cases in 22.74s with the same coverage. |
| Legacy default-policy rejection and explicit classic KM2 TCP/UDP/rekey/fallback matrix | `TestLegacyCommunityAEADPolicy` with 2.4.12 | **PASS** strict-default protocol rejection plus 15/15 subtests in 74.33s: TCP/UDP AES-256/128/192 traffic and rekey; pushed cipher wins over fallback; NCP-enabled no-`IV_NCP=2` fallback-not-first (`AES-192-GCM:AES-256-GCM`, fallback `AES-256-GCM`) verifies push peer-id without cipher, data before/after rekey, stable identity and no reconnect; non-NCP fallback-not-first and AES-256/AES-192 matching-hint fallback accepted; fallback mismatch, missing `IV_NCP=2` without fallback and no-common-cipher rejected. Fixture logs checked for expected pushes and consistent cipher hint. |
| Legacy explicit classic KM2 matrix | `TestLegacyCommunityAEADPolicy` with 2.5.11 | **PASS** strict-default protocol rejection plus 8/8 subtests in 15.66s: TCP/UDP AES-256, negotiated AES-128, TCP/UDP AES-192, pushed cipher wins over fallback, non-NCP pushed cipher over fallback, and no-common-cipher rejection. |
| Full pinned interop selector | Race-enabled `TestNativeServerOpenVPN*`, Go/example real adapters, `TestAES192GCMOpenVPN`, outbound Control/Data/IPv6/Rekey/TLSAuth/Negotiation/MTU and Community27 epoch suites in private namespace | **PASS** 2.6.23: 20 top-level pass + 1 version-gated skip, 260 leaf pass + 1 leaf skip, 283 PASS / 0 FAIL / 1 SKIP result lines in 175s wall (10/10 `TestNativeServerOpenVPN*` suites; official adapter 4/4 9.99s; Go real adapter 8/8 10.28s; actual example executable 1/1 8.30s; UDPFloat 3/3 18.76s; AES-192 13/13 22.07s; Community27 epoch SKIP). 2.7.9: 21 top-level pass, 262 leaf pass, 286 PASS / 0 FAIL / 0 SKIP result lines in 166s wall (adapter 4/4 9.64s; Go real adapter 8/8 10.28s; example 1/1 7.29s; UDPFloat 3/3 18.92s; AES-192 13/13 22.74s; Community27 epoch pass). All exit 0 with fixture cleanup. |
| Go-to-Go AES-192 and server allow-list/default policy | `TestBasicTCPAndUDPForwarding`, `TestServerExplicitAES192NegotiationRekeyAndDefaultRejection`, `TestServerDataCiphersValidationAndOwnership`, `TestServerRuntimeCipherPolicy` | **PASS** TCP/UDP TLS 1.2/1.3 forwarding; explicit allow-list order, traffic and rekey; default server rejects AES-192; invalid/duplicate allow-lists fail before listener/socket ownership; FIPS runtime modes covered (`off`/`on`/`only`). |
| Focused stress (selectors verified via `-list`: 5+4+13+5+24+5 functions) | `-count=30` no-CGO and `-race -count=20` for crypt/data/tlscontrol/client/profile/server selectors | **PASS** all packages: no-CGO crypt 0.009s, data 0.024s, tlscontrol 0.212s, client 4.173s, profile 0.613s, server 195.764s; race crypt 1.034s, data 1.086s, tlscontrol 1.660s, client 137.221s, profile 3.423s, server 203.474s. Includes exact default offers, FIPS off/on/only, classic validation/fallback/push, wrong-certificate/trust and unsupported-crypto negatives, fixed-AEAD, provider/inspect and profile duplicate policy tests. |
| Full Linux checks (Go 1.26.11 linux/amd64) | `gofmt -l .`, architecture, `CGO_ENABLED=0 go build ./...`, full no-CGO and race `go test ./...`, `go vet ./...`, Python evidence tests, six 5s fuzz targets | **PASS** gofmt clean; architecture 0.086s; no-CGO server 46.031s; race server 52.884s with no race reports; vet clean; Python evidence tests 4+18+32+8 pass; fuzz `profile`/`transport`/`wire`/`control`/`data`/`tlscontrol` all pass (5.1-6.2s each). |
| Full Windows checks (Go 1.27.0 windows/amd64) | architecture, `CGO_ENABLED=0 go build ./...`, `CGO_ENABLED=0 go test -count=1 -timeout 5m ./...` | **PASS** (server 48.342s, client 6.134s; all packages pass). |
| Separate netstack module (Go 1.27.4) | `go mod verify`, gofmt, `CGO_ENABLED=0 go test -timeout 1m ./...`, `go test -race -timeout 1m ./...`, `go vet ./...` | **PASS** no-CGO 1.009s, race 2.036s, vet clean. |
| Paired benchmarks (historical) | `go test ./client ./internal/data ./integrations/sessions -run '^$' -bench 'Benchmark(IdleClient|Reconnect|DataRoundTrip|DiscardUnauthenticated|ManagerStartStop)$' -benchmem -benchtime 500ms -count 3` from clean `cb79873` worktree and `0a36070` | Author-reported on `0a36070`; allocation counts and B/op were unchanged (`IdleClient` 152 allocs, `Reconnect` 54, `DataRoundTrip` 2/3072 B, `DiscardUnauthenticated` 1/1536 B, `ManagerStartStop` 152). Not rerun on this fix because no per-packet data-plane code changed. |

Detached release signatures for both 2.4.12 and 2.5.11 were verified with the
pinned release fingerprint on 2026-12-27; see [Provenance](PROVENANCE.md).
Server-side classic KM2, CBC/obsolete ciphers, TLS below 1.2, automatic
fallback/downgrade and new dependencies remain out of scope.

The external profile record tracks Access Server exports and the pending
authorized provider cases. [Provider and Access Server results](EXTERNAL_INTEROP.md#provider-and-access-server-profiles)

## Interactive authentication qualification (B03-B05)

B03 is an assessment-only **NO-GO**; AES-CBC remains unsupported and
[issue #244](https://github.com/HamedSanaei/openvpn-go/issues/244) remains
open. No cipher registry, packet framing, cryptographic default or profile
policy changed for B03. See the [B03 assessment](B03_AES_CBC_ASSESSMENT.md).
B04/B05 implement static `SCRV1`, dynamic `CRV1`, standalone `INFO_PRE,OPEN_URL`
through the existing `WebAuth` path, and bounded `auth-retry` with `TEMP`
backoff/advance hints.

Qualification was executed on 2026-12-28 on exact code/test head
`a3390f0adffe3cbf1d86e60d55d8472825e2f9fb` (production commit
`b22ea4a9748eee72c7e4e2a25014168f392ea525`; follow-up `a3390f0` only stabilizes
the legacy OPEN_URL fixture's two-second renegotiation timer; baseline
`origin/main` `29d78f5f111e86e242f8ba5d9d0057419bf3c015`). The environment was
WSL2 Ubuntu 26.04 LTS x86_64 (kernel `6.18.33.2-microsoft-standard-WSL2`,
GCC 15.2.0, OpenSSL 3.5.5) with pinned Go 1.26.11, Go 1.27.4 for the separate
netstack module, and Windows Go 1.27.0. Interop peers ran in disposable
`unshare --net --mount --propagation private` namespaces with private mounts;
all certificates, keys, credentials, scripts, addresses and logs were
generated by the tests and removed by test cleanup. No production profile,
provider key or network was used.

| Peer | Binary SHA-256 tested |
|---|---|
| OpenVPN Community 2.6.23 | `5387414f02db20870dfd1f8bfcbfc4ab498a27ca2f1c3d5b03a94110deed1481` |
| OpenVPN Community 2.7.9 | `04816fc1b7350fdd96f3b5ac1717b46e1d346069570fd0b951563ab65aeac50c` |
| OpenVPN Community 2.5.11 | `4498b658ede23d174d3aa06127d46e0e33ed49e9a8f6bc7cc42f13c42498eff4` |
| OpenVPN Community 2.4.12 | `790fc3e20ddfdcf0c7b737930fed0f04a2cc00950744737236e7da3a03574647` |

| Qualification check | Command / pinned peer | Result |
|---|---|---|
| Modern real-peer interactive authentication | `TestInteractiveAuthenticationOpenVPN` with 2.6.23 and 2.7.9 | **PASS** (2.6.23 `8.92s`; 2.7.9 `10.07s`): callbacks gated after verified TLS (wrong CA executes none); static SCRV1 with `auth-token` rekey traffic and one OTP callback; profile `static-challenge`/`auth-retry`; wrong-OTP terminal and `interact`/`nointeract` retry policy; dynamic CRV1 wrong/retry with username change and token rekey; CRV1 terminal/nointeract rejection; `OPEN_URL` success, denied-not-login-completion and insecure URL rejection with `integrations/webauth` origin policy; `TEMP[backoff 1,advance no]` delayed retry; bounded `interact`/`nointeract` credential retry. |
| Legacy real-peer interactive authentication | `TestLegacyInteractiveAuthentication` with 2.4.12 and 2.5.11 | **PASS** 2.4.12: static SCRV1 token rekey, wrong-OTP retry, management `client-auth` CRV1 username-change response and TEMP backoff (`15.61s` including OPEN_URL fixture **SKIP** because 2.4 has no `client-pending-auth`; fixtures plus modern peers cover it). **PASS** 2.5.11: same coverage plus management `client-pending-auth` `OPEN_URL` (`5.16s`, 0 skip). |
| B01/B02 legacy regression | `TestLegacyCommunityAEADPolicy` with 2.4.12 and 2.5.11 | **PASS** 2.4.12: `73.53s`, top-level 2/2 pass, 21 PASS / 0 FAIL / 1 SKIP result lines, wall `90s`. **PASS** 2.5.11: `14.49s`, top-level 2/2 pass, 15 PASS / 0 FAIL / 0 SKIP result lines, wall `21s`. |
| Full pinned modern/A12 selector (race) | `TestNativeServerOpenVPN*`, Go/example real adapters, `TestAES192GCMOpenVPN`, `TestInteractiveAuthenticationOpenVPN`, `TestExpiredTokenAndReauthentication`, `TestDeferredTextAuthentication`, Control/Data/IPv6/Rekey/TLSAuth/Negotiation/MTU and Community27 epoch suites | **PASS** 2.6.23: top-level 23 pass + 1 version-gated SKIP, 308 PASS / 0 FAIL / 1 SKIP result lines, `187s` wall (AES-192 `20.57s`; interactive auth `8.92s`; ExpiredToken `2.22s`; DeferredText `4.21s`). **PASS** 2.7.9: top-level 24 pass, 311 PASS / 0 FAIL / 0 SKIP result lines, `184s` wall (AES-192 `23.02s`; interactive auth `10.07s`; ExpiredToken `2.06s`; DeferredText `6.06s`). All exit 0 with fixture cleanup. |
| Focused stress selectors | `-list` verified 10 `tlscontrol` + 15 `client` + 19 `profile` + 2 `session` functions; `CGO_ENABLED=0 go test -count=30` and `go test -race -count=20` | **PASS** all packages; no-CGO `tlscontrol 30.091s`, `client 4.208s`, `profile 0.814s`, `session 0.022s`; race `tlscontrol 21.209s`, `client 136.616s`, `profile 3.794s`, `session 1.099s`. Includes SCRV1/CRV1/TEMP/OPEN_URL caps, callback gating/cancellation, redaction, profile Parse/Inspect parity, retry budgets/backoff/advance/cancel/close and runtime recovery. |
| Full Linux checks (Go 1.26.11 linux/amd64) | `gofmt -l .`, architecture, `CGO_ENABLED=0 go build ./...`, full no-CGO and race `go test -count=1 ./...`, `go vet ./...`, Python evidence tests, six 5s fuzz targets | **PASS** gofmt clean; architecture `0.064s`; all packages pass (no-CGO server `46.477s`, interop `4.164s`; race client `7.830s`, tlscontrol `2.280s`, server `52.426s`, interop `5.167s`, no race reports); vet clean; Python checks 4+18+32+8 tests pass (`0.001s`/`4.076s`/`9.187s`/`0.456s`); fuzz `profile` `6.134s`, `transport` `6.021s`, `wire` `5.054s`, `control` `5.092s`, `data` `5.055s`, `tlscontrol` `6.023s`, all pass. |
| Separate netstack module (Go 1.27.4) | `go mod verify`, gofmt, `CGO_ENABLED=0 go test -count=1 -timeout 1m ./...`, `go test -race -count=1 -timeout 1m ./...`, `go vet ./...` | **PASS** no-CGO `1.012s`, race `2.043s`, vet clean. |
| Full Windows checks (Go 1.27.0 windows/amd64) | architecture, `CGO_ENABLED=0 go build ./...`, `CGO_ENABLED=0 go test -count=1 -timeout 5m ./...` | **PASS** all packages (server `50.526s`, client `12.775s`, architecture `2.954s`). |
| Paired benchmarks vs `29d78f5` | `go test ./client ./internal/data ./integrations/sessions -run '^$' -bench 'Benchmark(IdleClient\|Reconnect\|DataRoundTrip\|DiscardUnauthenticated\|ManagerStartStop)$' -benchmem` | **PASS allocation parity**: `IdleClient` 167 allocs / 20,692-20,694 B, `Reconnect` 54 allocs / 3,156-3,243 B, `DataRoundTrip` (all ciphers) 2 allocs / 3,072 B, `DiscardUnauthenticated` 1 alloc / 1,536 B, `ManagerStartStop` 167 allocs / 20,052-20,054 B across baseline and current. Wall-clock ns/op moved in both directions when the run order was reversed, including the unchanged `internal/data` package; no allocation or per-packet structural regression was observed. |

B03 makes no code change and does not close #244. B04/B05 use only public
protocol manuals, management/wire documentation and issues #229/#244/#245/#246;
no GPL implementation, fixtures or tests were copied. See
[Provenance](PROVENANCE.md) and [Connection policies](CONNECTION_POLICIES.md#interactive-authentication-and-federation).

## Client live updates (B06)

The [in-memory conformance fixture](../tests/interop/push_update_test.go)
uses standard TLS over the project reliable stream. It checks
`IV_PROTO` bit 12 on initial connection and soft reset, then exercises
route replacement, DNS removal, stale DNS access, forwarding during setup
and rejection of an authentication change. The supported subset and local
failure policy are in [Live route and DNS updates](TUNNEL.md#live-route-and-dns-updates).
This evidence covers a constructed peer only. Stock peer interoperability
and server-side update emission remain unqualified.

## OpenVPN Community 2.7.9

The signed stable reference is tag `v2.7.9` at
`7b60c2aa34992639691e3a2d651fe27301e2e9d5`. The local Linux amd64
peer used OpenSSL 3.0.13 with DCO disabled. CI records the exact TLS
backend of each build and retains both 2.6 peers.
[Official 2.7.9 release](https://github.com/OpenVPN/openvpn/releases/tag/v2.7.9) · [Hardening workflow](../.github/workflows/hardening.yml)

| Scenario | Observed result |
|---|---|
| UDP and TCP, TLS 1.2 and 1.3, certificate and optional password, plain TLS, tls-auth, tls-crypt, or tls-crypt-v2 with and without cookies | All 120 IPv4 traffic cases negotiated exporter derivation and the expected AES-128-GCM, AES-256-GCM or ChaCha20-Poly1305 cipher over classic `DATA_V2`. |
| IPv6 and classic rekey | IPv6 traffic passed over IPv6 UDP. Server-initiated rekey and client-initiated key-ID rollover retained packet traffic. |
| Control and failure cases | Wrong identity, CA and password, cipher mismatch and compression were rejected. Failover and reconnect cases passed. |
| Epoch | Two 2.7.9 reference processes selected `aead-epoch`. The project client passed classic sessions and rejected a forced authenticated epoch push. |

Epoch framing and DCO remain outside the supported profile.
[Epoch evaluation](EPOCH_DATA.md) · [Live tests](../tests/interop/data_test.go)

## Client fragmentation and uncompressed framing

The Linux amd64 lab used Go 1.26.11 in private network and mount
namespaces. It ran
`^(TestUDPFragmentAndStubOpenVPN|TestExpressVPNManualOpenVPN)$` under
the race detector against Community 2.6.23 and 2.7.9. Both versions
passed all eight generic cases and the separate ExpressVPN regression.
The generic cases used generated PKI, normal IP SAN verification,
certificate authentication, TLS 1.3, AES-256-GCM and exporter DATA_V2.

| Outer transport | OpenVPN UDP payload limit | Explicit uncompressed modes tested |
|---|---|---|
| UDP | 600 bytes | No marker, `comp-lzo no`, `compress stub`, `compress stub-v2` |
| UDP, TCP | Fragmentation off | `compress stub`, `compress stub-v2` |

Each case exchanged a small datagram and a 1,400-byte UDP payload in
both directions, then repeated the larger exchange after rekey. The
configured stub was also pushed by the peer. The ExpressVPN test used
generated credentials and its existing certificate-prefix and TLS-auth
policy. These are TUN tests. They do not qualify TAP, compression or
the optional `fragment max mtu` form.
[Peer harness](../tests/interop/framing_test.go) · [Local boundary tests](../internal/session/framing_test.go)

## Proton VPN manual exports

An authorized lab verified all twelve supplied exports over TCP or UDP
with the opt-in provider import. The sessions used TLS 1.3, AES-256-GCM,
TLS exporter key derivation and `DATA_V2`. Gateway traffic and reconnect
passed on every exported candidate. An isolated TUN passed UDP DNS and
HTTPS on both transports. The evidence covers one IPv4 server
and the explicitly provisioned identity. [Import and test details](EXTERNAL_INTEROP.md#proton-vpn)

A separate batch of 13 Country and 12 Secure Core exports passed live
traffic and reconnect using numeric IP SAN verification. UDP DNS and
HTTPS passed in a TUN namespace on both transports in each group.
[Country and Secure Core evidence](EXTERNAL_INTEROP.md#country-and-secure-core-exports)

The sampled Direct TCP profile verified ten consecutive timer-driven
key changes and gateway traffic in one connection, including key-ID
rollover. The probe required authenticated peer traffic on each new key.
[Timed TCP rekey evidence](EXTERNAL_INTEROP.md#timed-tcp-rekey-qualification)

## OpenVPN Access Server 3.2.4

An authorized lab on Ubuntu 26.04 amd64 verified unchanged auto-login
and user-locked exports with plain TLS, tls-auth, tls-crypt and
tls-crypt-v2, plus modern server-locked v2 with explicit password-only
policy and tls-crypt-v2, over TCP and UDP. All 18 base cases passed
private IPv4 traffic and reconnect with TLS 1.3, AES-256-GCM, TLS
exporter and DATA_V2. Six further focused cases passed with
AES-128-GCM, ChaCha20-Poly1305 or TLS 1.2. The opt-in importer requires
administrator-confirmed server identity. Two client-initiated UDP
rekeys passed; accelerated TCP rekey failed to preserve traffic.
A follow-up verified two fresh DNS-hostname export cases and four
public-chain TLS proxy cases, with four wrong-name rejections before
forwarding. Direct AS IPv6 transport is outside the vendor's current
support; inner IPv6 was not qualified on this lab.
This is scoped qualification, not full Access Server certification.
[Detailed evidence, reproduction and remaining modes](ACCESS_SERVER.md).

## Experimental native server slices (A02–A12)

The `server` package provides a bounded, multi-client TLS-mode OpenVPN server
over a caller-owned TCP listener or UDP socket (experimental; production
qualification and the optional adapter/embedding and reproducibility
layers described below remain scoped to the recorded evidence).

**Deliberate lifecycle evolution from A02/A03 to A04–A06:**
- `Server.Start` now runs persistently until parent `ctx` cancellation,
  `Server.Close()`, or an unrecoverable transport/tunnel error instead of
  returning when the first session exits.
- The historical A02 15-second global one-shot admission window is replaced by
  bounded persistent admission: each candidate handshake and rekey retains a
  bounded per-candidate timeout (default 8 s), finite pending handshakes
  (`MaxPending`), global pre-verification UDP crypto rate limiting, and
  stateless UDP cookies (`CookieAuto`/`CookieForced`).
- Fixed-address configuration (`ClientIP`/`ClientIPv6`) preserves a single
  usable slot (`MaxSessions` defaults to 1; explicit `MaxSessions` exceeding
  allocatable pool slots fails closed with `ErrConfig`).
- `TunnelMTU` is capped by the fixed transport frame budget
  (`transport.DefaultPacketSize - data.Overhead` = 16360; min 68 IPv4 / 1280
  IPv6).
- `Config.Authenticate` may be called concurrently across independent initial
  and soft-reset rekey handshakes and must be concurrency-safe; the borrowed
  `tunnel.PacketConn` must honor context cancellation (a stalled shared host
  tunnel device is a shared resource limitation).

**A07–A09 additions:**
- A07 validates length, IHL, payload length, MTU and exact assigned-source
  ownership only after authenticated decryption and replay checking;
  packet-local failures increment per-session drop counters without terminating
  the session. Outbound packets route by the currently registered destination
  owner through bounded nonblocking queues; old/closing sessions cannot accept
  enqueues and leases are released only after worker exit. A closed-owner
  rejection after route selection is counted once as a server-level route
  miss and never mutates the finalized session counters or redirects to a new
  lease owner. Host packets newly supplied after a destination address is
  reused have no previous-session identity and cannot be distinguished by the
  library (host routing remains caller-owned).
- A08 adds `Config.Routes`, `Config.DNS`, `RedirectIPv4` and `RedirectIPv6`.
  Options are validated and detached at construction time before transport
  ownership transfer; route metrics are bounded to the interoperable signed
  32-bit range (`0..2147483647`), and metric-bearing IPv6 routes with no
  explicit gateway are normalized once to the assigned numeric IPv6 gateway
  (stock OpenVPN does not accept the IPv4-only `vpn_gateway` token for IPv6).
  `PUSH_REPLY` output is deterministic from typed tunnel settings, uses legacy
  or modern DNS directives as appropriate, and uses bounded continuation (at
  most 16 NUL-terminated parts, 1024 bytes per encoded command including
  marker and NUL, aggregate command budget) with conservative worst-case
  numeric gateway sizing. Duplicate `PUSH_REQUEST` resends the identical
  sequence; raw option strings are not accepted.
- A09 adds detached `Server.Sessions()` snapshots (pending/active/closing
  lifecycle records, stable local session ID, online state, assigned addresses,
  monotonic RX/TX plaintext packet/byte counters and fixed drop counters),
  `Server.Stats()` server-level tunnel/route/callback counters, targeted
  `DisconnectSession`/`DisconnectUser`, a caller-owned context-aware
  `SessionPolicy` hook checked on initial admission and on rekey before new keys
  are installed, and a panic-safe exactly-once `OnSessionClosed` final callback
  delivered outside internal locks after worker join and queue accounting.
  Policy results are fail-closed on pre/post context cancellation (late success
  cannot authorize a canceled candidate), and observed cancellation prevents
  new rekey key promotion. Final session accounting is immutable after snapshot
  production. Policy persistence, quota/expiry decisions and aggregation remain
  caller-owned.

**A10 addition (opt-in UDP source-endpoint migration):**
- `Config.AllowUDPFloat` defaults to `false`, preserving endpoint-pinned UDP
  behavior; `NewTCP` rejects `true` with `ErrConfig` before taking listener
  ownership. Only established active UDP DATA_V2 AEAD sessions on a UDP server
  are eligible. Unbound DATA_V2 frames enable candidate handling only when
  Float is enabled and never enter initial handshake admission, cookie or
  pre-auth budgets. Support covers UDP source-port and source-IP changes for
  IPv4, IPv6 and dual-stack sockets where supported by the caller-owned socket;
  host networking remains caller-owned.
- The Peer-ID header is only an O(1) `byPeerID` lookup hint, never
  authentication. Cheap checks reject malformed/unsupported/oversized wire
  frames, invalid remotes, unknown/unsupported Peer-IDs, inactive/closing/TCP
  sessions and occupied endpoints before packet copy. Candidates pass an
  independent server-wide token bucket using the configured admission rate and
  burst, are copied into one private per-session candidate slot (at most one
  queued plus one in-flight in the existing inbound worker; no new goroutine)
  and expire after one second. The bound is token-bucket admitted candidates,
  finite candidate age and the per-session queue/in-flight limit, not an
  instantaneous global cryptographic cutoff. With the maximum 4096 sessions,
  retained candidate packet bytes are bounded by two 16 KiB transport-limit
  packets per active session (128 MiB excluding address/channel/allocator
  overhead); slots are not preallocated packet buffers.
- The existing inbound worker schedules fairly between ready bound traffic and
migration candidates: after processing a candidate (accepted or rejected), an
already-ready ordinary bound frame gets one deterministic opportunity before the
next candidate, while candidate-only progress continues nonblocking. The worker,
while holding `dataPlane.mu`, performs a single
  `Channel.OpenOwned` and requires the actual current cryptographic generation,
  a strictly newer packet ID than the current authenticated high-water mark,
  within the key packet limit, and either exact OpenVPN keepalive or valid
  assigned-source inner IP plaintext. Replayed or older unseen IDs, pending or
  retiring generations, wrong cryptographic generations, malformed/spoofed or
  oversized payloads and collisions are rejected without early-rekey buffering,
  endpoint changes, liveness refresh or session-local counter mutation. A valid
  current-generation packet may migrate while a rekey is pending; pending and
  retiring generations cannot migrate. Authorizing IP plaintext migrates first,
  then forwards once through the existing `finishInbound` path and counts RX
  only after a successful tunnel write; exact keepalive authorizes migration
  without RX/TX payload accounting. Rejected candidates increment
  `UDPFloatDrops` once and never bill session payload counters.
- Endpoint commit is serialized under the documented lock order
  `dataPlane.mu -> Server.sessionsMu -> udpDispatcher.mu`, rechecks exact
  session registry/byPeerID identity, active state, contexts, dispatcher
  ownership, stopped peers and collisions, updates the existing `udpPeer`
  object/queue/mux/control identity rather than replacing it, and never evicts
  another active, pending or closing owner (including same-user
  `DuplicateAllow`). Endpoint lookup and bounded enqueue are synchronized under
  `dispatcher.mu`, outbound writes snapshot the synchronized destination before
  socket I/O without holding `dispatcher.mu`, in-flight old-endpoint writes may
  finish, and `stop`/`enqueue`/`release` prevent late enqueue/panic and remove
  only a mapping still pointing to the exact peer with no tombstones/history.
  Closing or canceled sessions stop accepting candidates, drain queued and
  in-flight candidates and account cleanup before the immutable final snapshot
  and callback; the endpoint remains reserved through the existing worker-join
  and peer-close boundary.
- Session identity, `ConnectedAt`, UserID, PeerID, inner leases, keys, replay
  state, control state, rekey lifecycle, reservations and accounting are
  preserved. Subsequent control/data/rekey writes use the new endpoint with no
  control-only migration protocol. `ServerStats` adds `UDPFloatChecks`
  (attempted migration AEAD openings), `UDPFloatMigrations` (successful
  endpoint changes) and `UDPFloatDrops` (rejected candidates), all server-level
  and never attributed from an unauthenticated Peer-ID.
- Security limitation: DATA_V2 authenticates the packet/header, not the outer
  UDP source address. A fresh valid unseen packet proves the cryptographic
  session, not independent return-path reachability; there is no proprietary
  path challenge and no general protection claim against on-path relays. A
  legitimately newer packet may migrate back to a previously used endpoint.
  Client-side server-endpoint migration, TCP migration, client transport
  changes, multipath, simultaneous endpoints, NAT/firewall control, epoch,
  persistent migration history, database/schema changes and new session
  goroutines are out of scope. Go tests: `TestUDPFloat*` in
  [server/float_test.go](../server/float_test.go); official test:
  `TestNativeServerOpenVPNUDPFloat` in
  [tests/interop/float_test.go](../tests/interop/float_test.go).

**Historical A02/A03 baseline:** A02 introduced a single-session plain-control
IPv4 subnet slice with 1500-byte MTU and matched-soft-reset disconnect. A03
added opt-in inbound authentication modes (`CertificateOnly`,
`CertificateAndPassword`, `OptionalCertificateAndPassword`, `PasswordOnly`),
additive leaf pins, construction-time CRL snapshots, optional explicit
client-purpose checks, and bounded `AUTH_FAILED` flush/peer-close handling
(250 ms budget, 4096-byte discard). A04–A06 extend this baseline with dynamic
IPv4/IPv6 pools (`subnet`, `net30`, `p2p`, dual-stack), `tls-auth`/`tls-crypt`/
`tls-crypt-v2` + stateless cookies, duplicate-identity policy
(`DuplicateReject`/`DuplicateAllow`), immutable rekey identity continuity, and
independent multi-client keepalive/rekey/rollover. A07–A10 add authenticated
routing/source-ownership validation, typed pushed configuration with bounded
continuation, session accounting/targeted disconnect/policy hooks, and opt-in
authenticated UDP source-endpoint migration. Classic key method 2, DATA_V1,
compression, server epoch framing, client-side/TCP/multipath migration,
continuous CRL reload, host route/DNS application, embedded panel/database
policy and production capacity qualification remain excluded.

Local tests exercise constructor validation, exactly-once ownership, Close
before/during Start, canceled admission, stalled TCP, pending UDP, failed TLS
candidate retry (wrong client CA, no certificate, expired certificate and
server-only EKU), key-method/push bounds, first-reset retention, duplicate and
out-of-window reliable control, stalled write/dead-peer expiry, blocked
borrowed tunnel reads/writes, matched soft-reset shutdown, invalid/spoofed/
IPv6 data rejection while a session remains active, bounded queue isolation
and lease reuse, typed push validation/continuation (including metric bounds
and implicit IPv6 gateway normalization) and duplicate requests, dual-stack
accounting and rekey continuity, stale selected-owner rejection without
post-final counter mutation, concurrent snapshots/disconnect, policy
admission/rekey cancellation and disable races, canceled rekey promotion
rejection, callback panic isolation and final snapshots. A10 tests cover
IPv4/IPv6/dual-stack source-port and source-IP rebinding and rebind-back,
stable session/UserID/PeerID/leases/`ConnectedAt` and cumulative accounting,
disabled pinning and TCP rejection, fresh-IP/keepalive-only authorization,
replay/older unseen IDs/packet-limit/zero-ID, pending/retiring/wrong
cryptographic generation and rekey rollover, malformed/invalid/spoofed/
oversized plaintext, active/same-user collisions, stale/reused Peer-ID,
cancellation/shutdown candidate drain before final callback, endpoint
reservation through worker join, outbound write destination snapshot and
in-flight old writes, stop/enqueue races, independent token budget before
copy, no pending/verified-IP pollution and active-session isolation.

The official-client-to-Go-server harness is `TestNativeServerOpenVPN*`,
including `TestNativeServerOpenVPNPushConfiguration`,
`TestNativeServerOpenVPNAccountingAndDisconnect` and
`TestNativeServerOpenVPNUDPFloat`, in
[tests/interop/server_test.go](../tests/interop/server_test.go) and
[tests/interop/float_test.go](../tests/interop/float_test.go). Run them with
`OPENVPN_INTEROP_BIN` and `OPENVPN_INTEROP_VERSION` set to a verified
Community 2.6.23 or 2.7.9 executable on Linux with TUN and network namespace
support. Observed on 2026-12-25 against production code commit `9d71123`
in an isolated
`unshare --net` Ubuntu x86_64 namespace with `lo` up and `/dev/net/tun`
available:

| Peer | Executable SHA-256 | Options | Result |
|---|---|---|---|
| Community 2.6.23 (OpenSSL 3.5.5) | `5387414f02db20870dfd1f8bfcbfc4ab498a27ca2f1c3d5b03a94110deed1481` | `--disable-dco`, plain outer control, certificate-only, classic DATA_V2 | 12/12 passed in 16.02s (race detector): TCP and UDP, TLS 1.2/1.3, AES-256-GCM/AES-128-GCM/CHACHA20-POLY1305, bidirectional IPv4 payloads. Untrusted-client wrong-CA negative test passed on TCP and UDP. |
| Community 2.7.9 | `04816fc1b7350fdd96f3b5ac1717b46e1d346069570fd0b951563ab65aeac50c` | `--disable-dco`, plain outer control, certificate-only, classic DATA_V2 | 12/12 passed in 15.84s (race detector): TCP and UDP, TLS 1.2/1.3, all three AEAD ciphers, bidirectional IPv4 payloads. Untrusted-client wrong-CA negative test passed on TCP and UDP. |

On code commit `9571ec3` in the same isolated Linux host, `TestNativeServerOpenVPNAuth` passed all 16
positive combinations per pinned client (2.6.23 and 2.7.9): certificate+password,
optional certificate+password with and without certificate, and password-only
over TCP/UDP and TLS 1.2/1.3 with AES-256-GCM, with bidirectional IPv4 payloads.
Wrong-password (generic `AUTH_FAILED` after key-method response), required
missing-certificate and optional-mode missing-certificate-with-pin rejection
passed for TCP/UDP on both versions; explicit pin mismatch and revoked-client
CRL denial passed for TCP/UDP on both versions. Negative auth cases use TLS
1.3; positive auth cases cover both TLS 1.2 and 1.3. On the same head,
outbound Go client to pinned stock-server regressions passed under `-race`
for 2.6.23 (`Control/Data/DataRekey/TLSAuthVariants/NegotiationPolicy`, 31.10s)
and 2.7.9 (including `Community27EpochPolicy`, 26.05s).

On 2026-12-26 in the same isolated `unshare --net` Ubuntu x86_64 namespace on
code commit `9a7808deffc5a0ad029ef27bca0f91e86c7a099f` with Go 1.26.11
and `-race`, the combined inbound (`TestNativeServerOpenVPN*`) and outbound Go
client regression suite passed against both pinned Community peers, including
the `TestCommunity27EpochPolicy` cases on 2.7.9:

| Peer | Executable SHA-256 | Inbound leaf scenarios | Outbound leaf scenarios | Top-level suites | PASS log lines | Result |
|---|---|---|---|---|---|---|
| Community 2.7.9 | `04816fc1b7350fdd96f3b5ac1717b46e1d346069570fd0b951563ab65aeac50c` | 63/63 pass (8/8 suites) | 170/170 pass (8/8 suites) | 16/16 pass | 251 PASS, 0 FAIL, 0 SKIP | PASS in 97.997s (test package; 103s wall). |
| Community 2.6.23 | `5387414f02db20870dfd1f8bfcbfc4ab498a27ca2f1c3d5b03a94110deed1481` | 63/63 pass (8/8 suites) | 168/168 applicable pass (7/7 applicable suites; 1 version-gated skip) | 15/15 applicable pass; 1 skip | 248 PASS, 0 FAIL, 1 SKIP | Applicable suites PASS in 103.875s (test package; 105s wall). |

Counts are separated as follows: top-level suites are the
`go test -run` test functions; leaf scenarios are tests with no child
subtests, each counted once; PASS log lines additionally include parent group
lines emitted after their children pass. A skipped test is never counted as
passed. On 2.7.9 there are 233 PASS leaf scenarios (63 inbound + 170 outbound);
on 2.6.23 there are 231 PASS leaf scenarios plus one version-gated SKIP leaf.

Inbound coverage is 63/63 leaf scenarios across 8/8 suites: 12/12 cert-only
transport/TLS/cipher combinations, 2/2 untrusted-client rejections, 16/16
positive and 6/6 negative auth-mode cases, 4/4 pin/CRL policy denials, 10/10
outer control protection and forced-cookie modes (UDP/TCP ×
`plain`+`CookieForced`, `tls-auth`, `tls-crypt`, `tls-crypt-v2` non-cookie,
`tls-crypt-v2`+`CookieForced`), 8/8 pool/topology/rekey leaf cases
(concurrent dual-stack dynamic pool verifying parsed `PUSH_REPLY`
addresses/topology with bidirectional IPv4 and IPv6 payloads, disconnect
isolation and lease reuse; IPv6-only dynamic pool with bidirectional IPv6
payload; `net30` and `p2p` topologies with parsed push configuration; UDP/TCP
peer-initiated `--reneg-sec 2` and UDP server-initiated `tls-crypt` in-session
data-channel rekey with strictly one `Initialization Sequence Completed` and
bidirectional traffic before/after; and rekey identity-mismatch
`AUTH_FAILED` teardown), 3/3 typed push configuration cases (official parsed
typed routes including a metric-bearing IPv6 route with no explicit gateway
receiving the assigned numeric gateway, DNS/redirect, an isolated full-exec
route initialization check where the stock peer logged the numeric gateway and
installed the route with metric 17 in the isolated network namespace, and
modern DNS with multi-part continuation including the corrected IPv6 route,
each with bidirectional IPv4/IPv6 payloads), and 2/2
accounting/targeted-disconnect cases on TCP/UDP (same-user concurrent official
sessions plus a separate identity, exact RX/TX payload accounting, targeted
session disconnect isolation, per-user revocation leaving the other identity's
traffic intact, and exactly-once final callbacks).

Outbound coverage on 2.7.9 is 170/170 leaf scenarios across 8/8 suites:
`TestControlOpenVPN26` (25 leaf scenarios; 27 PASS log lines including its
top-level and parent `authentication` group line),
`TestDataOpenVPN26` (120), `TestDataIPv6OpenVPN26` (1),
`TestDataRekeyOpenVPN26` (2), `TestTLSAuthVariantsOpenVPN26` (8),
`TestNegotiationPolicyOpenVPN26` (5 leaf scenarios; 7 PASS log lines including
its top-level and parent `optional_transport_hints` group line),
`TestNativeUDPFrameLimitInAuthenticatedMTU` (7), and
`TestCommunity27EpochPolicy` (2). The earlier per-suite listing of 23 for
`TestControlOpenVPN26` and 4 for `TestNegotiationPolicyOpenVPN26` counted
4-space result lines (including the parent group lines and omitting deeper
nested leaf cases); the leaf totals reconcile to 170 as listed here. On
2.6.23 the same 7 applicable outbound suites pass 168/168 applicable leaf
scenarios; `TestCommunity27EpochPolicy` is a single version-gated SKIP leaf
requiring 2.7.9 and is not counted as a 2.6.23 pass, so the 2.6.23 log has
248 PASS lines and 1 SKIP line. `TestLegacyCommunityAEADPolicy` also reports
SKIP on this host because the pinned OpenVPN 2.4.12/2.5.11 reference binaries
are not installed; it is not counted as a pass. Earlier A04–A06 P2 validation
added deterministic TCP/UDP early-rekey ordering and replay checks, genuine
sealed client-reset and wrapped-key admission fixtures, bounded token-bucket
and IP-table isolation checks, and race-clean supervisor/rekey-denial
lifecycle coverage. Review-follow-up stress on the corrected code also
repeated the new metric/gateway test 30 times without CGO and 20 times under
`-race`, the stale-route final-accounting regression 30 times without CGO and
20 times under `-race`, and the canceled-ready-rekey regression 30 times
without CGO and 20 times under `-race`; all passed.

The test profiles use `--disable-dco`, `--ifconfig-noexec`, `--route-noexec`
with disposable TUN addresses configured from parsed, verified `PUSH_REPLY`
assignments. A11/A12 (the optional Linux adapter/embedding contract and
server interoperability qualification matrix) are delivered separately below;
server epoch framing, client-side/TCP/multipath migration and production server
qualification remain outside those slices. A skipped run is not evidence of
interoperability.

`TestNativeServerOpenVPNUDPFloat` drives the same stock OpenVPN client process
through an isolated UDP relay that switches only the relay's server-facing
source port (fresh payload authorization) and then source address and port
(OpenVPN keepalive authorization), followed by a later server-initiated
in-session rekey, all over one connection/session. It verifies exact cumulative
RX/TX accounting across before/after payloads, stable session ID/user/PeerID/
leases/`ConnectedAt`, one `Initialization Sequence Completed`, no
`SIGUSR1`/restart, no session replacement, and exactly-once final cleanup.
Observed on 2026-12-26 against Go 1.26.11 with the isolated relay and forced
cookies in the `unshare --net` Ubuntu x86_64 lab:

| Peer | Executable SHA-256 | Modes | Result |
|---|---|---|---|
| Community 2.6.23 | `5387414f02db20870dfd1f8bfcbfc4ab498a27ca2f1c3d5b03a94110deed1481` | Plain, `tls-crypt`, `tls-crypt-v2` (all `CookieForced`): fresh payload + keepalive migration + later rekey | 3/3 modes passed in 18.45s (fresh payload/cumulative accounting/identity, keepalive no payload billing, later rekey, final cleanup). |
| Community 2.7.9 | `04816fc1b7350fdd96f3b5ac1717b46e1d346069570fd0b951563ab65aeac50c` | Plain, `tls-crypt`, `tls-crypt-v2` (all `CookieForced`): fresh payload + keepalive migration + later rekey | 3/3 modes passed in 18.91s (fresh payload/cumulative accounting/identity, keepalive no payload billing, later rekey, final cleanup). |

The full A10 combined inbound/outbound interop regression rerun with
`TestNativeServerOpenVPNUDPFloat` included under `-race` passed against both
pinned peers: 2.7.9 reached 17/17 top-level suites (66/66 inbound leaf cases
across 9/9 suites plus 170/170 outbound leaf cases), 255 PASS log lines,
0 FAIL, 0 SKIP, package 116.547s (120s wall); 2.6.23 reached 16 applicable
top-level suites plus 1 version-gated `TestCommunity27EpochPolicy` SKIP
(66/66 inbound leaf cases across 9/9 suites plus 168/168 applicable outbound
leaf cases), 252 PASS log lines, 0 FAIL, 1 SKIP, package 122.861s (125s wall).

### A11–A12 optional adapter and qualification status

The native server remains experimental. The statuses below distinguish
executed evidence from unavailable prerequisites and out-of-scope behavior; a
skipped, zero-match or unrun case is never counted as supported. Executed
evidence is recorded in detail in
[A11/A12 native server adapter and qualification](evidence/a11-a12-server-adapter-2026-12-26.md).

| Area | Test / command | Status |
|---|---|---|
| A11 adapter validation and unsupported platforms | `TestInvalidConfig`, `TestUnsupportedPlatform` (Windows non-Linux build) | **PASS** |
| A11 packet boundaries, MTU rejection and no retention | `TestPacketBoundariesAndNoRetention`, `TestPacketWriteResultShortWrite` | **PASS** |
| A11 cancellation, concurrent close and rollback | `TestPacketContextCancellationAndClose`, `TestConcurrentCloseAndPacketOperations`, `TestRunRejectsInvalidTunnelAndReleasesOwnedSocket` | **PASS** |
| A11 real privileged Linux TUN | `OPENVPN_TUN_TEST=1` `TestLinuxTUNPacketConn` in isolated private network/mount namespace | **PASS** (race 0.04s; IPv4/IPv6 create/read/write, exclusive duplicate refusal, `%` template rejection tables and unrelated-loopback preservation; no production privilege claim) |
| A11 adapter repeat/race stress | `go test -count=30 ./integrations/tun`; `go test -race -count=20 ./integrations/tun` | **PASS** (count=30: 3.312s; race count=20: 3.585s (pinned Go 1.26.11 WSL)) |
| A11 embedding example | `go test ./examples/server` defaults/validation/rollback plus `TestNativeServerExampleExecutableAdapter` (actual built executable through real TUN, parsed push/MTU/cipher/TLS, bidirectional echo, SIGTERM/join, TUN/listener release and cleanup) | **PASS** (UDP dual-stack executable case: 2.6.23 10.68s, 2.7.9 12.25s race) |
| A11 official client → Go server through real TUN adapter | `TestNativeServerOpenVPNAdapter` (UDP4/TCP4/UDP6/TCP6 outer, parsed push/topology/MTU/cipher/TLS assertions, dual-stack inner echo, controlled disconnect/final snapshot) | **PASS** 4/4 subtests on Community 2.6.23 (9.85s race) and 4/4 on Community 2.7.9 (9.54s race) |
| A11 Go client → Go server through real TUN adapters | `TestNativeServerGoClientRealAdapter` (UDP4/TCP4/UDP6/TCP6 outer × TLS 1.2/1.3, ControlInfo cipher/TLS/format assertions, IPv4/IPv6 inner echo, final `InboundQueueDrops` comparison) | **PASS** 8/8 subtests (10.27s race on the 2.6.23 run; 10.30s on 2.7.9; peer-independent) |
| A12 official client → Go server pinned matrix | 10 `TestNativeServerOpenVPN*` suites including real adapter and `TestNativeServerOpenVPNUDPFloat` | **PASS** Community 2.6.23: 10/10 suites, 70/70 leaf scenarios; Community 2.7.9: 10/10 suites, 70/70 leaf scenarios |
| A12 Go client → official server pinned matrix | `TestControlOpenVPN26`, `TestDataOpenVPN26`, `TestDataIPv6OpenVPN26`, `TestDataRekeyOpenVPN26`, `TestTLSAuthVariantsOpenVPN26`, `TestNegotiationPolicyOpenVPN26`, `TestNativeUDPFrameLimitInAuthenticatedMTU`, `TestCommunity27EpochPolicy` | **PASS** Community 2.6.23: 7/7 applicable suites, 168/168 leaves, `TestCommunity27EpochPolicy` version-gated **SKIP**; Community 2.7.9: 8/8 suites, 170/170 leaves |
| A12 combined selector result | Race-enabled selector including runnable-example case, pinned peers, opt-in isolated network+mount namespace | **PASS** 2.6.23: 19 top-level pass + 1 version-gated skip, 247 leaf pass + 1 skip, 267 PASS / 0 FAIL / 1 SKIP result lines (155s wall); 2.7.9: 20 top-level pass, 249 leaf pass, 0 fail, 0 skip, 270 PASS result lines (148s wall) |
| A10 final official UDP Float rerun | `TestNativeServerOpenVPNUDPFloat`, plain/`tls-crypt`/`tls-crypt-v2` with forced cookies on exact A11/A12 head | **PASS** 3/3 modes each: 2.6.23 18.57s race; 2.7.9 18.56s race |
| A10 focused stress | `CGO_ENABLED=0 go test -count=30 -run '^TestUDPFloat' ./server`; `go test -race -count=20 -run '^TestUDPFloat' ./server` | **PASS** (count=30: 119s / 1650 PASS lines; race count=20: 86s / 1100 PASS lines, pinned Go 1.26.11 WSL) |
| Go-to-Go core regression | `CGO_ENABLED=0 go build ./...`, full no-CGO/race `go test ./...`, `go vet`, architecture, six fuzz smoke targets; separate netstack module | **PASS** (pinned Go 1.26.11 WSL no-CGO server 40.622s, race server 43.286s, adapter stress 3.312/3.585s, netstack Go 1.27.4 1.010s; Windows Go 1.27.0 no-CGO full tests passed with server 46.044s) |
| Legacy Community 2.4.12/2.5.11 | Historical distinct key-derivation/epoch peers were not installed during the A11/A12 run; separately qualified under B01/B02 above | **PASS** in B01/B02 qualification (see [Explicit AES-192-GCM and classic KM2 qualification](#explicit-aes-192-gcm-and-classic-km2-qualification-b01b02)); strict default remains fail-closed |
| Optional external tooling | Xray egress, OpenVPN 3 differential, external load/profile/Access Server peers require binaries or authorized lab inputs not present in the A11/A12 run | **NOT RUN / SKIP** (outside A11/A12 acceptance; not counted) |
| TAP, client-side/TCP/multipath endpoint migration, compression, DATA_V1, persistent migration history, production capacity | — | **UNSUPPORTED** (deliberately out of scope) |
| 3x-ui panel code or database/schema changes | Documentation-only embedding contract in [integration contract](INTEGRATIONS.md#embedding-the-native-openvpn-server-in-a-management-panel) | **UNSUPPORTED** (deliberately untouched) |

The Linux adapter creates only a fresh exclusive nonpersistent Layer 3 TUN
interface and owns only its descriptor. The embedding application owns address,
MTU/link state, routes, DNS, NAT/forwarding, firewall, privilege provisioning
and cleanup. Host packets supplied after an address is reused carry no
previous-session identity; routing/NAT/conntrack remnants remain the
application's responsibility. The SDK provides no panel database, account
store, quota/expiry scheduler, production capacity claim, listener hot handoff
or session restoration.

## Evidence records

M2 passed all 20 baseline control scenarios over TLS 1.2, with
`AES-256-GCM` selected. A focused TCP case passed over TLS 1.3. The suite
also passed UDP loss and reordering and rejection of wrong server names,
wrong CAs and wrong passwords. The test peer was built from the signed
2.6.23 release archive on Ubuntu 24.04 amd64 with OpenSSL 3.0.13 and DCO
disabled. It ran in a disposable loopback-only network namespace.
[Interop suite](../tests/interop/control_test.go) · [Test instructions](../tests/interop/README.md)

M3 passed a UDP payload exchange in both directions through the client
packet API and the server's Linux TUN interface in all 120 IPv4 matrix cases.
A focused case passed IPv6 tunnel traffic over IPv6 UDP. A UDP tls-crypt-v2
case exercised server-initiated rekey. A TCP tls-auth case exercised
eight client-initiated rekeys, including key ID 7 to 1, with a UDP payload
exchange through every generation. Both rekey cases used TLS 1.3,
`AES-256-GCM`, certificate-plus-password authentication and server-issued
authentication tokens. The same signed reference build was used.
[Data and rekey suite](../tests/interop/data_test.go)

The Go TLS exporter matched all 256 bytes from OpenSSL 3.0.13 in
verified TLS 1.2 and 1.3 sessions. [Exporter test](../tests/interop/exporter_test.go)

M4 passed ten generated profile cases with OpenVPN Community 2.6.23 on
Ubuntu 26.04 LTS amd64 using OpenSSL 3.5.5 and DCO disabled. The source
archive matched the SHA-256 recorded for M2. Each of the five control
scenarios negotiated `AES-256-GCM` with certificate-plus-password
authentication. UDP used inline material and TLS 1.2. TCP used external
material, connection blocks and TLS 1.3. The test server observed no
password submission after rejection of an exact name or a SAN under
name-prefix policy. An accepted prefix and SAN reached password
verification and a wrong password produced a redacted terminal error.
[Profile suite](../tests/interop/profile_test.go) · [Test instructions](../tests/interop/README.md)

M5 used the same OpenVPN 2.6.23 Linux amd64 build as M4. A silent
UDP endpoint timed out before the client connected to a TCP server.
The test stopped that server, verified traffic through a UDP fallback
with a different certificate identity, restarted the TCP server, and
verified traffic after switching back. Each session negotiated TLS 1.2 and
`AES-256-GCM`. The test captured the actual SNI in each ClientHello.
The initial link rekeyed with server-issued token support. The UDP
fallback accepted the original password through its independent verifier.
Wrong identity, CA and password checks stopped after one attempt.
[Failover and reconnect suite](../tests/interop/failover_test.go)

M6 reran the full suite for 2.6.23 and added 2.6.22
(`c9b790f5b9e8ebca5da38c22f479c31bb8d33686`) with the same isolated
Linux amd64 harness and OpenSSL 3.5.5. Both passed the 120 IPv4 traffic
cases and focused IPv6, rekey, profile, failover and negative cases.
The additional tests passed four HMAC digests on both transports,
including bidirectional and reversed key directions. Both builds also
rejected a compression push and cipher mismatch and honored `ping-exit`.
The M6 traffic matrix covers the listed 2.6 peers. [OpenVPN 2.6.22 release](https://github.com/OpenVPN/openvpn/releases/tag/v2.6.22) · [New cases](../tests/interop/hardening_test.go)

The Linux M7 adapter passed an IPv4 TCP/UDP echo through stock Xray
26.10.21 and the authenticated OpenVPN TCP tunnel before and after
restarting the peer. The test also checks canceled forwarding and
failure of an Xray outbound bound to a missing interface. The target
3x-ui checkout accepted the outbound JSON through its config validator.
[Pinned integration](adr/0007-xray-linux-egress.md) · [Live test](../tests/interop/xray_test.go)

Record the server release and commit, archive or image digest, OS and
architecture, TLS backend and build, scenario, transport, identity policy,
authentication, observed TLS version/cipher/data format, fixture revision and
result. Use an immutable image digest once the harness has built the server.
Only a passing record supports a compatibility claim. Reassess the server pin
before certifying a release. [Interop harness plan](../tests/interop/README.md)


> **2026-11-29 follow-up:** A separate two-host Access Server 3.2.4 exploratory run covered UDP/TCP, AES-128/256-GCM, forced UDP rekey, reconnect/data exchange, and TLS-proxy identity checks. It used Go 1.27.4 rather than the pinned Go 1.26.11 and is therefore recorded as exploratory, not as the final release gate. See [the detailed evidence report](evidence/server-side-load-and-interop-2026-11-29.md).

### 2026-12-14 pre-beta MTU and rekey qualification

Executed on exact clean Go code commit `11a45c3dda7988a58835d24cb49bdf9ee72d7791`
(clean working tree, Linux/amd64 WSL2 `6.6.114.1-microsoft-standard-WSL2`,
pinned Go `1.26.11`, `-race`) in isolated loopback network namespaces
(`unshare -Urn`) against both signed Community reference builds (OpenSSL 3.0.13,
DCO disabled):

- OpenVPN Community **2.6.23** (executable SHA-256
  `e73349a42fe1c8630ace00cc75b6e6e5c86c65981fe5ae2cd3ab1c680611ed52`)
- OpenVPN Community **2.7.9** (executable SHA-256
  `c7bffd3b7b4e5c8ae9c2c5958b65121fd429b6c3b8a9ce4060c766c8c00e0994`)

Reproducible live command:

~~~sh
OPENVPN_INTEROP_BIN="$PEER" go test -race -v -count=1 -timeout 3m ./tests/interop \
    -run '^(TestDataIPv6OpenVPN26|TestDataRekeyOpenVPN26|TestNativeUDPFrameLimitInAuthenticatedMTU|TestFailoverReconnectOpenVPN26)$'
~~~

#### Live classic `DATA_V2` results (exact commit `11a45c3dda7988a58835d24cb49bdf9ee72d7791`)

All live tests below exercise classic `DATA_V2` with TLS exporter derivation
and verify actual bidirectional payload bytes (not lengths or counters alone):

| Live test / subcase | Scope verified | 2.6.23 | 2.7.9 |
|---|---|---|---|
| `TestNativeUDPFrameLimitInAuthenticatedMTU/udp_implicit` | UDP default MTU 1,500 (`serverMTU=1500`); `ControlInfo.Tunnel.MTU == MaxTunnelPacketSize == 1500`; bidirectional N-byte echo; outbound N+1 drop (`PacketDrops` +1, non-delivery to peer); N-byte recovery | PASS (`0.10s`) | PASS (`0.09s`) |
| `TestNativeUDPFrameLimitInAuthenticatedMTU/udp_explicit_below_1500` | UDP local explicit MTU 1,400 (`serverMTU=1500`); bidirectional N-byte echo; outbound N+1 drop (`PacketDrops` +1); inbound N+1 drop (`OversizedPayloadDrops` +1, non-delivery to app); N-byte recovery | PASS (`0.10s`) | PASS (`0.08s`) |
| `TestNativeUDPFrameLimitInAuthenticatedMTU/udp_local_above_1500` | UDP local explicit MTU 1,800 (`serverMTU=1900`, server TUN raised to 1,900); bidirectional N-byte echo; outbound + inbound N+1 drops; N-byte recovery | PASS (`0.11s`) | PASS (`0.11s`) |
| `TestNativeUDPFrameLimitInAuthenticatedMTU/udp_pushed_above_1500` | UDP pushed `tun-mtu 1600` (`serverMTU=1700`, server TUN raised to 1,700); bidirectional N-byte echo; outbound + inbound N+1 drops; N-byte recovery | PASS (`0.11s`) | PASS (`0.07s`) |
| `TestNativeUDPFrameLimitInAuthenticatedMTU/udp_combined_local_cap` | UDP local cap 1,500 vs pushed `tun-mtu 1600` (`serverMTU=1700`); effective MTU 1,500; bidirectional N-byte echo; outbound + inbound N+1 drops; N-byte recovery | PASS (`0.12s`) | PASS (`0.07s`) |
| `TestNativeUDPFrameLimitInAuthenticatedMTU/tcp_implicit` | TCP default MTU 1,500 (`serverMTU=1500`); bidirectional N-byte echo; outbound N+1 drop (`PacketDrops` +1); N-byte recovery | PASS (`0.14s`) | PASS (`0.07s`) |
| `TestNativeUDPFrameLimitInAuthenticatedMTU/tcp_pushed_smaller` | TCP pushed `tun-mtu 1320` (`serverMTU=1500`); bidirectional N-byte echo; outbound + inbound N+1 drops (`OversizedPayloadDrops` +1); N-byte recovery | PASS (`0.19s`) | PASS (`0.07s`) |
| `TestDataRekeyOpenVPN26/server-initiated` | UDP `tls-crypt-v2`, pushed `tun-mtu 1320` (`serverMTU=1500`), real server-initiated key transition; MTU 1,320 + bidirectional N-byte + outbound/inbound N+1 drops verified before and after rekey | PASS (`2.45s`) | PASS (`1.28s`) |
| `TestDataRekeyOpenVPN26/client-initiated-rollover` | TCP `tls-auth`, pushed `tun-mtu 1320` (`serverMTU=1500`), 10-round client-initiated key-ID rollover (`0 -> 1..7 -> 1..3`); MTU 1,320 + bidirectional N-byte + outbound/inbound N+1 drops verified across every generation | PASS (`12.50s`) | PASS (`12.34s`) |
| `TestFailoverReconnectOpenVPN26` | Multi-endpoint failover, reconnect and traffic continuity | PASS (`4.50s`) | PASS (`4.34s`) |
| `TestDataIPv6OpenVPN26` | Live IPv6 tunnel traffic over IPv6 UDP | PASS (`0.09s`) | PASS (`0.08s`) |

Live inbound N+1 drop checks (`checkInboundOversize`, asserting
`OversizedPayloadDrops` +1 and non-delivery to the application) run in the
**5 of 7** `TestNativeUDPFrameLimitInAuthenticatedMTU` subcases where
`serverMTU > want` (`udp_explicit_below_1500`, `udp_local_above_1500`,
`udp_pushed_above_1500`, `udp_combined_local_cap`, `tcp_pushed_smaller`) and
across every generation of `TestDataRekeyOpenVPN26` (`serverMTU=1500 > 1320`).
In `udp_implicit` and `tcp_implicit`, `serverMTU == want == 1500`, so the
server's Linux TUN interface cannot inject a 1,501-byte IPv4 packet; those two
subcases verify bidirectional 1,500-byte payloads, outbound 1,501-byte
rejection, and post-rejection recovery. Earlier branch runs also passed
`TestRekeyWaitsForSharedAdmission`, `TestUDPRekeyRecoversLostPreviousACK`, and
long-mode `TestLossySessionSoak` seeds `34`, `2131` and `59341` on both peers.

#### Deterministic unit and synthetic coverage (distinct from live `DATA_V2` runs)

The following policy paths are verified by deterministic unit tests rather than
live Community peers:

- **`DATA_V1`, `DATA_V2`, and UDP fragmentation bounds:**
  `TestTunnelMTUPacketBoundary` and `TestPacketBudgetAndApplyTunnelMTUComposition`
  in [mtu_policy_test.go](../internal/session/mtu_policy_test.go) verify
  effective ceiling composition (`MaxPacketSize=16384` with `TunnelMTU=0`,
  explicit below/above 1,500, pushed smaller/larger, no pushed MTU,
  frame-budget ceiling, and IPv6 1,280-byte minimum enforcement) plus
  synthetic `DATA_V1`, `DATA_V2` and fragmented N / N+1 boundaries
  (`OversizedPayloadDrops` for unfragmented inbound drops and
  `FragmentRejectedDrops` for fragmented inbound drops).
- **Key Method 2 initial advertisement vs. accepted pushed `tun-mtu`:**
  `TestKeyMethodAdvertisesConsistentTunnelMTU` in
  [handshake_test.go](../internal/tlscontrol/handshake_test.go) verifies that
  the client's initial Key Method 2 `tun-mtu` proposal matches the pre-push
  configured/budgeted ceiling, independently from the post-handshake
  authenticated pushed `tun-mtu` applied by `ApplyTunnelMTU`.

Pure-Go userspace remains the sole supported beta backend (DCO is not shipped);
the beta scope is a pure-Go OpenVPN TLS client library for integration and
operational evaluation rather than full production capacity certification.

### 2026-12-26 A11/A12 native server adapter and pinned-peer qualification

Executed on qualification implementation/test head
`5ed8dd81f2e3fadae37bdb68ab1cfec29fbfe7ad` (follow-up example-only commit
`ec8eddc718c43ed859cab62e467d9d80b56f3b11` re-verified by example unit/race
and both-peer executable smoke) on base `9e82950d63dc2e457e4e683771aacddfd2c3f5c6`
in an isolated `unshare --net --mount --propagation private` lab with private
`/run/netns` and explicit `OPENVPN_ADAPTER_TEST=1` / `OPENVPN_TUN_TEST=1` opt-in.
Local verification used pinned Go 1.26.11 in WSL Ubuntu 24.04.4 for main
build/test/race/vet/architecture/fuzz/interop runs, Windows Go 1.27.0 for the
full no-CGO package suite, and Go 1.27.4 for the separate
`integrations/netstack` module. Existing pinned OpenVPN binaries reported:
2.6.23 SHA-256 `5387414f02db20870dfd1f8bfcbfc4ab498a27ca2f1c3d5b03a94110deed1481`
and 2.7.9 SHA-256 `04816fc1b7350fdd96f3b5ac1717b46e1d346069570fd0b951563ab65aeac50c`
(OpenSSL 3.5.5, LZO 2.10, DCO disabled). Full report, commands, per-suite
timings and status details are in the
[A11/A12 evidence report](evidence/a11-a12-server-adapter-2026-12-26.md).

- Adapter/example checks: `integrations/tun` validation (including `%` template
  rejection), packet boundaries, cancellation/concurrent-close and rollback
  tests passed; real privileged `TestLinuxTUNPacketConn` passed (`0.04s` race)
  and verified exclusive duplicate refusal, verified returned name and
  unrelated-loopback preservation. `examples/server` validation passed and
  `TestNativeServerExampleExecutableAdapter` (actual built executable, UDP
  dual-stack) passed on both peers. Adapter repeat/race stress passed
  (`count=30` 3.312s, `-race -count=20` 3.585s). Default opt-in-unset runs
  skipped all three adapter suites with topology unchanged; missing
  prerequisites never counted as PASS.
- Pinned-peer race-enabled selector (official client → Go server, official
  client → Go server real adapter, Go → Go real adapter, runnable example
  through real adapter, and A10 UDP Float): Community 2.6.23 passed 19/19
  applicable top-level suites and 247/247 applicable leaf scenarios, plus a
  version-gated SKIP for `TestCommunity27EpochPolicy` (1 leaf); total 267 PASS
  result lines, 0 FAIL, 1 SKIP (155s wall). Community 2.7.9 passed 20/20
  top-level suites, 249/249 leaf scenarios, 270 PASS result lines, 0 FAIL,
  0 SKIP (148s wall). Real-adapter subtests passed 4/4 per official peer
  (9.85s on 2.6.23, 9.54s on 2.7.9, race), example executable passed (10.68s /
  12.25s), and Go-to-Go passed 8/8 (10.27s / 10.30s race). Cleanup checks for
  owned TUN/veth/netns and loopback/sentinel route passed.
- Focused stress and full local checks: A10 Float `count=30` passed in 119s
  (1650 PASS lines) and `-race -count=20` in 86s (1100 PASS lines); prior
  A04–A10 critical race selectors passed (`ALL_REVIEW_FOCUSED_PASS`). WSL
  pinned Go 1.26.11 no-CGO build/full tests/race/vet/architecture/fuzz passed;
  Windows Go 1.27.0 no-CGO full package tests passed; separate
  `integrations/netstack` passed (Go 1.27.4).
- Legacy Community 2.4.12/2.5.11 peers were absent (explicit SKIP/NOT RUN);
  Xray, OpenVPN 3, external load/profile and Access Server checks were outside
  this selector and not run. TAP, client-side/TCP/multipath migration,
  compression, DATA_V1, persistent migration history, embedded panel/database
  policy and production capacity qualification remain unsupported/out of scope.
  No 3x-ui or schema changes were made. These results are not production
  certification.

## Pinned leaf validity (C05)

The Linux/amd64 Go 1.26.11 race run of `TestPinnedCertificateValidityOpenVPN`
passed all three TCP cases against both Community 2.6.23 and 2.7.9.
The Go client connected with a matching current leaf and requested credentials
once. Matching expired and future leaves returned `CodeCertificate` with no
credential request or connected session. `TestServerTrustAndExternalIdentity`
also passed on both peers. The [C05 matrix](../tests/interop/README.md#c05-negotiation-and-framing-matrix)
identifies the separate generated and live cases.
