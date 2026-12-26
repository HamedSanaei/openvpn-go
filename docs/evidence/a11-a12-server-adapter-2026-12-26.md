# A11/A12 native server adapter and pinned-peer qualification (2026-12-26)

This report records scoped evidence for the optional Linux TUN server adapter,
runnable embedding example and native-server interoperability qualification.
The `server` package remains experimental; these results are not production
capacity certification and do not claim the full OpenVPN compatibility matrix.

## Environment and pins

- Repository base: `9e82950d63dc2e457e4e683771aacddfd2c3f5c6`; branch
  `feat/server-adapter-a11-a12`. Qualification implementation/test head:
  `5ed8dd81f2e3fadae37bdb68ab1cfec29fbfe7ad` (includes adapter, example,
  interop tests and review fixes). Follow-up example-only commit
  `ec8eddc718c43ed859cab62e467d9d80b56f3b11` (verified TUN name/shutdown error
  join) was re-verified by `examples/server` unit/race tests and both-peer
  `TestNativeServerExampleExecutableAdapter` smoke runs (2.6.23 `13.02s`,
  2.7.9 `13.32s`, race). Remaining docs/evidence changes after those heads are
  documentation-only.
- Host: Windows 10 Pro 26H2 build 26300; WSL2 Ubuntu 24.04.4 LTS (x86_64),
  kernel `6.6.114.1-microsoft-standard-WSL2`, GCC 13.3.0, OpenSSL 3.0.13.
- Go: repository-pinned WSL `go1.26.11 linux/amd64` for main build/test/race/
  vet/architecture/fuzz/interop runs; Windows `go1.27.0 windows/amd64` for the
  full no-CGO test run; separate `integrations/netstack` module tested with
  `go1.27.4 linux/amd64` (its own module requirement). No project toolchain
  changes.
- Official OpenVPN references: the local rerun used existing pinned test-only
  executables, reporting `OpenVPN <version> x86_64-pc-linux-gnu [SSL (OpenSSL)]
  [LZO] [LZ4] [EPOLL] [MH/PKTINFO] [AEAD]`, OpenSSL 3.5.5, LZO 2.10, DCO
  disabled:
  - `openvpn-2.6.23`: SHA-256 `5387414f02db20870dfd1f8bfcbfc4ab498a27ca2f1c3d5b03a94110deed1481`
  - `openvpn-2.7.9`: SHA-256 `04816fc1b7350fdd96f3b5ac1717b46e1d346069570fd0b951563ab65aeac50c`
  The earlier sandbox run in this report used rebuilt peers from pinned signed
  archives (2.6.23 `5dfdebf2…`, 2.7.9 `56220c75…`); the build script's pinned
  digest/signature checks and mirror/key override path remain unchanged.

All certificates, keys, profiles, credentials, tunnel addresses, server names
and test outputs below are generated ephemeral lab inputs. No production VPN
profile, account credential or provider key was used, and no raw key material or
child-process logs are included here.

## Exact reproduction commands

Run from the repository root on Linux (or WSL Ubuntu). For the unprivileged WSL
user-namespace lab, isolate mounts and provide a writable `/run/netns` before
starting the test process:

```sh
unshare -Urnm sh -c '
  mount --make-rprivate / &&
  mount -t tmpfs tmpfs /run && mkdir -p /run/netns &&
  ip link set lo up &&
  exec <test-binary-or-go-test>'
```

Unit/adapter/example checks:

```sh
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./... -count=1
go vet ./...
CGO_ENABLED=0 go test ./integrations/tun ./examples/server ./tests/architecture -count=1
go test -race ./integrations/tun ./examples/server -count=1
go test -c -race -o /tmp/tun-race.test ./integrations/tun
unshare -Urnm sh -c 'mount --make-rprivate / && mount -t tmpfs tmpfs /run && mkdir -p /run/netns && ip link set lo up && OPENVPN_TUN_TEST=1 /tmp/tun-race.test -test.v -test.count=1 -test.run ^TestLinuxTUNPacketConn$'
CGO_ENABLED=0 go test -count=30 ./integrations/tun
go test -race -count=20 ./integrations/tun
CGO_ENABLED=0 go test -count=30 -run '^TestUDPFloat' ./server
go test -race -count=20 -run '^TestUDPFloat' ./server
```

Build pinned peers (canonical or override path):

```sh
bash tests/interop/build-peer.sh 2.6.23 /tmp/openvpn-peer-2.6.23
bash tests/interop/build-peer.sh 2.7.9 /tmp/openvpn-peer-2.7.9
# On the restricted network used here, the official GitHub release assets were
# supplied under the same pinned SHA-256 + signature checks:
OPENVPN_RELEASE_BASE=https://github.com/OpenVPN/openvpn/releases/download/v2.6.23 \
OPENVPN_RELEASE_KEY_FILE=/path/to/openvpn-release-key.asc \
  bash tests/interop/build-peer.sh 2.6.23 /tmp/openvpn-peer-2.6.23
OPENVPN_RELEASE_BASE=https://github.com/OpenVPN/openvpn/releases/download/v2.7.9 \
OPENVPN_RELEASE_KEY_FILE=/path/to/openvpn-release-key.asc \
  bash tests/interop/build-peer.sh 2.7.9 /tmp/openvpn-peer-2.7.9
```

Real-adapter official-client, runnable-example and Go-client checks. The
explicit `OPENVPN_ADAPTER_TEST=1` opt-in is a contract/warning gate, not
isolation by itself; always run inside a disposable private network and mount
namespace with writable private `/run/netns`:

```sh
sudo env PATH="$PATH" GOTOOLCHAIN=local GOMODCACHE="$(go env GOMODCACHE)" \
  OPENVPN_ADAPTER_TEST=1 \
  OPENVPN_INTEROP_BIN=/path/to/openvpn-2.6.23 OPENVPN_INTEROP_VERSION=2.6.23 \
  unshare --net --mount --propagation private bash -c '
    mount --make-rprivate / && mount -t tmpfs tmpfs /run && mkdir -p /run/netns && ip link set lo up &&
    exec go test -v -race -count=1 -timeout=15m \
      -run "^TestNativeServerOpenVPNAdapter$|^TestNativeServerGoClientRealAdapter$|^TestNativeServerExampleExecutableAdapter$" ./tests/interop'
# Repeat with /path/to/openvpn-2.7.9 and OPENVPN_INTEROP_VERSION=2.7.9.
# TestNativeServerGoClientRealAdapter is independent of an official peer binary.
```

Full qualification selector used for the inbound (official client to Go
server), outbound (Go client to official server), real-adapter, runnable-example
and A10 Float matrix on both pinned peers:

```sh
sudo env PATH="$PATH" GOTOOLCHAIN=local GOMODCACHE="$(go env GOMODCACHE)" \
  OPENVPN_ADAPTER_TEST=1 \
  OPENVPN_INTEROP_BIN=/path/to/openvpn-2.6.23 OPENVPN_INTEROP_VERSION=2.6.23 \
  unshare --net --mount --propagation private bash -c '
    mount --make-rprivate / && mount -t tmpfs tmpfs /run && mkdir -p /run/netns && ip link set lo up &&
    exec go test -v -race -count=1 -timeout=15m \
      -run "^TestNativeServerOpenVPN|^TestNativeServerGoClientRealAdapter$|^TestNativeServerExampleExecutableAdapter$|^TestControlOpenVPN26$|^TestDataOpenVPN26$|^TestDataIPv6OpenVPN26$|^TestDataRekeyOpenVPN26$|^TestTLSAuthVariantsOpenVPN26$|^TestNegotiationPolicyOpenVPN26$|^TestNativeUDPFrameLimitInAuthenticatedMTU$|^TestCommunity27EpochPolicy$" ./tests/interop'
# Repeat with /path/to/openvpn-2.7.9 and OPENVPN_INTEROP_VERSION=2.7.9.
```

`TestNativeServerOpenVPNAdapter`, `TestNativeServerGoClientRealAdapter` and
`TestNativeServerExampleExecutableAdapter` require explicit
`OPENVPN_ADAPTER_TEST=1` in addition to root/CAP_NET_ADMIN in an isolated
network and mount namespace with `/dev/net/tun`, an `ip`/netns-capable kernel,
real veth/TUN interfaces and writable private `/run/netns`. Opt-in is not
isolation by itself. Without opt-in they SKIP before any privileged mutation;
missing prerequisites or missing pinned peers are explicit skips, never passes.

The recorded WSL qualification runs compiled a race test binary with
`go test -c -race -o /tmp/interop-a12-race.test ./tests/interop`, changed to
`tests/interop` so fixture-relative paths resolve, and ran it inside the
isolated namespace wrapper above with `-test.v -test.count=1 -test.timeout=15m`
and the selector `-test.run` regex. This is equivalent to the documented
`go test -race` invocation while avoiding compiler-cache writes inside the
rootless user namespace.

## Results

Status definitions: **PASS** = executed and all selected cases passed;
**SKIP** = prerequisite or explicit opt-in unavailable and not counted;
**NOT RUN** = not executed in this evidence; **UNSUPPORTED** = deliberately out
of scope.

### A11 adapter, example and real-adapter traffic

| Area | Test/command | Result |
|---|---|---|
| Adapter validation/ownership | `TestInvalidConfig`, `TestUnsupportedPlatform` (Windows non-Linux build), Windows `go test ./integrations/tun` | PASS |
| Packet boundaries, MTU rejection, no retention | `TestPacketBoundariesAndNoRetention`, `TestPacketWriteResultShortWrite` | PASS |
| Cancellation, close concurrency, rollback | `TestPacketContextCancellationAndClose`, `TestConcurrentCloseAndPacketOperations`, `TestRunRejectsInvalidTunnelAndReleasesOwnedSocket` | PASS |
| Real privileged Linux TUN | `OPENVPN_TUN_TEST=1` `TestLinuxTUNPacketConn` inside isolated private network/mount namespace | PASS (race `0.04s`; IPv4/IPv6 creation, read/write, exclusive duplicate refusal, `%` template rejection tests on all platforms and unrelated-loopback preservation) |
| Adapter repeat/race stress | `go test -count=30 ./integrations/tun`; `go test -race -count=20 ./integrations/tun` | PASS: `count=30` 3.312s; `-race -count=20` 3.585s (Go 1.26.11 WSL) |
| Example defaults/validation/rollback | `go test ./examples/server` (`TestParseOptionsSecureDefaults`, `TestParseOptionsExplicitValues`, `TestParseOptionsRejectsInvalidInput`, `TestLoadTLSRejectsInvalidMaterial`, `TestRunRejectsInvalidTunnelAndReleasesOwnedSocket`) | PASS: Windows Go 1.27.0 no-CGO `examples/server` 10.167s; WSL Go 1.26.11 `-race` `examples/server` 1.029s |
| Runnable `examples/server` executable through real adapter | `TestNativeServerExampleExecutableAdapter` (builds reviewed example, explicit PKI/listen/gateway6/TUN flags, parsed PUSH_REPLY assignment/MTU/cipher/TLS assertions, bidirectional real echo, SIGTERM/exit-0, TUN and listener release, cleanup checks) | PASS: representative UDP dual-stack case on 2.6.23 `10.68s` and 2.7.9 `12.25s` (race, isolated lab) |
| Adapter opt-in default skip | `TestNativeServerOpenVPNAdapter`, `TestNativeServerGoClientRealAdapter`, `TestNativeServerExampleExecutableAdapter` inside privileged isolated lab with `OPENVPN_INTEROP_BIN` set and `OPENVPN_ADAPTER_TEST` unset | PASS: all three **SKIP**, topology snapshot unchanged (loopback/route comparison before/after) |
| Go client to Go server through real TUN adapters | `TestNativeServerGoClientRealAdapter` (UDP4/TCP4/UDP6/TCP6 outer; TLS 1.2 and 1.3; IPv4+IPv6 inner echo; parsed negotiation/cipher/TLS assertions; controlled disconnect/final snapshot including `InboundQueueDrops`) | PASS: 8/8 subtests (race: 10.27s on 2.6.23 run, 10.30s on 2.7.9 run) |
| Official 2.6.23 client to Go server through real TUN adapter | `TestNativeServerOpenVPNAdapter` (UDP4/TCP4/UDP6/TCP6 outer; parsed `PUSH_REPLY` assignment/topology/MTU/cipher/TLS assertions; IPv4+IPv6 inner echo; controlled disconnect/final snapshot) | PASS: 4/4 subtests (`9.85s` race) |
| Official 2.7.9 client to Go server through real TUN adapter | `TestNativeServerOpenVPNAdapter` | PASS: 4/4 subtests (`9.54s` race) |
| Go client to official server matrix | Outbound pinned suites selected above | PASS (see A12 section) |
| Official client to Go server matrix | Inbound pinned suites selected above | PASS (see A12 section) |
| A10 final official UDP Float rerun | `TestNativeServerOpenVPNUDPFloat` on both pinned peers, plain/tls-crypt/tls-crypt-v2 with forced cookies | PASS: 3/3 modes each (2.6.23 18.57s; 2.7.9 18.56s, race) |
| A10 focused stress | `go test -count=30 -run '^TestUDPFloat' ./server`; `go test -race -count=20 -run '^TestUDPFloat' ./server` | PASS: `count=30` 119s (1650 PASS lines); `-race -count=20` 86s (1100 PASS lines) |
| Legacy Community 2.4.12/2.5.11 | Historical opt-in peers not installed; unsupported classical paths unchanged | SKIP / NOT RUN |
| Xray egress / OpenVPN 3 differential / external load/profile / Access Server | Not part of the A11/A12 selector and external binaries/profile lab absent | NOT RUN / SKIP |
| TAP, client-side endpoint/TCP/multipath migration, compression, DATA_V1, persistent migration history, production capacity, embedded panel/database | Out of scope | UNSUPPORTED |
| 3x-ui panel/schema changes | Deliberately untouched | UNSUPPORTED (out of scope) |

### A12 pinned-peer qualification (race detector, exact selector)

Both runs used the race-enabled `tests/interop` test binary in an isolated
`unshare --net --mount --propagation private` Ubuntu 24.04 namespace with
private `/run/netns`, loopback up, `/dev/net/tun` and explicit
`OPENVPN_ADAPTER_TEST=1`, from the `tests/interop` working directory so
fixture-relative paths resolve.

| Top-level suite | Leaf scenarios | 2.6.23 race | 2.7.9 race |
|---|---:|---|---|
| `TestNativeServerOpenVPN` | 12 | PASS 14.90s | PASS 14.30s |
| `TestNativeServerOpenVPNRejectsUntrustedClient` | 2 | PASS 0.06s | PASS 0.06s |
| `TestNativeServerOpenVPNAuth` | 22 | PASS 19.81s | PASS 19.75s |
| `TestNativeServerOpenVPNClientPolicyDenial` | 4 | PASS 0.18s | PASS 0.12s |
| `TestNativeServerOpenVPNProtectionAndCookies` | 10 | PASS 12.27s | PASS 12.11s |
| `TestNativeServerOpenVPNPushConfiguration` | 3 | PASS 3.86s | PASS 3.68s |
| `TestNativeServerOpenVPNAccountingAndDisconnect` | 2 | PASS 2.86s | PASS 2.54s |
| `TestNativeServerOpenVPNMultiClientPoolAndRekey` | 8 | PASS 17.52s | PASS 17.60s |
| `TestNativeServerOpenVPNUDPFloat` (A10) | 3 | PASS 18.57s | PASS 18.56s |
| `TestNativeServerOpenVPNAdapter` (A11 real adapter) | 4 | PASS 9.85s | PASS 9.54s |
| `TestNativeServerExampleExecutableAdapter` (A11 runnable example) | 1 | PASS 10.68s | PASS 12.25s |
| `TestNativeServerGoClientRealAdapter` (Go-to-Go real adapters) | 8 | PASS 10.27s | PASS 10.30s |
| `TestControlOpenVPN26` (Go client → official server) | 25 | PASS 3.96s | PASS 3.16s |
| `TestDataOpenVPN26` (Go client → official server) | 120 | PASS 11.09s | PASS 6.62s |
| `TestDataIPv6OpenVPN26` | 1 | PASS 0.08s | PASS 0.06s |
| `TestDataRekeyOpenVPN26` | 2 | PASS 15.03s | PASS 13.69s |
| `TestTLSAuthVariantsOpenVPN26` | 8 | PASS 0.65s | PASS 0.35s |
| `TestNegotiationPolicyOpenVPN26` | 5 | PASS 1.49s | PASS 1.24s |
| `TestNativeUDPFrameLimitInAuthenticatedMTU` | 7 | PASS 0.80s | PASS 0.54s |
| `TestCommunity27EpochPolicy` | 2 | **SKIP** (requires 2.7.9) | PASS 0.15s |

Totals from the `-test.v` result lines on tested head `5ed8dd81…`:

- **Community 2.6.23:** 10/10 inbound `TestNativeServerOpenVPN*` suites and
  70/70 leaf scenarios passed; 7/7 applicable outbound suites and 168/168 leaf
  scenarios passed; `TestNativeServerGoClientRealAdapter` passed 8/8 leaves;
  `TestNativeServerExampleExecutableAdapter` passed 1/1; `TestCommunity27EpochPolicy`
  was a version-gated **SKIP** (1 leaf). Overall selected run: **19 top-level
  PASS + 1 SKIP**, **247 leaf PASS + 1 SKIP**, **267 PASS result lines, 0 FAIL,
  1 SKIP**; package `PASS`; wall `155s`.
- **Community 2.7.9:** 10/10 inbound suites and 70/70 leaf scenarios passed;
  8/8 outbound suites and 170/170 leaf scenarios passed;
  `TestNativeServerGoClientRealAdapter` passed 8/8 leaves;
  `TestNativeServerExampleExecutableAdapter` passed 1/1. Overall selected run:
  **20 top-level PASS**, **249 leaf PASS**, **270 PASS result lines, 0 FAIL,
  0 SKIP**; package `PASS`; wall `148s`.

Coverage mapped to the A12 scope: TCP/UDP outer transports and IPv4/IPv6 outer
and inner traffic (real-adapter and pinned suites); TLS 1.2/1.3 and
AES-256-GCM/AES-128-GCM/CHACHA20-POLY1305 (`TestNativeServerOpenVPN`,
`TestDataOpenVPN26`); plain/`tls-auth`/`tls-crypt`/`tls-crypt-v2` and stateless
cookies (`TestNativeServerOpenVPNProtectionAndCookies`,
`TestControlOpenVPN26`, `TestDataOpenVPN26`); certificate-only,
certificate+password, optional-certificate, password-only and negative
identity/policy/CRL cases (`TestNativeServerOpenVPNAuth`,
`TestNativeServerOpenVPNClientPolicyDenial`,
`TestNativeServerOpenVPNRejectsUntrustedClient`); topologies, typed
routes/DNS/redirect push and client policy denial
(`TestNativeServerOpenVPNPushConfiguration`,
`TestNativeServerOpenVPNMultiClientPoolAndRekey`); accounting, targeted
disconnect and final snapshots
(`TestNativeServerOpenVPNAccountingAndDisconnect`, plus both real-adapter
tests); rekey and UDP source-endpoint Float
(`TestNativeServerOpenVPNMultiClientPoolAndRekey`,
`TestNativeServerOpenVPNUDPFloat`, `TestDataRekeyOpenVPN26`); shutdown
(`TestNativeServerOpenVPNAdapter`, `TestNativeServerGoClientRealAdapter`,
`TestNativeServerOpenVPNUDPFloat`).

The A10 Float rerun on the exact A11/A12 tested head passed all 3
forced-cookie modes each: 2.6.23 3/3 in 18.57s and 2.7.9 3/3 in 18.56s under
`-race` (plain, `tls-crypt`, `tls-crypt-v2`; fresh-payload migration,
keepalive-only migration, cumulative accounting, stable identity and
server-initiated rekey over the floated endpoint).

### Scope and limitations

- The legacy Community 2.4.12/2.5.11 peers were **not installed** in this lab;
  `TestLegacyCommunityAEADPolicy` is a version/prerequisite SKIP and no pass is
  claimed. Unsupported classical paths are unchanged.
- Xray egress, OpenVPN 3 Core differential, external load/profile and Access
  Server checks require external binaries or authorized private lab inputs and
  are outside the A11/A12 qualification selector (**NOT RUN / SKIP**).
- TAP, client-side server-endpoint/TCP/multipath migration, compression,
  DATA_V1, persistent migration history, host route/DNS/NAT application by
  the SDK, embedded panel/database/account policy, production capacity and
  production certification are **UNSUPPORTED** or deliberately outside scope.
  No changes were made to `MHSanaei/3x-ui` or any database schema.
- Local CI-equivalent checks on tested head `5ed8dd81…`: WSL Go 1.26.11
  `CGO_ENABLED=0 go build ./...`, `CGO_ENABLED=0 go test ./...` (server
  40.622s), `go test -race ./...` (server 43.286s), `go vet ./...`,
  `tests/architecture`, six fuzz smoke targets (`profile`, `transport`, `wire`,
  `control`, `data`, `tlscontrol`) all passed; Windows Go 1.27.0 no-CGO full
  `go test ./...` passed (server 46.044s); separate `integrations/netstack`
  module passed with its required Go 1.27.4. `TestLegacyCommunityAEADPolicy`
  SKIP (2.4.12/2.5.11 absent). Privileged cleanup checks verified owned TUN/veth/
  netns removal and loopback/sentinel-route preservation; default opt-in-unset
  runs SKIP all three adapter suites with topology unchanged.
- The Windows no-CGO full suite and Linux race checks cover the adapter,
  example and server/client non-external code; real TUN tests require Linux
  privileges and an explicitly opted-in isolated network+mount namespace
  (`OPENVPN_TUN_TEST=1` / `OPENVPN_ADAPTER_TEST=1`; opt-in is not isolation).

## Sanitized evidence criteria

- Only generated test PKI, synthetic account names/passwords and disposable
  loopback/tunnel addresses appear in test logs; no private keys, raw profiles,
  production endpoints or provider material are copied into this repository.
- Subtest counts are taken from `-test.v` PASS/FAIL/SKIP lines; a skipped or
  zero-match test is never counted as a pass. Parent group lines are included
  in PASS result-line totals only when they are reported as PASS by Go, while
  leaf totals count only scenarios with no child subtests.
- Raw logs stay external and disposable; this report records the exact pins,
  command selectors, counts and timings needed to reproduce them.
