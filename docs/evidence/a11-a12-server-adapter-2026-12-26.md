# A11/A12 native server adapter and pinned-peer qualification (2026-12-26)

This report records scoped evidence for the optional Linux TUN server adapter,
runnable embedding example and native-server interoperability qualification.
The `server` package remains experimental; these results are not production
capacity certification and do not claim the full OpenVPN compatibility matrix.

## Environment and pins

- Repository base: `9e82950d63dc2e457e4e683771aacddfd2c3f5c6`; branch
  `feat/server-adapter-a11-a12`. Tested implementation/test commits on that
  base: `17fefe3d934b711ec8ab7f5131aa165bfa76cc16` (adapter),
  `24e5b55208f7ba16381e96cbb0b8628db203ddb8` (example) and
  `5a2f547d6bbe79a4ab269ff9d2769a1cd5e3a815` (interop tests + peer build
  fallback/overrides). The remaining changes are docs/evidence only.
- Host: Windows 10 Pro 26H2 build 26300; WSL2 Ubuntu 24.04.4 LTS (x86_64),
  kernel `6.6.114.1-microsoft-standard-WSL2`, GCC 13.3.0, OpenSSL 3.0.13.
- Go: Windows `go1.27.4 windows/amd64`; WSL `go1.27.5 linux/amd64` (module
  requires Go 1.26.11; no project toolchain changes).
- Official OpenVPN references: release archives downloaded from the official
  OpenVPN GitHub release assets, SHA-256 matched to `tests/interop/build-peer.sh`
  and detached OpenPGP signatures verified with the pinned release key
  fingerprint `F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7`.
  - `openvpn-2.6.23.tar.gz`: `4041c709162bec1325abf5aa8cf27a255cc477c634b15ee310411c701fc40a96`
  - `openvpn-2.7.9.tar.gz`: `c42a6ed892ddfe2d6e3317a5040f19bec5827564affb2fe3f2b3904a94daacb1`
  - Built test-only executable `openvpn-2.6.23`: `5dfdebf210b177e259c9fb7b04959b17e9fc1694b6db6973d1a9e425dce16040`
  - Built test-only executable `openvpn-2.7.9`: `56220c754e773bc14660e757efdc672842952048363bcd8599625ef82e08d762`
  - Both report `OpenVPN <version> x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO] [LZ4] [EPOLL] [MH/PKTINFO] [AEAD]`,
    library `OpenSSL 3.0.13`, `LZO 2.10`; DCO disabled.
- The peers used for the test runs were built from the pinned signed archives
  with the flags in `tests/interop/build-peer.sh` (`--disable-dco
  --disable-plugin-auth-pam --disable-systemd`). The script now accepts
  `OPENVPN_RELEASE_BASE` and `OPENVPN_RELEASE_KEY_FILE` overrides for networks
  where the canonical download host or `keys.openpgp.org` is unreachable, while
  retaining the same archive SHA-256 and OpenPGP verification. The override
  path was also exercised offline against a local HTTP mirror for 2.6.23; it
  verified the pinned digest/signature and built a test peer successfully.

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
unshare -Urnm sh -c 'mount --make-rprivate / && mount -t tmpfs tmpfs /run && OPENVPN_TUN_TEST=1 /tmp/tun-race.test -test.v -test.count=1 -test.run ^TestLinuxTUNPacketConn$'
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

Real-adapter official-client and Go-client checks:

```sh
OPENVPN_INTEROP_BIN=/path/to/openvpn-2.6.23 OPENVPN_INTEROP_VERSION=2.6.23 \
  go test -v -race -count=1 -timeout=10m \
  -run '^TestNativeServerOpenVPNAdapter$|^TestNativeServerGoClientRealAdapter$' ./tests/interop
# Repeat with /path/to/openvpn-2.7.9 and OPENVPN_INTEROP_VERSION=2.7.9 for the
# official-client real-adapter case; the Go-client real-adapter test is
# independent of an official peer binary.
```

Full qualification selector used for the inbound (official client to Go
server), outbound (Go client to official server), real-adapter and A10 Float
matrix on both pinned peers:

```sh
OPENVPN_INTEROP_BIN=/path/to/openvpn-2.6.23 OPENVPN_INTEROP_VERSION=2.6.23 \
  go test -v -race -count=1 -timeout=15m \
  -run '^TestNativeServerOpenVPN|^TestNativeServerGoClientRealAdapter$|^TestControlOpenVPN26$|^TestDataOpenVPN26$|^TestDataIPv6OpenVPN26$|^TestDataRekeyOpenVPN26$|^TestTLSAuthVariantsOpenVPN26$|^TestNegotiationPolicyOpenVPN26$|^TestNativeUDPFrameLimitInAuthenticatedMTU$|^TestCommunity27EpochPolicy$' \
  ./tests/interop
# Repeat with OPENVPN_INTEROP_BIN=/path/to/openvpn-2.7.9 and OPENVPN_INTEROP_VERSION=2.7.9.
```

`TestNativeServerOpenVPNAdapter` and `TestNativeServerGoClientRealAdapter`
require root/CAP_NET_ADMIN in an isolated network namespace with `/dev/net/tun`,
an `ip`/netns-capable kernel, and real veth/TUN interfaces. Missing privileges
or missing pinned peers are explicit skips, never passes.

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
| Real privileged Linux TUN | `OPENVPN_TUN_TEST=1 go test -v -count=1 ./integrations/tun -run TestLinuxTUNPacketConn` inside isolated Linux user/network namespace | PASS (race `TestLinuxTUNPacketConn` 0.08s; IPv4/IPv6 creation, read/write, exclusive duplicate refusal and nonpersistent cleanup) |
| Adapter repeat/race stress | `go test -count=30 ./integrations/tun`; `go test -race -count=20 ./integrations/tun` | PASS: `count=30` 3.336s; `-race -count=20` 3.590s |
| Example defaults/validation/rollback | `go test ./examples/server` (`TestParseOptionsSecureDefaults`, `TestParseOptionsExplicitValues`, `TestParseOptionsRejectsInvalidInput`, `TestLoadTLSRejectsInvalidMaterial`, `TestRunRejectsInvalidTunnelAndReleasesOwnedSocket`) | PASS: Windows no-CGO `examples/server` 4.570s; WSL `-race` `examples/server` 1.033s (full package list in commands) |
| Go client to Go server through real TUN adapters | `TestNativeServerGoClientRealAdapter` (UDP4/TCP4/UDP6/TCP6 outer; TLS 1.2 and 1.3; IPv4+IPv6 inner echo; controlled disconnect/final snapshot) | PASS: 8/8 subtests (race: 10.37s on 2.6.23 run, 10.51s on 2.7.9 run) |
| Official 2.6.23 client to Go server through real TUN adapter | `TestNativeServerOpenVPNAdapter` (UDP4/TCP4/UDP6/TCP6 outer; IPv4+IPv6 inner echo; controlled disconnect/final snapshot) | PASS: 4/4 subtests (10.01s race) |
| Official 2.7.9 client to Go server through real TUN adapter | `TestNativeServerOpenVPNAdapter` | PASS: 4/4 subtests (9.56s race) |
| Go client to official server matrix | Outbound pinned suites selected above | PASS (see A12 section) |
| Official client to Go server matrix | Inbound pinned suites selected above | PASS (see A12 section) |
| A10 final official UDP Float rerun | `TestNativeServerOpenVPNUDPFloat` on both pinned peers, plain/tls-crypt/tls-crypt-v2 with forced cookies | PASS: 3/3 modes each (2.6.23 18.91s; 2.7.9 18.84s, race) |
| A10 focused stress | `go test -count=30 -run '^TestUDPFloat' ./server`; `go test -race -count=20 -run '^TestUDPFloat' ./server` | PASS: `count=30` 120.836s; `-race -count=20` 112.970s |
| Legacy Community 2.4.12/2.5.11 | Historical opt-in peers not installed; unsupported classical paths unchanged | SKIP / NOT RUN |
| Xray egress / OpenVPN 3 differential / external load/profile / Access Server | Not part of the A11/A12 selector and external binaries/profile lab absent | NOT RUN / SKIP |
| TAP, client-side endpoint/TCP/multipath migration, compression, DATA_V1, persistent migration history, production capacity, embedded panel/database | Out of scope | UNSUPPORTED |
| 3x-ui panel/schema changes | Deliberately untouched | UNSUPPORTED (out of scope) |

### A12 pinned-peer qualification (race detector, exact selector)

Both runs used the race-enabled `tests/interop` test binary in an isolated
`unshare -Urnm` Ubuntu 24.04 namespace with loopback up and `/dev/net/tun`,
from the `tests/interop` working directory so fixture-relative paths resolve.

| Top-level suite | Leaf scenarios | 2.6.23 race | 2.7.9 race |
|---|---:|---|---|
| `TestNativeServerOpenVPN` | 12 | PASS 14.85s | PASS 14.58s |
| `TestNativeServerOpenVPNRejectsUntrustedClient` | 2 | PASS 0.11s | PASS 0.08s |
| `TestNativeServerOpenVPNAuth` | 22 | PASS 19.88s | PASS 19.57s |
| `TestNativeServerOpenVPNClientPolicyDenial` | 4 | PASS 0.12s | PASS 0.13s |
| `TestNativeServerOpenVPNProtectionAndCookies` | 10 | PASS 12.11s | PASS 12.11s |
| `TestNativeServerOpenVPNPushConfiguration` | 3 | PASS 3.84s | PASS 3.76s |
| `TestNativeServerOpenVPNAccountingAndDisconnect` | 2 | PASS 2.52s | PASS 2.83s |
| `TestNativeServerOpenVPNMultiClientPoolAndRekey` | 8 | PASS 16.80s | PASS 18.16s |
| `TestNativeServerOpenVPNUDPFloat` (A10) | 3 | PASS 18.91s | PASS 18.84s |
| `TestNativeServerOpenVPNAdapter` (A11 real adapter) | 4 | PASS 10.01s | PASS 9.56s |
| `TestNativeServerGoClientRealAdapter` (Go-to-Go real adapters) | 8 | PASS 10.37s | PASS 10.51s |
| `TestControlOpenVPN26` (Go client → official server) | 25 | PASS 4.54s | PASS 3.66s |
| `TestDataOpenVPN26` (Go client → official server) | 120 | PASS 14.40s | PASS 10.07s |
| `TestDataIPv6OpenVPN26` | 1 | PASS 0.12s | PASS 0.18s |
| `TestDataRekeyOpenVPN26` | 2 | PASS 15.00s | PASS 15.04s |
| `TestTLSAuthVariantsOpenVPN26` | 8 | PASS 0.88s | PASS 0.52s |
| `TestNegotiationPolicyOpenVPN26` | 5 | PASS 1.69s | PASS 1.34s |
| `TestNativeUDPFrameLimitInAuthenticatedMTU` | 7 | PASS 0.93s | PASS 0.83s |
| `TestCommunity27EpochPolicy` | 2 | **SKIP** (requires 2.7.9) | PASS 0.24s |

Totals from the `-test.v` result lines:

- **Community 2.6.23:** 10/10 inbound `TestNativeServerOpenVPN*` suites and
  70/70 leaf scenarios passed; 7/7 applicable outbound suites and 168/168 leaf
  scenarios passed; `TestNativeServerGoClientRealAdapter` passed 8/8 leaves;
  `TestCommunity27EpochPolicy` was a version-gated **SKIP** (1 leaf).
  Overall selected run: **18 top-level PASS + 1 SKIP**, **246 leaf PASS + 1
  SKIP**, **266 PASS result lines, 0 FAIL, 1 SKIP**; package `PASS`.
- **Community 2.7.9:** 10/10 inbound suites and 70/70 leaf scenarios passed;
  8/8 outbound suites and 170/170 leaf scenarios passed;
  `TestNativeServerGoClientRealAdapter` passed 8/8 leaves.
  Overall selected run: **19 top-level PASS**, **248 leaf PASS**, **269 PASS
  result lines, 0 FAIL, 0 SKIP**; package `PASS`.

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

The A10 Float rerun on the exact A11/A12 tree passed all 3 forced-cookie modes
each: 2.6.23 3/3 in 18.91s and 2.7.9 3/3 in 18.84s under `-race` (plain,
`tls-crypt`, `tls-crypt-v2`; fresh-payload migration, keepalive-only migration,
cumulative accounting, stable identity and server-initiated rekey over the
floated endpoint).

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
- The Windows no-CGO full suite and Linux race checks cover the adapter,
  example and server/client non-external code; real TUN tests require Linux
  privileges and the pinned-peer tests require the isolated Linux lab.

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
