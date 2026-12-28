# OpenVPN interoperability tests

The suites test TLS control, data traffic, rekey and generated client
profiles against disposable OpenVPN Community 2.6.22, 2.6.23 and 2.7.9 servers.

## Rules

- Never use a production VPN profile or credentials.
- Generate CA/server/client certificates and test credentials specifically for this suite.
- Pin server image versions; do not silently follow latest.
- Record OS, architecture, transport, TLS version, authentication mode and negotiated data cipher.
- Test UDP and TCP independently.
- Test certificate-only and username/password authentication.
- Test tls-auth, tls-crypt and tls-crypt-v2 independently.
- Test remote failover, mixed per-remote protocol settings, server restart, packet loss and rekey.
- Redact logs and remove generated private material after each run.

## Run the interoperability suite

Use a Linux test host with a TUN device and a pinned OpenVPN Community test binary
built against OpenSSL. Install the OpenSSL CLI for the independent TLS
exporter comparison. The tests generate disposable certificates, keys and
credentials in a temporary directory. The peer binds to loopback. The data
suite configures a test address on a disposable server TUN interface. Run
it in a disposable network namespace with permission to configure TUN, or
use an isolated VM.

From the repository root, with the pinned Go version on PATH:

```sh
export OPENVPN_INTEROP_BIN=/absolute/path/to/openvpn-2.6.23
export OPENVPN_INTEROP_VERSION=2.6.23
go mod download
sudo OPENVPN_INTEROP_BIN="$OPENVPN_INTEROP_BIN" OPENVPN_INTEROP_VERSION="$OPENVPN_INTEROP_VERSION" \
  GOMODCACHE="$(go env GOMODCACHE)" PATH="$PATH" \
  unshare --net sh -c 'ip link set lo up && go test -v -count=1 ./tests/interop'
```

Build a peer with `bash tests/interop/build-peer.sh VERSION BUILD_DIRECTORY`.
The script verifies the release archive's SHA-256 and detached signature.
If the canonical OpenVPN download host is unreachable, it falls back to the
official OpenVPN GitHub release asset for the same tag and still requires the
same pinned SHA-256 and OpenPGP signature. `OPENVPN_RELEASE_BASE` and
`OPENVPN_RELEASE_KEY_FILE` can point to an alternate mirror/key copy under
those same checks. Use `OPENVPN_INTEROP_VERSION=2.7.9` and its matching
executable to include the epoch negotiation policy cases.

The build and observed results are in the
[compatibility matrix](../../docs/COMPATIBILITY_MATRIX.md#evidence-records).
The ordinary unit suite runs without a server.

## A11/A12 native server and real adapter qualification

For the C06 multi-peer workload, isolated reference client commands and
independent server telemetry, see [server load testing](../../docs/SERVER_LOAD.md).

The optional Linux TUN adapter is tested without privileges using packet
boundaries, cancellation, close and concurrency fixtures. The privileged
real-TUN test is opt-in:

```sh
unshare -Urnm sh -c '
  mount --make-rprivate / &&
  mount -t tmpfs tmpfs /run && mkdir -p /run/netns &&
  ip link set lo up &&
  OPENVPN_TUN_TEST=1 go test -v -count=1 ./integrations/tun'
```

The real official-client-to-Go-server adapter test is
`TestNativeServerOpenVPNAdapter`; `TestNativeServerGoClientRealAdapter`
exercises real `integrations/tun.Device` adapters on both server and client;
`TestNativeServerExampleExecutableAdapter` builds and runs the actual
`examples/server` executable through the real adapter. All three require an
explicit lab opt-in `OPENVPN_ADAPTER_TEST=1` in addition to root/CAP_NET_ADMIN,
`/dev/net/tun`, `iproute2`, and an isolated disposable network **and mount**
namespace. Opt-in is a warning/contract gate, not isolation by itself: never
run them in a production or shared host network/mount namespace. They use only
test-created resources, short unique names, a sentinel route/loopback check,
and observed cleanup checks.

Build and run them from an isolated namespace with private mount propagation
and a writable private `/run/netns` (using an existing documented `unshare`
pattern):

```sh
export OPENVPN_INTEROP_BIN=/absolute/path/to/openvpn-2.6.23
export OPENVPN_INTEROP_VERSION=2.6.23
sha256sum "$OPENVPN_INTEROP_BIN"
"$OPENVPN_INTEROP_BIN" --version
go mod download
sudo env PATH="$PATH" GOTOOLCHAIN=local GOMODCACHE="$(go env GOMODCACHE)" \
  OPENVPN_ADAPTER_TEST=1 \
  OPENVPN_INTEROP_BIN="$OPENVPN_INTEROP_BIN" OPENVPN_INTEROP_VERSION="$OPENVPN_INTEROP_VERSION" \
  unshare --net --mount --propagation private bash -c '
    mount --make-rprivate / &&
    mount -t tmpfs tmpfs /run && mkdir -p /run/netns &&
    ip link set lo up &&
    exec go test -v -race -count=1 -timeout=15m \
      -run "^TestNativeServerOpenVPNAdapter$|^TestNativeServerGoClientRealAdapter$|^TestNativeServerExampleExecutableAdapter$|^TestNativeServerOpenVPNUDPFloat$" ./tests/interop'
```

The full qualification selector is:

```sh
go test -list 'Test' ./tests/interop
sudo env PATH="$PATH" GOTOOLCHAIN=local GOMODCACHE="$(go env GOMODCACHE)" \
  OPENVPN_ADAPTER_TEST=1 \
  OPENVPN_INTEROP_BIN="$OPENVPN_INTEROP_BIN" OPENVPN_INTEROP_VERSION="$OPENVPN_INTEROP_VERSION" \
  unshare --net --mount --propagation private bash -c '
    mount --make-rprivate / &&
    mount -t tmpfs tmpfs /run && mkdir -p /run/netns &&
    ip link set lo up &&
    exec go test -v -race -count=1 -timeout=15m \
      -run "^TestNativeServerOpenVPN|^TestNativeServerGoClientRealAdapter$|^TestNativeServerExampleExecutableAdapter$|^TestAES192GCMOpenVPN$|^TestInteractiveAuthenticationOpenVPN$|^TestControlOpenVPN26$|^TestDataOpenVPN26$|^TestDataIPv6OpenVPN26$|^TestDataRekeyOpenVPN26$|^TestTLSAuthVariantsOpenVPN26$|^TestNegotiationPolicyOpenVPN26$|^TestNativeUDPFrameLimitInAuthenticatedMTU$|^TestCommunity27EpochPolicy$|^TestPullFiltersOpenVPN$|^TestRekeyUsageOpenVPN$|^TestOpenVPNMSSFix$|^TestUDPFragmentAndStubOpenVPN$|^TestProfileTLSPolicyOpenVPN$|^TestSessionExpiryOpenVPN$|^TestTunnelMetadataOpenVPN$|^TestPushUpdateAuthenticatedRekeyAndDNS$|^TestServerTrustAndExternalIdentity$|^TestPinnedCertificateValidityOpenVPN$" ./tests/interop'
```

Repeat with the pinned 2.7.9 executable and `OPENVPN_INTEROP_VERSION=2.7.9`.
As an unprivileged user with user namespaces, the same private `netns` mount
setup can be entered with `unshare -Urnm` before running the test binary, for
example after `mount --make-rprivate / && mount -t tmpfs tmpfs /run && mkdir -p
/run/netns && ip link set lo up`. Legacy 2.4.12/2.5.11 executables remain
explicitly unavailable/SKIP where not installed; do not substitute an
unpinned peer. Capture the exact commit, timestamps, Go/kernel versions,
peer digests, test names/subtests, PASS/FAIL/SKIP status and cleanup result in
the compatibility matrix. A zero-match `-run` is not a passing qualification;
a skipped privileged suite is never counted as a PASS.

## C05 negotiation and framing matrix

Use the full selector above on **each** modern peer and the legacy command
below on **each** historical peer. Both sets use disposable PKI and generated
credentials. Run the local cases with
`go test -race ./client ./profile ./internal/tlscontrol ./internal/session ./internal/mss ./internal/data ./tests/interop`.
Record each required subtest separately. A rejection case passes only on the
specified failure. A positive connection or traffic case must also succeed.

| Requirement | Pinned peer coverage | Independent or negative coverage |
| --- | --- | --- |
| Cipher agreement | 2.6.23 and 2.7.9 `TestAES192GCMOpenVPN` and `TestNegotiationPolicyOpenVPN26`. 2.4.12 and 2.5.11 `TestLegacyCommunityAEADPolicy`. | Exercise no common cipher and explicit fallback. No CBC negotiation. |
| Server purpose, name, revocation and pin lifetime | 2.6.23 and 2.7.9 `TestProfileTLSPolicyOpenVPN`, `TestServerTrustAndExternalIdentity`, `TestPinnedCertificateValidityOpenVPN`. | Matching pins still reject expired and future leaves before the credential callback. Include wrong name, KU/EKU, wrong pin, revoked and stale CRL. |
| SCRV1, CRV1 and OPEN_URL | 2.6.23 and 2.7.9 `TestInteractiveAuthenticationOpenVPN`. 2.4.12 and 2.5.11 `TestLegacyInteractiveAuthentication`. | Incorrect replies, cancellation and token reuse. The 2.4 management peer cannot perform OPEN_URL. Exclude that case from its pass count. |
| Push parsing and live changes | 2.6.23 and 2.7.9 `TestPullFiltersOpenVPN` and `TestTunnelMetadataOpenVPN`. | `TestPullFilterContinuation` checks filtering across parts. `TestPushTimerWidthsAndEscapedSeparators` and `TestPushUpdateKeepsRoutingRestrictions` reject unsupported separator escapes in typed values. `TestPushUpdateAuthenticatedRekeyAndDNS` uses an independent TLS peer. No claim of a stock live-update sender. |
| IPv6 prefixes and lifecycle | 2.6.23 and 2.7.9 `TestDataIPv6OpenVPN26`, `TestTunnelMetadataOpenVPN`, `TestSessionExpiryOpenVPN`, `TestRekeyUsageOpenVPN`. | `TestPushTimerWidthsAndEscapedSeparators` checks exact maximum values and rejects fractions or overflow before conversion. |
| MSS budgets and checksums | 2.6.23 and 2.7.9 `TestOpenVPNMSSFix`. | `TestMSSBudget`, `TestMSSFragmentFramingBudget`, `TestMSSClamp`, `TestMSSMalformedAndUnrelated` cover underflow, markers, IPv4/IPv6 and malformed headers. |
| Fragmentation, replay and compression | 2.6.23 and 2.7.9 `TestUDPFragmentAndStubOpenVPN`, `TestNegotiationPolicyOpenVPN26`. | `TestFragmentFramingCapacityAndSequenceWrap`, `TestFragmentRekeyDoesNotJoinGenerations` and `TestStubFramingRejectsCompressedAndEscapedTUN`. Only uncompressed forms are supported. |
| Legacy exclusions and epoch negotiation | 2.7.9 `TestCommunity27EpochPolicy` verifies negotiation and unsolicited selection rejection. | [C09 exclusions](../../docs/FEATURE_LEDGER.md#legacy-feature-exclusions-c09) include unsupported static keys and legacy algorithms. No epoch traffic support. |

## Compare OpenVPN 3 Core with OpenVPN Go

On Ubuntu 24.04 with Go on PATH, install these test-only build dependencies.

~~~sh
sudo apt-get install --no-install-recommends build-essential cmake ninja-build pkg-config \
  iproute2 libasio-dev libcap-dev libcap-ng-dev libfmt-dev liblz4-dev liblzo2-dev \
  libjsoncpp-dev libssl-dev libxxhash-dev python3
~~~

Build the external Core CLI from the pinned release archive and run it
against the same Community server as OpenVPN Go. Build directories belong
outside the Go module. Use an isolated Linux host with `/dev/net/tun` and
permission to create network and mount namespaces.

~~~sh
lab="$(mktemp -d)"
server="$(bash tests/interop/build-peer.sh 2.6.23 "$lab/server")"
core="$(bash tests/interop/build-openvpn3.sh "$lab/core")"
core_sha="$(cut -d ' ' -f1 "$lab/core/ovpncli.sha256")"
go mod download
sudo env PATH="$PATH" GOTOOLCHAIN=local GOMODCACHE="$(go env GOMODCACHE)" GOPROXY=off \
  OPENVPN_INTEROP_BIN="$server" OPENVPN3_INTEROP_BIN="$core" \
  OPENVPN3_INTEROP_SHA256="$core_sha" OPENVPN3_COMPARISON_JSON="$lab/comparison.json" \
  unshare --net --mount bash -c 'ip link set lo up && exec go test -race -count=1 -v -run "^TestOpenVPN3Differential$" ./tests/interop'
~~~

The job reports results and the two executable hashes as
`openvpn3-conformance`. Exit status is nonzero on an unexpected outcome
or a failed expected match. TLS versions, negotiated ciphers and transport
come from the respective client observations. Traffic is verified using
a real UDP round trip through the server's TUN. The Go side uses the
public packet API. Core uses a kernel TUN in a second network namespace.
The harness generates its own profiles, PKI and credentials.
For local runs, read the root-owned report with `sudo cat "$lab/comparison.json"`.
[Results and reference pins](../../docs/COMPATIBILITY_MATRIX.md#openvpn-3-core-differential-reference)

`bash tests/interop/build-peer.sh 2.6.22 /path/to/disposable/build`
builds the second pinned version and prints its executable path.

Run `go test -v -count=1 -run '^TestProfilesOpenVPN26$' ./tests/interop`
in the same environment for the profile cases alone. They generate inline
UDP and externally referenced TCP profiles and use an authentication
marker to verify that certificate rejection precedes password submission.

Run `go test -v -count=1 -run '^TestFailover' ./tests/interop` for mixed
UDP/TCP fallback, server restart, SNI and terminal-error coverage. The
test keeps one forwarding tunnel through three authenticated sessions and
verifies bidirectional traffic after each switch.

For the Xray adapter test, build the pinned peer with
`bash tests/interop/build-xray-peer.sh /path/to/disposable/build` and
pass its executable path in `XRAY_INTEROP_BIN`. Inside the same
isolated Linux environment, run
`go test -race -v -run '^TestXrayEgressOpenVPN26$' ./tests/interop`.
The test provisions a temporary veth pair and a nested network
namespace. It needs Linux TUN and network and mount namespace permissions.
Use `unshare --net --mount` when running it.

## Historical AEAD policy

Run the separately pinned 2.4.12 and 2.5.11 probes on a disposable Linux
test host. Install the normal peer build tools and `iproute2`. The 2.4.12
builder compiles a private OpenSSL 1.1.1w for that executable.

~~~sh
version=2.4.12  # repeat with 2.5.11
lab="$(mktemp -d)"
peer="$(bash tests/interop/build-peer.sh "$version" "$lab")"
go mod download
sudo env PATH="$PATH" GOTOOLCHAIN=local GOMODCACHE="$(go env GOMODCACHE)" GOPROXY=off \
  OPENVPN_LEGACY_BIN="$peer" OPENVPN_LEGACY_VERSION="$version" \
  unshare --net sh -c 'ip link set lo up && exec go test -race -v -count=1 -run "^TestLegacyCommunityAEADPolicy$|^TestLegacyInteractiveAuthentication$" ./tests/interop'
~~~

The legacy test first verifies that the strict default still rejects the
legacy negotiation before publishing a session. With explicit
`Endpoint.ClassicKM2` authorization it then verifies TLS 1.2, classic
key-method-2 derivation and `DATA_V2` traffic and server-initiated rekey over
TCP and UDP for negotiated AES-256/128/192. On 2.4.12 it also covers explicit
non-NCP fallback (matching hint accepted, mismatch rejected, AES-192 matching
accepted), non-NCP fallback-not-first, an NCP-enabled no-`IV_NCP=2` session
with fallback-not-first and push peer-id without cipher, and the absence of
`IV_NCP=2` when the offer omits AES-128-GCM. On 2.5.11 it verifies a pushed
cipher wins over fallback and that non-NCP still pushes the cipher.
No-common-cipher rejection is checked for both peers.

The same legacy environment also runs `TestLegacyInteractiveAuthentication`:
static SCRV1 OTP with token-preserving rekey traffic and incorrect-OTP retry,
management `client-auth` dynamic CRV1 username change/response and temporary
`TEMP` backoff on 2.4/2.5, and management `client-pending-auth` OPEN_URL on
2.5. OpenVPN 2.4 lacks `client-pending-auth`, so legacy OPEN_URL is recorded
as SKIP and covered by the independently authored protocol fixtures plus real
2.6.23/2.7.9 tests. The legacy selector includes both suites.

Run the explicit modern AES-192-GCM and B04/B05 interactive authentication
qualification with either pinned 2.6.23 or 2.7.9 peer:

~~~sh
OPENVPN_INTEROP_BIN=/absolute/path/to/openvpn-2.6.23 \
OPENVPN_INTEROP_VERSION=2.6.23 \
  go test -v -count=1 -run '^TestAES192GCMOpenVPN$|^TestInteractiveAuthenticationOpenVPN$' ./tests/interop
~~~

`TestInteractiveAuthenticationOpenVPN` qualifies pre-TLS callback gating,
static SCRV1/wrong-OTP/cancellation/token rekey, dynamic CRV1 username change and
wrong-OTP retry, `OPEN_URL` success/denial/insecure rejection and origin policy,
temporary `AUTH_FAILED,TEMP` backoff, and `interact`/`nointeract` bounded retry
using the pinned official reference servers.

The matrix also records [historical Community peers and MikroTik CHR](../../docs/COMPATIBILITY_MATRIX.md#historical-community-peers-and-mikrotik-chr).
The [isolated CHR recipe](../../docs/EXTERNAL_INTEROP.md#mikrotik-routeros)
starts a pinned disposable guest and verifies fixed-AEAD traffic across
reconnect and rekey on each listener.
Test each legacy or RouterOS build in an isolated environment. For RouterOS,
record the exact build, platform and exported profile fixture. Capture whether
the connection used a fixed cipher and which data format and key derivation
were observed. Include a default-policy rejection test for each option that
requires explicit compatibility mode.

## Authorized external profiles

Use the opt-in test for a pinned lab router or an account authorized for
provider compatibility testing. It reports stable failure codes and
negotiation features, and can send a synthetic reply probe through the tunnel
before and after a reconnect. [Commands and observed results](../../docs/EXTERNAL_INTEROP.md)
