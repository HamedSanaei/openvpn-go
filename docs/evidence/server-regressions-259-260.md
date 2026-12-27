# Server admission, routing and accounting regressions

These checks cover [#259](https://github.com/HamedSanaei/openvpn-go/issues/259)
and [#260](https://github.com/HamedSanaei/openvpn-go/issues/260) against
[FR-013, SEC-004, SEC-005, SEC-010 and NFR-006](../REQUIREMENTS.md).
They exercise the existing [server contract](../adr/0011-server-boundaries.md)
and [protocol baseline](../PROTOCOL_BASELINE.md). The scope is functional
correctness and cleanup. Production capacity and sustained load remain separate.

## Deterministic and loopback coverage

| Issue | Check | Go tests |
|---|---|---|
| #259 | Global work, verified IP table, concurrent handshakes and recovery after rate limiting | [TestAdmissionLimiterPreAuthTokenBucketDeterministic, TestAdmissionLimiterBoundedIPTableAndRateLimit, TestProtectedUDPPreAuthCryptoBudgetAndActiveSessionIsolation, TestTCPPreAuthFloodBoundsPendingAndReleasesReservations, TestUDPPreAuthPendingCapAndRelease](../../server/admission_test.go) |
| #259 | Rejected and repeated resets, protected modes, endpoint binding and expiration | [TestServerMuxRejectsWrongInitialResetsThenBindsDuplicate](../../internal/control/server_test.go), [TestControlProtectionModesAndForcedCookiesEndToEnd, TestCookieEngineVerificationAndExpiry](../../server/admission_test.go) |
| #259 | Lost reset ACK followed by first control, lost wrapped key followed by retransmission, wrong endpoint, invalid key, wrong ACK and expired cookie. Check exact opens and challenges, peak one pending handshake, a single stable endpoint and bidirectional service | [TestUDPCookieContinuationAfterLoss](../../server/cookie_continuation_test.go) |
| #259 | Replay, collision, stale ciphertext, identity continuity, and endpoint release | [TestUDPFloatRejectsReplayFreshnessMalformedAndSpoofedPayload, TestUDPFloatCollisionWithSameUserDuplicateAllow, TestUDPFloatReusedPeerIDStaleCiphertextRejected, TestUDPFloatPreservesSessionIdentityAndAccounting, TestUDPFloatShutdownDrainsCandidatesAndReservesEndpoint](../../server/float_test.go) |
| Both | Stale session expiry, cleanup and reservation lifetime | [TestStaleSessionExpirationReleasesIdentityAndPool, TestMultiClientGoroutineCleanup, TestSessionReservationHeldUntilWorkersExit](../../server/multiclient_test.go) |
| #260 | Both address families, sibling and unrelated owners, exhausted pools, exact counters through rekey and cutoff, two route misses, reused leases and peer ID, stale frame rejection and one final record per session | [TestSessionDualStackAccountingAcrossLeaseReuse](../../server/lease_accounting_test.go) |
| #260 | Source checks, destination isolation, racing admissions and rollback | [TestServerRoutingDualStackOwnershipSpoofAndDestination](../../server/routing_test.go), [TestPoolExhaustionAndSessionRollbackLive](../../server/pool_test.go) |
| #260 | Per-session and per-user cutoff, rekey continuity and frozen final counters after stale route selection | [TestSessionDisconnectTargetedConcurrentAndLifecycle, TestSessionAccountingRekeyContinuity, TestSessionFinalAccountingFreezesStaleRouteEnqueue](../../server/accounting_test.go) |

On 2026-12-27 UTC the 23 named tests passed with the race detector on
Go 1.26.11 linux/amd64, WSL2 kernel `6.18.33.2-microsoft-standard-WSL2`.
The working tree was based on `29d78f5f111e86e242f8ba5d9d0057419bf3c015`.
The stale-route case also passed 25 consecutive race runs over TCP and UDP.
Its bounded wait allows a transport write to return and publish TX after
the peer reads the reply. It still requires exactly one RX and one TX.

Run the three changed loopback tests from the repository root with

```sh
GOTOOLCHAIN=local go test -race -count=1 ./server \
  -run '^Test(UDPCookieContinuationAfterLoss|SessionDualStackAccountingAcrossLeaseReuse|SessionFinalAccountingFreezesStaleRouteEnqueue)$'
```

## Community clients

On the same date, the [native server tests](../../tests/interop/server_test.go)
passed with the race detector for each of the two pinned test binaries in
the [A11/A12 local rerun](a11-a12-server-adapter-2026-12-26.md#environment-and-pins).
Each run used isolated Linux network and mount namespaces and generated test
identities. Use the [isolated harness](../../tests/interop/README.md) with
the corresponding `OPENVPN_INTEROP_BIN` and `OPENVPN_INTEROP_VERSION` and
run the following inside the namespace.

```sh
GOTOOLCHAIN=local go test -v -race -count=1 ./tests/interop \
  -run '^TestNativeServerOpenVPN(ProtectionAndCookies|AccountingAndDisconnect|MultiClientPoolAndRekey)$'
```

| Test | 2.6.23 | 2.7.9 |
|---|---|---|
| TestNativeServerOpenVPNProtectionAndCookies | PASS | PASS |
| TestNativeServerOpenVPNAccountingAndDisconnect | PASS | PASS |
| TestNativeServerOpenVPNMultiClientPoolAndRekey | PASS | PASS |

The accounting case compares unrelated sessions before and after targeted
cutoff. Linux can emit ICMPv6 router solicitations on a newly configured
IPv4-only TUN. Only the source-ownership drop count may increase in that
comparison. Identity, payload packets, bytes and every other counter must
remain unchanged. The in-memory tunnel test checks exact ownership drops.
The rekey case requires a second key installation on the same connection,
exact payload totals in both directions and matching final counters after
targeted disconnect.
