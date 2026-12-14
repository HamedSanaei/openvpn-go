# Native soak fixture expiry and seed 29

The previous 64-tunnel, unpaced UDP soak used 360-second windows and
certificates minted with a one-hour validity. The job finished ten
full-traffic windows, sent 2,430,844 packets in window 11, and had zero
sent or received packets in window 12. The driver reported certificate
verification failure during rekey or reconnect. The run terminated
after 4,321 seconds. This run did not qualify 24-hour stability.

Revision `c306fad` adds synthetic certificates for the entire planned
workload, with time for setup and peer restarts. A test verifies both
server and client certificate chains at the final planned 72-hour
rekey, and verifies that they are rejected after expiry.

The eight-tunnel short stress gate passed against signed Community
2.6.23 and 2.7.9 on WSL2 under the race detector, and with Community
2.6.23 on the dedicated two-vCPU test host. The gate included one
peer restart, a two-second rekey interval and verified tunnel echoes.
A fresh 64-tunnel, 24-hour run with Community 2.6.23 was started on
the dedicated host using the same configuration as the failed run.
Only the short gate has a completed result. The full 24-hour and
72-hour results are still required.

## Separate seeded loss workload

The two-client, 96-packet seed-29 test passed with signed Community
2.6.23 and 2.7.9. With four clients and 400 packets per client, three
isolated race-enabled attempts with 2.6.23 each timed out waiting for
key ID 2 on lease 3 after successfully installing key ID 1. Two of
three attempts passed with 2.7.9. The remaining attempt had the same
key-ID timeout. The relay applies each lease's derived seed to that
run's arrival order. The failure of the wider workload remains open.

~~~sh
OPENVPN_LOAD_SESSIONS=8 OPENVPN_LOAD_REKEY=2 OPENVPN_LOAD_RESTART_EVERY=2 \
    bash tests/interop/native-load.sh "$PEER" "$SHORT_REPORT"

OPENVPN_LOAD_SESSIONS=64 OPENVPN_LOAD_SECONDS=360 OPENVPN_LOAD_WINDOWS=240 \
    OPENVPN_LOAD_REKEY=60 OPENVPN_LOAD_RESTART_EVERY=20 \
    bash tests/interop/native-load.sh "$PEER" "$DAY_REPORT"
~~~

Use 720 windows for the 72-hour qualification workload.
[Native workload and evidence requirements](../NATIVE_LOAD.md)

## 2026-12-14 pre-beta root-cause follow-up (Seed 29)

Historical failures above are retained unchanged. A fresh investigation on the
pre-beta hardening branch (branched from `da295ad60288b3fa0fca4dcf282c76802dc5a589`,
Go 1.26.11, `-race`, isolated Linux `unshare -Urn` namespaces on WSL2
`6.6.114.1-microsoft-standard-WSL2`) reproduced and isolated the intermittent
four-client, 400-packet Seed 29 lease 3 (`seed=32`) timeout:

- **OpenVPN Community 2.6.23** (`e73349a42fe1c8630ace00cc75b6e6e5c86c65981fe5ae2cd3ab1c680611ed52`):
  10 passes and 1 failure across 11 unmodified runs (`TestLossySessionSoak/3`
  timed out at `8.001s` in `phase=tls_verification` on Key ID 2), plus 1 failure
  in 5 packet-traced 4-lease diagnostic runs.
- **OpenVPN Community 2.7.9** (`c7bffd3b7b4e5c8ae9c2c5958b65121fd429b6c3b8a9ce4060c766c8c00e0994`):
  5 passes and 3 failures across 8 unmodified runs (two 8-second `waitForKeyID`
  timeouts waiting for Key ID 2 on lease 3, and one `8.001s` `phase=reset_ack`
  timeout on Key ID 3 following a lost Key ID 2 final ACK).
- **Existing nightly seeds (`34`, `2131`, `59341`):** 3/3 passed on both 2.6.23
  and 2.7.9 under `-race` (`9.84s–12.15s`, heap `553–569 KiB`, 5 goroutines).
  `TestRekeyWaitsForSharedAdmission` and `TestUDPRekeyRecoversLostPreviousACK`
  also passed on both peers under `-race`.

### Confirmed root cause

Control-packet traces and inspection of `testkit.Relay`'s deterministic PCG
loss stream confirm this is a **test-fixture timing boundary under clustered
packet loss**, not a production rekey state-machine, activation, replay or race
defect:

1. Every delivered control packet on lease 3 (`seed=32`) completed in `< 12 ms`,
   and `ackLane` recovered lost previous-generation ACKs cleanly.
2. Lease 3 (`rand.NewPCG(32, 1)` / `rand.NewPCG(32, 2)`) injects a tight
   5-packet loss cluster at client→server indices `[286, 290, 295]` and
   server→client back-to-back indices `[293, 294]`. None of the 12 leases in
   nightly seeds `34`, `2131` or `59341` have an equivalent cluster in that
   range.
3. At checkpoint `seq = 2*400/3 = 266`, lease 3 has sent ~283 packets and
   pauses data traffic inside `waitForKeyID(t, c, 2)` just as Key ID 2 begins,
   driving Key ID 2's control flights directly through the 5-loss cluster.
4. Under the documented 2-second exponential backoff (`2s -> 4s -> 8s`, shared
   by both OpenVPN-Go and the OpenVPN 2.6.23/2.7.9 reference server), dropping
   three distinct flights once takes `6.06s` (barely passing), whereas a single
   extra keepalive shifts `id=1`'s retry onto `#290` (dropped twice: `2s + 4s =
   6s`) followed by `id=3` hitting `#295` (`+2s`), requiring `8.03s` — just
   beyond the test fixture's 8-second `HandshakeTimeout` (`tests/interop/control_test.go`)
   and `waitForKeyID` limit (`tests/interop/data_test.go`). The production
   default `HandshakeTimeout` is `60s`.

A deterministic `synctest` unit regression
(`TestSoftResetRecoversClusteredLossAndBackoff` in
`internal/control/reliable_test.go`) now verifies this exact multi-loss
`SoftReset` sequence without modifying production reliability timers or
arbitrarily relaxing test timeouts. Because Seed 29 remains sensitive to the
unchanged 8-second fixture limit, it is not added to
`.github/workflows/lossy-soak.yml`; the nightly matrix retains `[34, 2131,
59341]`.
