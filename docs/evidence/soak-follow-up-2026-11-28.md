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

## 2026-12-14 pre-beta diagnostic follow-up (Seed 29)

Historical failures above are retained unchanged. A fresh investigation on the
pre-beta hardening branch (branched from `da295ad60288b3fa0fca4dcf282c76802dc5a589`,
Go `1.26.11`, `-race`, isolated Linux `unshare -Urn` namespaces on WSL2
`6.6.114.1-microsoft-standard-WSL2`) exercised both the unchanged 8-second
fixture soak (`TestLossySessionSoak`) and a separate opt-in diagnostic using
the production default 60-second `HandshakeTimeout`
(`TestLossySessionSoakSeed29ProductionBudget`) against both pinned Community
peers (OpenSSL 3.0.13, DCO disabled):

- **OpenVPN Community 2.6.23** (executable SHA-256
  `e73349a42fe1c8630ace00cc75b6e6e5c86c65981fe5ae2cd3ab1c680611ed52`)
- **OpenVPN Community 2.7.9** (executable SHA-256
  `c7bffd3b7b4e5c8ae9c2c5958b65121fd429b6c3b8a9ce4060c766c8c00e0994`)

### Observed results (unchanged 8-second `TestLossySessionSoak` fixture)

Recorded during initial branch reproduction (pre-`11a45c3`, with the unchanged
8-second `HandshakeTimeout` and 8-second `waitForKeyID` fixture bounds):

- **OpenVPN 2.6.23:** 10 passes and 1 failure across 11 unmodified Seed 29 runs
  (`TestLossySessionSoak/3` timed out at `8.001s` in `phase=tls_verification`
  on Key ID 2), plus 1 failure in 5 packet-traced 4-lease diagnostic runs.
- **OpenVPN 2.7.9:** 5 passes and 3 failures across 8 unmodified Seed 29 runs
  (two 8-second `waitForKeyID` timeouts waiting for Key ID 2 on lease 3, and
  one `8.001s` `phase=reset_ack` timeout on Key ID 3 following a lost Key ID 2
  final ACK).
- **Existing nightly seeds (`34`, `2131`, `59341`):** 3/3 passed on both 2.6.23
  and 2.7.9 under `-race` (`9.84s–12.15s`, heap `553–569 KiB`, 5 goroutines).
  `TestRekeyWaitsForSharedAdmission` and `TestUDPRekeyRecoversLostPreviousACK`
  also passed on both peers under `-race`.

### Observed results (production-budget Seed 29 diagnostic on exact commit)

Executed on exact clean commit `11a45c3dda7988a58835d24cb49bdf9ee72d7791`
(clean working tree, Go `1.26.11`, `-race`) via:

~~~sh
OPENVPN_INTEROP_BIN="$PEER" OPENVPN_SOAK_SEED29_DIAG=1 \
    go test -race -v -count=1 -timeout 3m ./tests/interop \
    -run '^TestLossySessionSoakSeed29ProductionBudget$'
~~~

This opt-in test keeps `TestLossySessionSoak` unchanged and runs the same
4-client, 400-packet Seed 29 workload with the production default
`HandshakeTimeout` (`60s`, via `cfg.HandshakeTimeout = 0`) and a 30-second
`waitForKeyIDWithin` wait, asserting `Connections == 1 && Reconnects == 0`,
at least two completed generation-1 rekeys with `Code == ""`, and verified
post-rekey bidirectional tunnel echo traffic:

- **OpenVPN 2.6.23:** **5/5 passes, 0 failures** across 5 isolated attempts
  (wall times `20.25s`, `18.96s`, `17.70s`, `14.63s`, `17.32s`; heap
  `557–563 KiB`; 5 goroutines). Every lease completed `rekeys=[1 2]` or
  `rekeys=[1 2 3]` with `connections=1` and `reconnects=0`.
- **OpenVPN 2.7.9:** **5/5 passes, 0 failures** across 5 isolated attempts
  (wall times `14.68s`, `17.29s`, `14.67s`, `14.37s`, `16.96s`; heap
  `563–569 KiB`; 5 goroutines). Every lease completed `rekeys=[1 2]` or
  `rekeys=[1 2 3]` with `connections=1` and `reconnects=0`.

### Observations vs. inference and remaining limitations

Observed facts:

1. In packet-traced 2.6.23 runs, every delivered control packet on lease 3
   (`seed=32`) completed in `< 12 ms`, and `ackLane` recovered lost
   previous-generation ACKs.
2. Lease 3 (`rand.NewPCG(32, 1)` / `rand.NewPCG(32, 2)`) injects a tight
   5-packet loss cluster at client→server indices `[286, 290, 295]` and
   server→client back-to-back indices `[293, 294]`. None of the 12 leases in
   nightly seeds `34`, `2131` or `59341` have an equivalent cluster in that
   range.
3. At checkpoint `seq = 2*400/3 = 266`, lease 3 pauses data traffic inside
   `waitForKeyID(t, c, 2)` just as Key ID 2 begins, aligning Key ID 2's control
   flights with that 5-loss cluster. Under the documented 2-second exponential
   backoff (`2s -> 4s -> 8s`, shared by OpenVPN-Go and the OpenVPN 2.6.23/2.7.9
   reference peers), losing one flight twice (`2s + 4s = 6s`) and a subsequent
   flight once (`+2s`) requires `~8.03s`, exceeding the unchanged 8-second
   fixture `HandshakeTimeout` (`tests/interop/control_test.go`) and
   `waitForKeyID` limit (`tests/interop/data_test.go`).
4. Under the production default 60-second `HandshakeTimeout`, lease 3 completed
   in-session rekeys without reconnecting in 5/5 attempts on 2.6.23 and 5/5
   attempts on 2.7.9 (taking `14.37s–20.25s` total).

Inference and scope limits:

- These observations are consistent with the 8-second test-fixture deadline
  cutting off standard exponential backoff under `seed=32`'s loss cluster, and
  no production rekey state-machine, activation, replay or race defect was
  identified.
- However, this bounded 5+5 diagnostic sample does **not** prove the root cause
  for every historical or unobserved failure mode (including the single 2.7.9
  `phase=reset_ack` Key ID 3 timeout observed under the 8-second gate) and does
  **not** rule out rare production defects outside these runs.
- A deterministic `synctest` unit test
  (`TestSoftResetRecoversClusteredLossAndBackoff` in
  `internal/control/reliable_test.go`) verifies scripted reliable-control-layer
  retransmission timing (`2s -> 4s -> 2s`, with no premature resends before each
  deadline) without claiming full end-to-end TLS/rekey proof and without
  changing production timers or relaxing `TestLossySessionSoak`.
- Because the unchanged 8-second `TestLossySessionSoak` gate still fails
  intermittently on Seed 29, Seed 29 is **not** added to
  `.github/workflows/lossy-soak.yml` (nightly retains `[34, 2131, 59341]`), and
  issues `#120` and `#213` remain open (`Refs`, not closed).
