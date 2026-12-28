# Native load and lifecycle evidence

For OpenVPN Community or Go clients driving the Go server, see the
[multi-peer server harness](SERVER_LOAD.md). It uses a separate report schema.

Run from a clean Linux checkout on a dedicated lab host. The test starts
a signed Community peer with generated certificates and sends synthetic
packets over a loopback-only Linux network namespace. It also creates a
PID namespace so an interrupted run removes the peer and its routes.
The wrapper needs passwordless `sudo` for its isolated local run, Python
3, `iproute2`, a TUN device, and the Go version in `go.mod`. Place output
outside the checkout. Build each external reference using the signed
peer instructions. [Reference builds](../tests/interop/README.md)

~~~sh
bash tests/interop/native-load.sh "$PEER" "$PRIVATE_OUTPUT"
~~~

The defaults are UDP, one tunnel, three 3-second windows, one second of
warmup, and mixed 64/256/1400-byte IPv4 packets with a four-packet
request window. Set `OPENVPN_LOAD_NETWORK` to `tcp` or `udp`,
`OPENVPN_LOAD_PACKETS` to `64`, `256`, `1400` or `mixed`, and
`OPENVPN_LOAD_SESSIONS` to the required count up to 1,000. The 1,000 limit
is a lab input bound. Test the workload at higher counts only on
capacity-qualified infrastructure. Keep CPU affinity and frequency
policy, peer hash, tunnel count, packet sizes, window width, warmup and
sample duration fixed between runs. Record NIC and offload settings for
any separate physical-network experiment.

`metrics.jsonl` records delivered payload, successful echo RTT percentiles,
silent and failed tunnels, queues, recent rekeys, connection counts, and
driver-process CPU, heap, stack, RSS, GC, goroutines and open descriptors.
It also records UDP kernel errors and recovery intervals. The companion
`metrics.jsonl.cleanup.json` records resources before setup and after joins.
The client queue snapshots retain each generation's drops and high-water
marks through teardown. Drops accumulate across generations and the
high-water mark is the maximum occupancy seen over the client's lifetime.
`Stats.EarlyRekeyDrops` separately counts expired, rejected or overflowing
ciphertext held while a replacement receive key was pending. Reports with
`drop_schema: 1` also contain per-window deltas for authenticated invalid,
oversized and IPv6-policy payloads, rejected/expired/overflowing fragment
state, early-rekey drops and client-local packet drops. The same schema also
reports UDP control-lane overflow and transport datagrams discarded for short
buffer, oversize, empty datagram, malformed header or unexpected DATA_V1/DATA_V2
format. Keepalives, ordinary incomplete fragment assembly and intentional
stale-key/control traffic are not drops. New native reports write a
`metrics.jsonl.drop-schema.json` capability marker; external environment
metadata records the same schema. The marker also declares `stage_schema: 1`
for current packet-stage runs. Historical reports without the marker remain
readable as legacy evidence. A declared current run requires every row to
carry the exact row schema and complete stage fields; removing the marker or
all stage fields from every row cannot downgrade the run to legacy evidence.
Markerless rows carrying stage fields, malformed or mixed markers, missing
reset counts, nonzero unexpected drops, nonzero queue drops and counter resets
are rejected. A legacy/full comparison reports its coverage explicitly and is
not labelled as a full drop qualification. The injected early-rekey,
packet-local and queue-drop cases are covered by deterministic gate tests.
`stage_schema: 1` rows add packet-stage evidence for application write
acceptance (`write_accepted`, equal to `sent`), write/read deadline exits,
cancellation, unmatched or duplicate replies, pending-cap rejections,
successful session data-path writes (`session_write_successes`), delivery to
the application (`delivered_to_application`) and traffic-counter resets.
Authenticated receive before queueing and payload validation is not separately
instrumented; the row reports delivery, while rejected authenticated payloads
stay in the reason counters. `session_write_successes` is a logical
successful client data-path write count, not a syscall or datagram count.
`unmatched_responses` combines invalid, duplicate and stale replies.
Window snapshots are cumulative: a row may lag in-flight work or include
prior-window traffic, so the field is diagnostic evidence, not a packet-for-
packet reconciliation. Zero forwarding and delivery counts beyond one bounded
batch per session are rejected. Rows without a run-level stage declaration
remain readable as legacy evidence; the gate never substitutes zero for a
missing historical counter. The pending cap remains 1,024 retained requests
per tunnel, and any cap hit fails the warmup or measured window.
RTT percentiles are upper bounds from fixed histogram buckets. CPU
includes the Go client, echo and load generator in the driver process.
The Community peer runs in a separate process. Use separate profiles and
NIC counters when attributing saturation. These loopback measurements do
not qualify physical capacity or the optional adapters.

Use `OPENVPN_LOAD_PROFILE=1` for short CPU, heap, mutex and block profile
runs. For baseline comparisons set `OPENVPN_LOAD_HARNESS` to the same
absolute test source in both checkouts. The gate uses unprofiled clean
checkouts on the same controlled runner and verifies environment and
workload metadata, finite complete samples, variance, median goodput,
CPU per Gbit, p99 and an operator-supplied loss ceiling. The optional
workflow requires a dedicated `openvpn-native` runner. Regular CI checks
allocation counts in `TestReusableDataAllocationBudget`.
[Native workflow](../.github/workflows/native-load.yml) · [Comparison tool](../tools/check_native_load.py) · [Benchmark protocol](PERFORMANCE_BENCHMARKS.md)

Schema 2 compares the driver and peer scheduling policy, nice level, CPU
affinity, effective cpuset and visible finite cgroup v2 CPU quotas. The
harness reads those settings from the running participants at startup and
at window boundaries, including after peer restarts. Use a runner with the
participant CPU hierarchy visible. Legacy reports and runs with unverifiable
or changing participant constraints are ineligible for the comparison gate.

New reports include the delivered packet counts for 64-, 256- and
1,400-byte inner IP packets. The gate validates the exact UDP payload
bytes after excluding the 28-byte IPv4 and UDP headers. Earlier mixed
reports without per-size counts use the minimum and maximum sizes as
bounds. Fixed sizes have exact byte accounting even in older reports.
Pass `--max-rss-bytes` or `--max-fds` to set an absolute ceiling for
each sampled window on both revisions. Set those limits from runner
calibration and leave them unspecified for descriptive reporting.

Use the workflow with an empty baseline to repeat the selected commit
and estimate runner variance before pinning a baseline. Select both
transports and all packet workloads for the calibration matrix. Keep
the session count and ownership mode fixed for each comparison. Run a
separate calibration for each tunnel count or adapter mode used as a
release gate. The workflow keeps raw samples for every completed case,
including cases rejected by the comparison.

The dedicated workflow applies the median and per-window loss ceilings
independently. The per-window ceiling defaults to the workflow's median
budget. Use `window_loss_ppm` to set a separate hard ceiling or
`median_only_loss` to select the median policy explicitly. The CLI
keeps median-only behavior unless `--max-window-loss-ppm` is set.
All selected measurement windows count, including any configured
peer restart windows. Run a separate restart workload with its own
recovery and loss objective when it needs a different budget.

The same comparison can run on an isolated Linux workstation with two
clean checkouts, a pinned peer and an operator-calibrated loss budget.

~~~sh
OPENVPN_LOAD_NETWORK=both OPENVPN_LOAD_PACKETS=all \
    bash tests/interop/native-compare.sh "$BASELINE_TREE" "$CANDIDATE_TREE" \
    "$PEER" "$NEW_REPORT_DIR" "$MAX_LOSS_PPM"
~~~

## Soak protocol

First run a short bounded check with `OPENVPN_LOAD_REKEY=2`,
`OPENVPN_LOAD_WINDOWS=3`, and `OPENVPN_LOAD_RESTART_EVERY=2`. The test
stops the local peer for five seconds and records time from restart to
first validated response per tunnel. Use 360-second windows and 240 or
720 samples for an uninterrupted 24-hour or 72-hour run, respectively.
Use `OPENVPN_LOAD_PAUSE_US` to pace request windows during a calibrated
workload. Establish throughput, p99, loss, per-tunnel recovery and RSS/descriptor ceilings for
the hardware and workload before drawing an acceptance decision. Compare
similar windows after warmup and after restart. Retain the raw sanitized
time series and verify cleanup before rerunning.

The seeded loss and reorder suite exercises a separate workload. Seed 29
on `923f51e` lost the final ACK for the first rekey. The client closed
that control lane before it could acknowledge the retransmission, and the
peer rejected the next key ID while the first exchange was incomplete.
The fix lets the previous UDP lane send ACKs during a locally initiated
rekey until the new peer reset is accepted. A controlled packet-loss test
failed on the 2.6.23 baseline and passed on the candidate with Community
2.6.22, 2.6.23 and 2.7.9.

Repeated seed 29 runs also exposed a separate timing-sensitive outcome
during the next key's TLS exchange. The candidate passed one traced run
and two out of five untraced runs. A seed selects relay randomness for
the actual arrival order, which can differ between runs. Existing
deadlines and test assertions still apply. Production SLO evaluation and
the 72-hour soak remain pending.

Long native runs now mint a synthetic CA and leaf certificates with
a validity period covering the planned windows, warmup, scheduled peer
restarts and two hours of margin. The usual short test certificates
still expire after one hour. The runner continues to verify certificate
identity and expiry during every rekey and reconnect.
[Soak restart and seed-29 evidence](evidence/soak-follow-up-2026-11-28.md)

## Workstation measurements

On WSL2 Linux amd64 `6.18.33.2-microsoft-standard-WSL2`, Intel Core
i5-13450HX, Go 1.26.11, baseline main `923f51e`, three microbenchmark
samples gave these medians. These are local development measurements.

| Workload | Baseline allocations / bytes per operation | Candidate allocations / bytes per operation |
|---|---:|---:|
| 1,400-byte AES-256-GCM seal/open pair | 4 / 3,104 | 0 / 0 with caller-owned buffers |
| Invalid AES-256-GCM frame, copying API | 2 / 1,552 | 1 / 1,536 |
| Cancellable native UDP echo, 1,400 bytes | 12 / 689 | 6 / 305 |
| Cancellable native TCP echo, 1,400 bytes | 13 / 690 | 7 / 306 |

The owned data path retains one ciphertext copy at the queue boundary.
It decrypts into that frame's storage and clears discarded or consumed
plaintext. Fragmentation still uses bounded reassembly storage. Socket
operations reuse direction-local deadline synchronization and retain the
per-call cancellation hook and session write deadline.

Native 1,400-byte socket echoes sampled one round trip in 17. Median
p99 across the three runs was 21.32 to 18.12 µs on TCP and 14.47 to
14.35 µs on UDP. Both directions retain independent cancellation and
restore their deadline before reusing the socket. The owned invalid-tag
and replay benchmarks recorded zero allocations for the 1,400-byte
AES-256-GCM cases. Load reports also include allocation counts and
allocated bytes during each complete measurement window.

With signed Community 2.6.23, three profiled two-second UDP mixed windows
per run measured 216.74 → 225.49 Mbit/s at one tunnel and 599.67 → 611.13
Mbit/s at 16 tunnels. Approximate p99 improved from 0.331 to 0.264 ms and
from 1.576 to 1.261 ms. At 16 tunnels sampled mutex delay attributed to
`Session.write` fell from roughly 0.12 s to 0.05 s, accounting for 2.90%
and 1.47% of the respective mutex profiles. The sample does not justify
splitting generation ownership, so key installation and replay state
continue to share the existing synchronization. Dedicated runner
calibration remains pending.
[Multicore TCP and UDP contention measurements](evidence/session-contention-2026-11-28.md)

The virtual workstation exposed no DCO generic-netlink family and had no
native Ethernet target for the 1/10 GbE comparison. [DCO evaluation](adr/0008-linux-data-offload.md)

In the Linux amd64 socket prototype, `sendmmsg` and `recvmmsg` at 1,400
bytes used 2.0 calls per packet for batches of one and 0.0625 for batches
of 32. The respective median payload rates were about 309 and 725 MB/s
across three loopback samples. Copy and scatter/gather TCP framing both
used zero allocations. Their 1,400-byte medians were 6.40 and 6.17 µs
per echo. These tests evaluate the primitive I/O mechanisms. Fairness,
tail latency, cancellation, rekey under saturated traffic and the cost of
batch management in the tunnel remain qualification gates for adoption.

## Dedicated lab comparison

The authorized lab is a KVM guest with one AMD EPYC-Genoa vCPU, about
2 GiB RAM, Linux `7.0.0-44-generic`, Go 1.26.11 and signed Community
2.6.23. The runner used isolated userspace networking, `GOMAXPROCS=1`,
and lower scheduling priority. The data use three 3-second mixed
packet windows at 64 simultaneous active tunnels.

| Transport | Payload goodput baseline → candidate | p99 baseline → candidate | Loss baseline → candidate | Driver CPU s/Gbit baseline → candidate |
|---|---:|---:|---:|---:|
| UDP | 128.50 → 125.37 Mbit/s | 16.20 → 18.28 ms | 2.08% → 1.88% | 4.311 → 4.265 |
| TCP | 101.85 → 110.72 Mbit/s | 18.28 → 19.43 ms | 2.24% → 1.76% | 5.751 → 5.265 |

All tunnels exchanged validated traffic. The host and workload have no
calibrated performance budget. The observed loss and p99 changes leave
larger capacity targets, sustained comparisons and release gating open.

The paced eight-tunnel UDP check returned all 44,954 echoes over three
windows. It recorded 16 total connections, 32 recent successful rekeys
and a recovery p99 of about 579 ms after restarting the local peer.
Goroutines returned to two after cleanup. File descriptor snapshots were
four before setup and six after cleanup, so longer observation is needed
before drawing conclusions about descriptor stability.

The host then ran the same mixed workload with normal process priority,
default Go scheduler settings and no request pacing. Table entries are
baseline → candidate across three 3-second windows. RSS and silent
tunnels are the highest readings in the candidate windows.

| Transport | Tunnels | Goodput (Mbit/s) | p99 (ms) | Loss | RSS (MiB) | Silent tunnels |
|---|---:|---:|---:|---:|---:|---:|
| UDP | 64 | 115.78 → 125.22 | 17.21 → 18.28 | 2.29% → 1.93% | 36.5 | 0 |
| UDP | 128 | 119.61 → 126.67 | 31.55 → 35.62 | 6.57% → 5.31% | 61.5 | 0 |
| UDP | 256 | 113.10 → 130.14 | 48.23 → 45.39 | 14.71% → 12.69% | 115.8 | 0 |
| UDP | 512 | 98.02 → 107.28 | 65.31 → 54.45 | 31.34% → 29.14% | 220.5 | 24 |
| UDP | 1,000 | 72.06 → 73.98 | 135.18 → 106.07 | 55.83% → 55.14% | 414.3 | 150 |
| TCP | 64 | 109.29 → 120.05 | 19.43 → 15.24 | 2.03% → 1.76% | 33.9 | 0 |
| TCP | 128 | 107.23 → 105.71 | 26.31 → 37.85 | 6.04% → 4.97% | 56.2 | 0 |
| TCP | 256 | 93.36 → 91.33 | 78.34 → 83.23 | 14.69% → 12.51% | 104.4 | 0 |
| TCP | 512 | 72.31 → 83.85 | 99.83 → 78.34 | 34.59% → 34.35% | 197.4 | 159 |
| TCP | 1,000 | 57.28 → 71.20 | 162.15 → 112.70 | 59.51% → 54.74% | 363.5 | 193 |

All 1,000 tunnels established. At 512 and 1,000, some tunnels recorded
no validated response in at least one window. At 256, loss exceeded 12%
despite every tunnel returning data. These results bound observed load on
the one-vCPU lab and leave production capacity unqualified. Capacity
planning also needs long-duration measurements under the intended
application workload and an explicit loss and tail latency budget.

The allocation-instrumented run used code at `a463411`, the `923f51e`
baseline and the same test source for both. It covered 64-, 256- and
1,400-byte packets and a mixed workload over both transports with
64 tunnels. Each case ran three two-second windows at full priority.

| Mixed workload | Driver allocations per validated echo | Allocated bytes per validated echo | p99 (ms) |
|---|---:|---:|---:|
| UDP | 29.68 → 19.52 | 5,807.9 → 3,643.6 | 16.196 → 17.208 |
| TCP | 30.75 → 20.48 | 5,817.1 → 3,634.0 | 17.208 → 21.931 |

Each validated echo includes transmission and reception. The driver
counts include the test harness and echo handling. The packet-size
matrix reduced allocations in every case, while p99 varied and exceeded
the proposed 10% budget in some cases. The evidence includes GC cycles,
CPU, latency, loss, and memory for all 48 windows. [Raw sanitized samples](evidence/native-load-full-power-2026-11-27.jsonl)

Separate profiles of the same 64-tunnel mixed workload measured cumulative
mutex delay attributed to `Session.write` at 4.56 → 9.39 ms for UDP and
1.71 → 1.17 ms for TCP. Each profile covered roughly six seconds of traffic.
The sampled `alloc_space` totals displayed by pprof over each complete
profiled process were 871.14 → 575.23 MB for UDP and 792.41 → 381.90 MB
for TCP.
These totals also include setup and the workload driver. Use the
per-validated-echo counts above for comparisons with different delivery rates.
The two transports moved in different directions. The single-vCPU results
and the workstation profiles support retaining the atomic key transition
in the shared mutex until synchronized tests on more cores establish the
cause of the tail latency changes.

In the unrestricted reconnect test with Community 2.6.23, all 64, 256
and 1,000 TCP tunnels recovered after a shared peer restart. In-flight
attempts never exceeded eight, the queue rejected none, and all admission
slots were released. The test also verified traffic after recovery and
a scheduled rekey across all 64 tunnels in the first case.

| Tunnels | Recovery p50/p95/p99 (ms) | Peak waiting | Failed attempts | Driver CPU (s) | RSS (MiB) | FDs |
|---:|---:|---:|---:|---:|---:|---:|
| 64 | 141 / 212 / 213 | 56 | 0 | 0.087 | 29.0 | 73 |
| 256 | 382 / 744 / 764 | 248 | 0 | 0.398 | 82.1 | 265 |
| 1,000 | 1,675 / 3,226 / 3,366 | 992 | 54 | 1.832 | 288.2 | 1,009 |

Run `TestConcurrentReconnectAdmission` in an isolated loopback-only
namespace with `OPENVPN_RECONNECT_LOAD=1`. Set
`OPENVPN_RECONNECT_SESSIONS` for the desired count and
`OPENVPN_RECONNECT_REKEY=1` for the timed rekey case. Shared DNS-timeout,
authentication rejection and server-initiated rekey stress at that scale
remain pending.

On 2026-11-27, the earlier paced soak was superseded by an unrestricted
24-hour run with 64 UDP tunnels, normal scheduling priority, 240 windows
of 360 seconds, and no request pacing. It requests timed rekeys every
60 seconds and restarts the local peer after every 20 windows. The run
ended after 12 windows when the original synthetic certificates expired.
The renewed 24-hour run and the 72-hour run remain qualification gates.

## Two-host external-peer load mode

The Linux-only `TestExternalNativeLoad` path reuses the native packet workload against an explicitly authorized remote OpenVPN peer. Unlike the local `TestNativeLoad` fixture, it does not start a peer, create a network namespace, or change host routes. It creates in-memory packet pipes, establishes the configured client sessions, and sends the existing 64/256/1400-byte mixed UDP workload through the authenticated tunnel to a lab-owned UDP echo service on the peer.

The peer must run a UDP echo service bound to an address reachable **inside the VPN tunnel**. Bind it only to the private VPN-side address; do not expose the echo port publicly. The test profile must be private, mode `0600`, and must never be committed or printed.

Example 24-hour Access Server run (Access Server licensing in the current lab permits at most two simultaneous sessions):

```sh
export OPENVPN_EXTERNAL_LOAD=1
export OVPN_EXTERNAL_PROFILE=/root/private-lab-profile.ovpn
export OVPN_EXTERNAL_ACCESS_SERVER_NAME='OpenVPN Server'
export OVPN_EXTERNAL_REMOTE=1
export OPENVPN_LOAD_ECHO_ADDR=VPN_GATEWAY_IP:26618
export OPENVPN_LOAD_JSON=/var/tmp/openvpn-go-as-24h-udp.jsonl
export OPENVPN_LOAD_NETWORK=udp
export OPENVPN_LOAD_PACKETS=mixed
export OPENVPN_LOAD_SESSIONS=2
export OPENVPN_LOAD_WINDOWS=240
export OPENVPN_LOAD_SECONDS=360
export OPENVPN_LOAD_WARMUP=60
export OPENVPN_LOAD_REKEY=60
export OPENVPN_LOAD_BATCH=4
export OPENVPN_LOAD_RESTART_EVERY=0

go test -timeout=0 -run '^TestExternalNativeLoad$' -v ./tests/interop
```

This produces a JSONL sample for each six-minute window plus `metrics.jsonl.environment.json` and `metrics.jsonl.cleanup.json` sidecars. Files are created with restrictive permissions. For a 72-hour run, use 720 windows of 360 seconds. Do not start overlapping runs against a two-session Access Server license.

For 64–1,000 session capacity work, use a separately provisioned Community peer with a suitable license and an independent load host; Access Server's two-session lab limit cannot qualify that target. The server-side peer must also be monitored for CPU, RSS, interface RX/TX, softnet, socket drops and kernel UDP errors. The client-side JSONL includes process/runtime resource metrics and packet latency/loss.

### Peer evidence

`tests/interop/peer_evidence.py` is a small lab-only helper. It does not ship in the client and is never started by CI. Run `echo` on the peer host against the private tunnel address:

```sh
export RUN_ID=20261211T000000Z-lab
python3 tests/interop/peer_evidence.py echo \
  --bind 10.77.0.1 --port 26619 \
  --allow-source 10.77.0.0/24 \
  --status /var/tmp/ovpn-echo-status.json \
  --run-id "$RUN_ID" --rcvbuf 8388608
```

The echo helper keeps the existing single-threaded recvfrom/sendto shape. It counts successful receives, successful sends, all failed sends by errno, source-rejected datagrams and receive errors, and publishes atomic status updates. Transient errors such as `ENETUNREACH`, `ENOBUFS` and `EINTR` fail only that echo and are counted, never retried or spun on. Other errors are fatal and keep their counter and status visible. The source allowlist is mandatory, must be a restricted RFC1918/loopback/link-local IPv4 range of at least `/8`, and the bind address must be private or loopback. Address checks cannot prove interface ownership: verify the isolated lab/firewall and bind only the authorized tunnel address and source pool. Do not expose the echo port publicly.

Sample the peer host at a short bounded interval, for example two seconds:

```sh
python3 tests/interop/peer_evidence.py monitor \
  --output /var/tmp/peer-monitor.jsonl \
  --run-id "$RUN_ID" --interval 2 \
  --openvpn-port 1194 --openvpn-local 0.0.0.0:1194 \
  --echo-port 26619 --echo-local 10.77.0.1:26619 \
  --tun tun0 --echo-stats /var/tmp/ovpn-echo-status.json
```

The monitor combines `ss -O -uanpme` with procfs. It records per-socket identity (PID, start time, inode, local address and network namespace), effective `skmem` receive-buffer/drop values for OpenVPN and echo, UDP counters, per-core CPU and steal, CPU pressure, softnet drops/time-squeeze, TUN/NIC counters, and process CPU/RSS. Exact local addresses are required when the port is ambiguous. It also records its own `/proc/self/ns/net`; both selected sockets and processes must match that namespace, and `--namespace` is only an additional assertion. The gate treats a socket replacement, TUN recreation, missing required sample or mandatory counter reset as invalid instead of subtracting across epochs. CPU pressure, CPU/softnet detail and NIC counters are optional diagnostics: missing values stay unknown and prevent a headroom claim but do not create a false failure. Keep the monitor and echo running with at least one full sampling interval plus a one-second clock margin before the first window and after the final window, so a fresh complete pre-window and post-window echo status is captured; stop monitor before echo. Clocks must be synchronized between hosts with at least one-second accuracy; sampled deltas are approximate boundaries and adjacent windows may share samples.

### Run and gate

Start the peer helpers first, then run the client wrapper from a clean checkout:

```sh
export OPENVPN_EXTERNAL_LOAD=1
export OVPN_EXTERNAL_PROFILE=/root/private-lab-profile.ovpn
export OPENVPN_LOAD_ECHO_ADDR=10.77.0.1:26619
export OPENVPN_LOAD_RUN_ID="$RUN_ID"
export OPENVPN_LOAD_NETWORK=udp
export OPENVPN_LOAD_PACKETS=mixed
export OPENVPN_LOAD_SESSIONS=1
export OPENVPN_LOAD_WINDOWS=3
export OPENVPN_LOAD_SECONDS=60
export OPENVPN_LOAD_WARMUP=10
bash tests/interop/external-load.sh /var/tmp/ovpn-external-run
```

The wrapper validates the numeric workload bounds and UDP-only scope, hashes the tested harness files and profile, records the commit/dirty state, and applies one explicit finite outer wall-clock limit including compilation (`OPENVPN_LOAD_WALL_SECONDS`). Measurement over one hour requires `OPENVPN_LOAD_ALLOW_LONG=1` for an authorized run. It writes an atomic `run.json` with the actual test exit status and preserves partial evidence on timeout. This is an outer limit, not separate per-phase enforcement. It does not start a high-load CI job. After stopping the peer helpers, copy `peer-monitor.jsonl` into the evidence directory and gate the complete evidence:

```sh
python3 tools/check_external_load.py /var/tmp/ovpn-external-run \
  --max-loss-ppm 10000 --write-result /var/tmp/ovpn-external-run/qualification.json
```

The gate consumes the produced `metrics.jsonl.environment.json` sidecar directly. It returns `PASS_SHORT`, `FAIL` or `INVALID` (exit 0, 1 or 2), requires the manifest and test exit to be zero, a clean recorded source, the complete ordered window set, a cleanup record, peer-monitor coverage, stable socket/TUN/process identity, mandatory monotonic counters, no failed or silent tunnels, actual UTC window duration consistent with the reported duration, and aggregate unique matches at least 99% of accepted writes. It also requires the recorded client `echo_addr` to match the selected peer socket, all socket/process identities to match the monitor namespace, and a pre-measurement and post-measurement peer echo status with the same process/socket identity and a successful-send delta large enough to corroborate the matched replies; contradictory or unbound peer evidence is invalid. The loss budget is capped at 10,000 ppm, and sent must equal received plus unmatched-after-drain. A run-level `stage_schema: 1` declaration requires the complete packet-stage set in every row and rejects pending-cap hits, I/O errors, cancellation, missing or mixed evidence and counter resets; queue drops are rejected independently. Stage coverage is reported as `fields-present` with `diagnostic-unreconciled` attribution, not as fully reconciled packet accounting. Runs without the stage marker remain legacy-unavailable rather than assumed zero. Client kernel UDP counters are reported as first-to-last observed values with no pre-run baseline, and become null on reset. The peer per-window deltas are reported as approximate sampled bounds, not packet-level attribution. `PASS_SHORT` is not a capacity, 4h/6h/24h or release qualification and does not prove headroom, zero drops or leak freedom; historical failed or incomplete evidence stays non-pass and is never relabeled.

Change one experimental factor at a time. Use `getsockopt`/`ss` to record effective buffers rather than requested values; the historical 8 MiB effective receive buffer is a comparison point, not a production default. Restore host settings on exit or failure. The existing `loadLoop` is closed-loop, so `OPENVPN_LOAD_PAUSE_US` is not a fixed offered PPS. It retains bounded pending state and reports packet-stage evidence; a true fixed-rate offered-load generator remains out of scope. Do not add catch-up bursts. Keep the existing loss/drop gates and bounds unchanged.

The native-load `recent_rekeys` field is now defined as the number of successful rekeys observed since the preceding sample window (not the cumulative retained history). The client currently retains a bounded history of rekey reports, so keep the number of rekeys per sample window below that history limit; the 6-minute/60-second example stays within it. See issue #207 for the accounting fix and regression test.


## 24-hour external sampling

The external soak permits up to 2,000 measurement windows; the native comparison gate and local `TestNativeLoad` remain limited to 720. Use 1,440 windows of 60 seconds for a 24-hour external run with one-minute client-side samples. A 60-second warmup is additional to the 24-hour measurement period. For an authorized long run, set `OPENVPN_LOAD_ALLOW_LONG=1` and a sufficient `OPENVPN_LOAD_WALL_SECONDS`; keep the runner service limit above the wrapper limit. For a rekey soak, OPENVPN_LOAD_REKEY=60 exercises periodic key rotation during the run. The profile and JSONL output must remain outside Git and be stored with restrictive permissions.

The harness also has a fixed lab-safety ceiling of 1,024 retained pending requests per tunnel. Reaching it stops that tunnel's offered workload, marks the window failed and preserves `sent == received + unmatched_after_drain`; it is not a packet-loss threshold or a capacity tuning value. A cap-hit warmup or measured window invalidates the run. `stage_schema: 1` reports acceptance, session-write, delivery, deadline, cancellation, unmatched-reply and expired-pending counters; the gate rejects incomplete or mixed stage evidence, queue drops and counter resets. These are logical data-path snapshots and remain diagnostic, not packet-level reconciled attribution.
