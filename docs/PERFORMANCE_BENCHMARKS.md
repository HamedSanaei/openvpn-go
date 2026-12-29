# Performance benchmarks and comparison protocol

This document defines the reusable benchmark set and the evidence protocol for
controlled performance comparisons. It extends the existing microbenchmark
budgets and native-load harness; it is not a capacity or release claim.

## Non-claims

Microbenchmarks and synthetic loopback fixtures do not prove production
capacity, sustained goodput, headroom or adapter behavior. Throughput, tail
latency and CPU-per-Gbit comparisons require a dedicated, calibrated runner
with an independent peer. A pass in `make bench` only means that deterministic
allocation and median-time budgets stayed inside their configured ceilings.

## Reproducible local benchmarks

Run the budgeted microbenchmarks with the Go toolchain from `go.mod`:

```sh
make bench | tee bench.txt
python3 tools/check_benchmarks.py bench.txt
```

`make bench` writes three samples for each budgeted benchmark, including
`BenchmarkManagerStartStop`. `tools/check_benchmarks.py` rejects missing,
malformed or incomplete sample sets and checks the median `ns/op`, `B/op`,
`allocs/op` and idle bytes per client. This is an explicit local/hardening
command, not a normal pull-request CI gate. `BenchmarkManagerStartStop` uses a
failing device factory, so it measures admission, client construction and
failed-lease cleanup, not active connection or tunnel throughput.

Additional focused benchmarks:

```sh
make bench-transport   # Linux; portable socket echo, TCP framing, Linux UDP batches
make bench-evidence    # Linux; native-load reply and drop-evidence accounting
go test ./internal/control ./internal/session -run '^$' \
  -bench 'Benchmark(ReceiveMuxBurst|AuthenticatedReceiveBurst)$' \
  -benchtime=20x -count=3 -benchmem
```

`make bench-transport` and `make bench-evidence` use `-count=1`; their
outputs are single samples, not repeated medians or isolated A/B evidence.

The packet benchmarks cover 64-, 256- and 1,400-byte payloads and the mixed
64/256/1400/1400 sequence. `BenchmarkSocketEcho` measures a connected portable
UDP/TCP echo round trip in control and cancellable modes. `BenchmarkTCPFrameWrites`
compares the current copied length-prefix write with a `net.Buffers`
scatter/gather experiment. `BenchmarkLinuxUDPBatch` measures raw Linux
`recvmmsg`/`sendmmsg` call counts and is not wired into the production
transport. `BenchmarkLoadReplyAccounting` and `BenchmarkDropSnapshot` measure
the native-load evidence path.

Normal CI does not run `make bench`, `make bench-transport` or
`make bench-evidence`; they are explicit local/hardening commands. Shared
runners do not run absolute throughput, PPS or tail-latency thresholds.

### Data replay windows

Run the [replay benchmarks](../internal/data/replay_benchmark_test.go) with
the pinned Go toolchain from the repository root.

```sh
GOMAXPROCS=4 CGO_ENABLED=0 go test ./internal/data -run '^$' \
  -bench '^BenchmarkDataReplay' -benchmem -benchtime=200ms
```

On Windows amd64 with Go 1.26.11 the fixed replay state occupies 1,552
bytes per receive generation. A synthetic allocation of 4,096 pairs of
active and retiring windows measured 12,713,984 bytes (12.125 MiB).
This excludes keys, channel configuration, session queues and other
process memory. The benchmark also covers 64 and 1,024 pairs.
The parallel benchmark distributes 4,096 independent windows across
four workers. Advancing, filling a gap and rejecting a duplicate measured
zero allocations per iteration at both 4 and 64 packets. Smaller windows
tighten acceptance without changing storage. No larger window is enabled.

## Baseline observations

These local observations were made on 2026-12-14 with Go 1.26.11,
`CGO_ENABLED=0`, Linux/amd64 under WSL2, on an Intel Core i5-13450HX with
16 logical CPUs. Baseline source was `a82e90c26cc2e48c96a85332f31d03130f5c7fec`;
the measured candidate tree was this branch at `d9fe09e`. Raw logs are not
committed. Values are single samples from a workstation, not repeated medians
or a controlled two-host comparison.

| Benchmark | Time/op | Bytes/op | Allocs/op | Additional |
|---|---:|---:|---:|---|
| Socket echo UDP 64 control | 6.46 µs | 0 | 0 | 9.91 MB/s |
| Socket echo UDP 1400 control | 5.97 µs | 0 | 0 | 234.55 MB/s |
| Socket echo UDP 1400 cancellable | 7.43 µs | 304 | 6 | 188.53 MB/s |
| Socket echo TCP 1400 control | 7.90 µs | 2 | 1 | 177.29 MB/s |
| Socket echo TCP 1400 cancellable | 8.65 µs | 306 | 7 | 161.83 MB/s |
| TCP frame write 1400 copy | 7.69 µs | 0 | 0 | 182.13 MB/s |
| TCP frame write 1400 scatter/gather | 7.49 µs | 0 | 0 | 186.90 MB/s |
| Manager start/stop | 33.0 µs | 18,488 | 149 | ~30,300 starts/s |
| Load reply accounting | 56 ns | 0 | 0 | 64-byte reply |
| Drop-evidence snapshot | 1.15 µs | 0 | 0 | reflection path |

Echo round-trip latency for the 1,400-byte workloads:

| Path | p50 | p95 | p99 |
|---|---:|---:|---:|
| UDP control | 5,148 ns | 11,941 ns | 17,741 ns |
| UDP cancellable | 5,726 ns | 9,652 ns | 15,860 ns |
| TCP control | 6,802 ns | 13,669 ns | 19,314 ns |
| TCP cancellable | 7,143 ns | 14,780 ns | 22,252 ns |

`BenchmarkManagerStartStop` fails if any reservation remains after the measured
leases complete. The manager benchmark therefore also checks bounded resource
release, not only admission/cleanup cost. Its `starts/s` metric describes
failed-factory admission and cleanup cycles, not active connection setup or
steady-state session capacity.

The TCP copy and scatter/gather single samples differ by less than 3%; the
experiment does not establish a material benefit. The cancellable UDP path costs roughly
1 µs per round trip for deadline cancellation support. These observations
support the transport decision recorded in
[TRANSPORT_OPTIMIZATION.md](TRANSPORT_OPTIMIZATION.md).

Windows latency metrics were quantized by the host timer and are not used as
tail-latency evidence. Re-run benchmarks on the target Linux runner before
comparing revisions.

### Tunnel delivery (C01)

For [#258](https://github.com/HamedSanaei/openvpn-go/issues/258),
**keep [`tunnel.PacketConn`](../tunnel/tunnel.go) unchanged**. The
[Linux UDP experiment](TRANSPORT_OPTIMIZATION.md) amortized socket calls
over preassembled datagrams at a cost to tail latency. At the IP boundary
the [Linux TUN adapter](../integrations/tun/tun_linux.go) still needs a
separate write per packet. The client consumes one authenticated queue.
The server routes each packet to a session and serializes writes from
different sessions. Holding the server write gate across a batch would
also need evidence of fairness under backpressure.

[BenchmarkTunnelDelivery](../internal/session/tunnel_delivery_test.go)
seals, authenticates and delivers the same 32 synthetic IPv4 packets
(64/256/1400/1400 bytes repeated eight times, 24,960 bytes per operation)
using AES-256-GCM and UDP replay checks. A synchronous in-memory sink
checks every byte and the order. Delivery starts after each packet or
after all 32 are ready. The baseline calls `Session.ReadPacket` with
one reusable buffer. The test-only paths borrow one or up to eight
queued payloads, avoiding the copy. Only the first receive can wait.
Each sink call borrows its slice until return. The reader clears every
dequeued payload on return, including an unwritten suffix after failure.

Median ns per 32 packets across five 500 ms samples on an i5-13450HX,
Go 1.26.11, amd64, `CGO_ENABLED=0`, `-cpu=1` on a shared development host.

| System | Packets ready | Single | Borrow 1 | Borrow up to 8 |
|---|---:|---:|---:|---:|
| Linux (WSL) | 1 | 25,787 | 25,418 | 22,890 |
| Linux (WSL) | 32 | 22,880 | 22,299 | 22,966 |
| Windows | 1 | 24,160 | 26,466 | 26,005 |
| Windows | 32 | 23,659 | 25,435 | 23,296 |

With 32 ready, borrowing eight took 0.4% longer on Linux and 1.5% less
time on Windows than the baseline. A shorter five-sample Linux run
(250 ms each) showed 21,615 vs 25,794 ns for the same comparison.
The gain did not repeat. With only one packet ready, neither borrowing
path can batch. All Windows cases used 32 allocations and 27,648 B/op.
The experiment excludes device I/O, scheduling between peers and adapter
latency. Revisit when a real adapter can amortize work and a
[controlled comparison](#controlled-comparison-protocol) demonstrates
sustained benefit with acceptable p99, cancellation and control progress.

```sh
CGO_ENABLED=0 go test ./internal/session -run '^$' \
  -bench '^BenchmarkTunnelDelivery$' -benchtime=500ms -count=5 -cpu=1 -benchmem
go test -race ./internal/session -run '^TestTunnelDelivery'
```

The tests cover a partial batch around an invalid authenticated payload,
an empty read and a one-packet sink that blocks the second write.
Cancellation must release the reader, preserve the accepted prefix,
clear all eight dequeued buffers and leave the ninth packet untouched.

## Controlled comparison protocol

Record every field below for a baseline and candidate pair. A comparison is
eligible only when both revisions are clean commits, use the same Go toolchain,
harness hash, peer binary, transport, packet workload, concurrency and host
configuration. The native comparison gate must also use schedule metadata
schema 2 and a calibrated loss budget.

| Field | Required record |
|---|---|
| Baseline commit | Full 40-hex SHA of a clean checkout |
| Candidate commit | Full 40-hex SHA of a clean checkout |
| Go version / OS / architecture | `go version`, `GOOS`, `GOARCH`, `CGO_ENABLED=0` |
| CPU model and topology | Model, sockets, physical cores, logical CPUs, SMT state |
| CPU control | Governor, frequency policy, affinity/cpuset, cgroup quota, nice level |
| Peer and transport | Peer product/version/binary digest; UDP or TCP; MTU |
| Packet workload | 64/256/1400/mixed, request batch, pacing, rekey interval |
| Concurrency | Sessions, application flows per tunnel, managed or direct ownership |
| Warmup and samples | Warmup duration, window count and width, repetition count |
| Client resources | Throughput, PPS, CPU seconds per Gbit, p50/p95/p99 latency |
| Memory and runtime | Heap, RSS, GC cycles/pauses, live goroutines, open descriptors |
| Loss and drops | Echo conservation, queue drops, per-reason drop counters, kernel UDP errors |
| External limits | Generator CPU, peer CPU, NIC/softnet, socket receive buffers, licensing |
| Artifacts | Raw JSONL, environment, constraints, profiles, harness and profile digests |

Use `tests/interop/native-compare.sh` for the repeatable local comparison. It
overlays the candidate harness on both checkouts, starts fresh peers and emits
one comparison per transport/workload:

```sh
OPENVPN_LOAD_NETWORK=both OPENVPN_LOAD_PACKETS=all \
  bash tests/interop/native-compare.sh \
  "$BASELINE_TREE" "$CANDIDATE_TREE" "$PINNED_PEER" \
  "$NEW_PRIVATE_REPORT_DIR" 10000
```

For a single-revision capacity sample use `tests/interop/native-load.sh
"$PINNED_PEER" "$PRIVATE_OUTPUT"` with the same environment. Do not run high
session counts or long soaks without explicit authorization.

## Outstanding laboratory work

The following controlled experiments are prepared but were not executed for
this change. Each requires isolated hosts, a suitably licensed Community peer,
an independent load generator, calibrated loss/latency budgets and an authorized
run window.

```sh
# Run one stage at a time; do not parallelize stages.
for sessions in 64 128 256 512 1000; do
  OPENVPN_LOAD_MANAGED=1 OPENVPN_LOAD_NETWORK=udp \
  OPENVPN_LOAD_PACKETS=mixed OPENVPN_LOAD_SESSIONS="$sessions" \
  OPENVPN_LOAD_WINDOWS=5 OPENVPN_LOAD_SECONDS=60 OPENVPN_LOAD_WARMUP=60 \
  bash tests/interop/native-load.sh "$PINNED_PEER" "$OUT/$sessions"
done
```

Repeat the matrix for TCP and for a longer 4-hour 256-session stage only after
the short stage is stable. The historical 256-session loss cause remains
unproven; do not write capacity or production-readiness claims from these
commands until the authorized evidence is collected and reviewed.

## 2026-12-30 bounded efficiency and scalability hardening

### Environment and limitations

- **Baseline commit:** `9c05f234a1d8d30845c36916b0cb7a62d66f890b` (clean `main`).
- **Candidate:** branch `perf/scalability-and-resource-efficiency` (same-tree
  Linux ext4 copies built and executed side by side).
- **Host:** Microsoft Surface, Windows 11 Pro (`10.0.26300`), 11th Gen Intel
  Core i7-1185G7 @ 3.00 GHz (**4 physical cores / 8 logical processors**),
  31.8 GiB host RAM.
- **Guest / kernel:** WSL2 Ubuntu Linux `6.6.114.1-microsoft-standard-WSL2`
  x86_64, 8 logical CPUs visible, 15 GiB RAM allocated to WSL2.
- **Toolchain & build:** `go version go1.27.5 linux/amd64` (`GOTOOLCHAIN=local`,
  `CGO_ENABLED=0`, `GOMAXPROCS=4` to leave host headroom).
- **Peers:** Go client to Go server over loopback (`AES-256-GCM`, TLS 1.3).
  No pinned OpenVPN Community binary (`OPENVPN_INTEROP_BIN`) or passwordless
  privileged namespace was available on this host, so Community-peer runs,
  independent-host runs and 4h/24h/72h soaks are **NOT RUN**.
- **Thermal caveat:** Continuous multi-minute load on this four-core Surface
  caused visible CPU frequency throttling and high wall-clock variance across
  repeated runs. Wall-clock throughput and tail-latency differences smaller
  than measurement variability are classified as **INCONCLUSIVE / NO CONCLUSIVE
  IMPROVEMENT**, whereas deterministic allocation, byte-allocation and
  regression-gate metrics are repeatable.

### Confirmed bottlenecks, implemented fixes and rejected proposals

1. **`BenchmarkReconnect` allocation regression (`client/run.go`):** Baseline
   `9c05f234` failed `tools/check_benchmarks.py` (`58` vs `55` allocs/op)
   because `forwardSession` allocated a child `context.WithCancel(readCtx)` even
   when `active.link` did not implement `sessionStatus`. Gating that child
   context on `status != nil` restores `BenchmarkReconnect` to `54` allocs/op
   (**PASS**) without changing real-session loss handling.
2. **Server UDP dispatch contention and per-packet allocations (`server/udp.go`):**
   Profiles of 16-session UDP load on `9c05f234` showed `udpDispatcher.mu` as
   the #1 user mutex hotspot (`22.81 ms` delay) because `udpPeer.WritePacket`
   locked `d.mu` on every outbound packet while `readLoop` held `d.mu` across
   `bytes.Clone`, plus `841k` allocations in `readLoop` (`ReadFrom` +
   `addrKey`) and `1.08M` allocations in `WritePacket` (`make(chan struct{})` +
   `context.AfterFunc` + redundant per-packet `SetWriteDeadline`). Native
   `*net.UDPConn` dispatch now uses `ReadFromUDPAddrPort` / `WriteToUDPAddrPort`
   with a synchronized `byAddrPort` index, lock-free `atomic.Pointer[udpEndpoint]`
   snapshots for writes, and a reusable per-peer write cancellation watcher.
3. **Per-packet `context.WithTimeout` / `context.AfterFunc` storm (`internal/control/deadline.go`, `internal/session/session.go`, `server/session.go`, `transport/socket.go`, `transport/tcp.go`):**
   Over 55% of allocations on `9c05f234` came from creating a fresh
   `context.WithTimeout` and `context.AfterFunc` on every packet write/read,
   plus a 2-byte heap-escaping TCP frame header array. Added a bounded
   serialized `control.WriteDeadline` (embedding a stdlib `*cancelCtx` so
   downstream `AfterFunc` attaches without spawning goroutines, retiring on
   timeout/cancellation), cached `ctx.Done()`-keyed watchers in
   `transport/socket.go` (cleaned up on close/context switch), and moved
   `tcpConn.header [2]byte` onto the read-gated struct.
4. **Early-rekey drop hygiene (`internal/session/early_data.go`):** Cleared
   rejected packet buffers on error paths in `receiveDuringRekey`.
5. **Rejected proposals:**
   - No duplicate socket-buffer option added to `server.Config` because callers
     already own the `net.PacketConn` passed to `server.NewUDP` and
     `TestServerLoad` already exposes validated `OPENVPN_SERVER_LOAD_RCVBUF`.
   - No global `sync.Pool`, no new benchmark/session-manager framework, and no
     production UDP batching (`#117`) or Linux DCO (`#118`).

### Alternating baseline vs candidate results (3 rounds A-B-A-B-A-B, `GOMAXPROCS=4`)

#### Budgeted microbenchmarks (`make bench` + `tools/check_benchmarks.py`)

| Benchmark | Baseline (`9c05f234`) | Candidate | Status |
|---|---:|---:|---|
| `BenchmarkReconnect` | 58 allocs/op, 3,709 B/op (limit 55) | **54 allocs/op**, 3,326 B/op (limit 55) | **FAIL -> PASS** |
| `BenchmarkIdleClient` | 154 allocs/op, 15,590 idle-B/client | 154 allocs/op, 15,590 idle-B/client | **PASS** |
| `BenchmarkDataRoundTrip` (3 ciphers) | 2 allocs/op, 3,072 B/op | 2 allocs/op, 3,072 B/op | **PASS** |
| `BenchmarkDiscardUnauthenticated` | 1 alloc/op, 1,536 B/op | 1 alloc/op, 1,536 B/op | **PASS** |
| `BenchmarkManagerStartStop` | 155 allocs/op, 19,344 B/op | 155 allocs/op, 19,344 B/op | **PASS** |

Note: One thermally throttled run immediately after continuous 5-minute load
temporarily spiked `BenchmarkManagerStartStop` wall-clock time (`286 µs > 200 µs`)
with unchanged allocations (`155 allocs/op`, `19,345 B/op`); cool runs measured
`60.9–62.8 µs` (**PASS**).

#### Transport & server microbenchmarks (3 alternating rounds, medians)

| Benchmark | Baseline | Candidate | Change | Classification |
|---|---:|---:|---|---|
| `BenchmarkSocketEcho/tcp4/{64,256,1400}/cancellable` | 7 allocs/op, 306 B/op | **0 allocs/op, 0 B/op** | -100% allocs | **PASS** (wall-clock `ns/op` INCONCLUSIVE on throttled Surface) |
| `BenchmarkSocketEcho/udp4/{64,256,1400}/cancellable` | 6 allocs/op, 308–312 B/op | **0 allocs/op, 6 B/op** | -100% allocs | **PASS** (wall-clock `ns/op` INCONCLUSIVE on throttled Surface) |
| `BenchmarkUDPFloatBoundTraffic/float_disabled` | 24 allocs/op, 5,760 B/op | **6 allocs/op, 4,728 B/op** | -75.0% allocs, -17.9% B/op | **PASS** |
| `BenchmarkUDPFloatBoundTraffic/float_enabled` | 24 allocs/op, 5,761 B/op | **6 allocs/op, 4,728 B/op** | -75.0% allocs, -17.9% B/op | **PASS** |
| `BenchmarkUDPDispatcherNativeWritePacket` (new) | NOT MEASURED | **0 allocs/op, 0 B/op**, 11.1 µs/op | baseline not present | **PASS** |

#### 16-session `TestServerLoad` (Go-to-Go, mixed 64/256/1400/1400, 10 s measured + 2 s warmup, rekey 5 s, 3 alternating A-B rounds)

| Metric | UDP Baseline (`9c05f234`) | UDP Candidate | UDP Assessment | TCP Baseline (`9c05f234`) | TCP Candidate | TCP Assessment |
|---|---:|---:|---|---:|---:|---|
| Allocations / echo | 42.56 (±0.06) | **10.55 (±0.10)** | **-75.2%** | 39.56 (±0.14) | **9.47 (±0.04)** | **-76.1%** |
| Allocated B / echo | 9,537 (±11) | **7,448 (±20)** | **-21.9%** | 8,605 (±26) | **6,569 (±8)** | **-23.7%** |
| Driver CPU s (10 s window) | 31.66 (±0.71) | **29.72 (±0.29)** | **-6.1%** | 31.22 (±4.99) | **21.58 (±4.02)** | **-30.9%** |
| CPU s / Gbit | 29.74 (±5.23) | 27.07 (±10.14) | NO CONCLUSIVE IMPROVEMENT (thermal variance) | 29.52 (±19.08) | 14.73 (±6.85) | -50.1% (high thermal variance) |
| Throughput (Mbit/s) | 108.1 (±19.3) | 109.8 (±35.6) | NO CONCLUSIVE IMPROVEMENT (thermal variance) | 105.8 (±35.8) | 146.4 (±21.5) | +38.5% (high thermal variance) |
| RSS (MiB) | 27.38 (±0.37) | 27.87 (±0.36) | +1.8% (within variance) | 27.34 (±0.71) | 26.88 (±0.22) | -1.7% (within variance) |
| Heap / session (KiB) | 426 (±88) | 502 (±64) | within GC-phase variance | 392 (±50) | 434 (±82) | within GC-phase variance |
| Goroutines / session | 19.31 (±0.00) | 19.31 (±0.00) | 0.0% (309 total, bounded) | 19.31 (±0.00) | 19.31 (±0.00) | 0.0% (309 total, bounded) |
| Open FDs | 24 | 24 | unchanged | 40 | 40 | unchanged |
| p50 / p95 / p99 (ms) | 1.19 / 5.44 / 8.83 | 0.88 / 5.78 / 13.50 | p99 NO CONCLUSIVE IMPROVEMENT (±6.9–10.4 ms thermal variance) | 0.88 / 5.78 / 15.24 | 0.61 / 2.33 / 4.02 | lower median, ±6.2–9.7 ms thermal variance |
| Packet loss | 0 / 0 | 0 / 0 | **PASS_SHORT** | 0 / 0 | 0 / 0 | **PASS_SHORT** |
| Server rekeys completed | 32 / 32 | 32 / 32 | **PASS_SHORT** | 32 / 32 | 32 / 32 | **PASS_SHORT** |

#### Safe Surface concurrency ramp & packet-size matrix (candidate, Go-to-Go loopback)

| Stage | Network | Workload | Sessions | Effective `SO_RCVBUF` | Sent / Recv | Loss (`RcvbufErrors` delta) | Allocs / echo | p99 | Rekeys | Classification |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| Small | UDP | mixed (5 s) | 2 | 212,992 B | 20,032 / 20,032 | 0 (0) | 10.4 | 1.12 ms | 2 | **PASS_SHORT** |
| Moderate | UDP | mixed (5 s) | 8 | 212,992 B | 60,836 / 60,836 | 0 (0) | 10.5 | 2.97 ms | 8 | **PASS_SHORT** |
| Medium (default buf) | UDP | mixed (1 s w0) | 32 | 212,992 B | 39,296 / 39,295 | 1 (1) | 10.3 | 3.78 ms | 0 | **FAIL** (kernel `SO_RCVBUF` overflow; 0 app/queue drops) |
| Medium (`RCVBUF=1M`) | UDP | mixed (10 s) | 32 | 425,984 B (clamped) | 241,896 / 241,896 | 0 (0) | 10.7 | 23.30 ms | 64 | **PASS_SHORT** |
| Small / Mod / Med | TCP | mixed (5 s) | 2 / 8 / 32 | n/a | 21,628 / 68,052 / 254,512 | 0 | 9.4–9.5 | 0.94 / 2.79 / 4.27 ms | 2 / 8 / 32 | **PASS_SHORT** |
| Sizes (8 sess, 5 s) | UDP | 64 / 256 / 1400 | 8 | 212,992 B | 78,292 / 66,256 / 85,708 | 0 (0) | 10.3 | 0.83 / 1.83 / 1.62 ms | 0 | **PASS_SHORT** |
| Sizes (8 sess, 5 s) | TCP | 64 / 256 / 1400 | 8 | n/a | 86,716 / 75,740 / 63,452 | 0 | 9.3 | 0.65 / 1.52 / 6.14 ms | 0 | **PASS_SHORT** |
| High concurrency | UDP/TCP | 64–1,000 sess, 4h–72h | >= 64 | — | — | — | — | — | — | **NOT RUN** (stopped at 32 sessions on 4-core Surface; requires dedicated independent hosts) |

### Remaining qualification requirements (issues stay open)

- `#263`: Independent two-host capacity ramps, Community-client runs and 24h/72h soaks remain **NOT RUN**.
- `#212`: Sustained 256-session 4-hour qualification against independent peers remains **NOT RUN**.
- `#213`: Controlled multi-hour rekey and drop qualification against pinned Community peers remains **NOT RUN** on this host.
- `#115`: Multi-session scalability beyond simulated high-concurrency admission (`TestHighLogicalConcurrencyAdmissionAndCleanup`, 256 simulated leases) requires live encrypted multi-host qualification.
- `#120`: Dedicated calibrated hardware throughput and sustained-load regression baselines remain **NOT RUN**.
