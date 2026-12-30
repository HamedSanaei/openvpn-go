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
2. **Server UDP dispatch contention and per-packet endpoint allocations (`server/udp.go`):**
   Profiles of 16-session UDP load on `9c05f234` showed `udpDispatcher.mu` as
   the #1 user mutex hotspot (`22.81 ms` delay) because `udpPeer.WritePacket`
   locked `d.mu` on every outbound packet while `readLoop` held `d.mu` across
   `bytes.Clone`, plus `841k` allocations in `readLoop` (`ReadFrom` +
   `addrKey`). Native `*net.UDPConn` dispatch now uses `ReadFromUDPAddrPort` /
   `WriteToUDPAddrPort` with a canonical `byAddrPort` index kept in lockstep
   with `peers` under `d.mu` and lock-free `atomic.Pointer[udpEndpoint]`
   snapshots for writes, while preserving pre-write `SetWriteDeadline` error
   checks, per-operation `context.AfterFunc` cancellation, explicit deadline
   reset under `writeGate`, and custom `net.PacketConn` fallbacks.
3. **Transport cancellation watcher, TCP header buffer and single-frame client write reuse (`transport/socket.go`, `transport/tcp.go`, `internal/session/session.go`):**
   Cached `ctx.Done()`-keyed interrupt watchers in `transport/socket.go`
   (cleaned up on close and context switch without altering deadline-fallback
   or forced-close error mapping), moved `tcpConn.header [2]byte` onto the
   read-gated struct, and avoided the single-element `[][]byte` slice wrapper
   on non-fragmented client writes while keeping standard library per-operation
   `context.WithTimeout` end-to-end deadlines intact on both client and server.
4. **Early-rekey drop hygiene (`internal/session/early_data.go`):** Cleared
   rejected packet buffers on error paths in `receiveDuringRekey`.
5. **Rejected proposals:**
   - Reusable mutable write-deadline context (`control.WriteDeadline`) and
     cached per-peer UDP socket watchers were rejected during review to
     preserve strict standard-library `context.Context` semantics, end-to-end
     write deadlines covering lock/gate/sealing, and preflight/reset
     `SetWriteDeadline` guarantees for custom `net.PacketConn` implementations.
   - No duplicate socket-buffer option added to `server.Config` because callers
     already own the `net.PacketConn` passed to `server.NewUDP` and
     `TestServerLoad` already exposes validated `OPENVPN_SERVER_LOAD_RCVBUF`.
   - No global `sync.Pool`, no new benchmark/session-manager framework, and no
     production UDP batching (`#117`) or Linux DCO (`#118`).

### Alternating baseline vs candidate results (3 rounds A-B-A-B-A-B, `GOMAXPROCS=4`)

#### Budgeted microbenchmarks (`make bench` + `tools/check_benchmarks.py`)

| Benchmark | Baseline (`9c05f234`) | Candidate | Status |
|---|---:|---:|---|
| `BenchmarkReconnect` | 58 allocs/op, 3,709 B/op (limit 55) | **54 allocs/op**, 3,361 B/op (limit 55) | **FAIL -> PASS** |
| `BenchmarkIdleClient` | 154 allocs/op, 15,590 idle-B/client | 154 allocs/op, 15,590 idle-B/client | **PASS** |
| `BenchmarkDataRoundTrip` (3 ciphers) | 2 allocs/op, 3,072 B/op | 2 allocs/op, 3,072 B/op | **PASS** |
| `BenchmarkDiscardUnauthenticated` | 1 alloc/op, 1,536 B/op | 1 alloc/op, 1,536 B/op | **PASS** |
| `BenchmarkManagerStartStop` | 155 allocs/op, 19,344 B/op | 155 allocs/op, 19,344 B/op | **PASS** |

Note: Cool runs measured `BenchmarkManagerStartStop` at `63.4 µs` (limit
`200 µs`). Continuous multi-minute load on this Surface can trigger temporary
CPU frequency throttling that inflates wall-clock `ns/op` without changing
allocation counts.

#### Transport & server microbenchmarks (3 alternating rounds, medians)

| Benchmark | Baseline | Candidate | Change | Classification |
|---|---:|---:|---|---|
| `BenchmarkSocketEcho/tcp4/1400/cancellable` | 13,787 ns/op, 306 B/op, 7 allocs/op | **11,611 ns/op, 0 B/op, 0 allocs/op** | -100% allocs, -15.8% ns/op | **PASS** |
| `BenchmarkSocketEcho/tcp4/256/cancellable` | 13,452 ns/op, 306 B/op, 7 allocs/op | **11,456 ns/op, 0 B/op, 0 allocs/op** | -100% allocs, -14.8% ns/op | **PASS** |
| `BenchmarkSocketEcho/tcp4/64/cancellable` | 12,661 ns/op, 306 B/op, 7 allocs/op | 13,128 ns/op, **0 B/op, 0 allocs/op** | -100% allocs (`ns/op` INCONCLUSIVE) | **PASS** |
| `BenchmarkSocketEcho/udp4/1400/cancellable` | 9,580 ns/op, 306 B/op, 6 allocs/op | **8,933 ns/op, 2 B/op, 0 allocs/op** | -100% allocs, -6.8% ns/op | **PASS** |
| `BenchmarkSocketEcho/udp4/256/cancellable` | 12,688 ns/op, 307 B/op, 6 allocs/op | 12,989 ns/op, **4 B/op, 0 allocs/op** | -100% allocs (`ns/op` INCONCLUSIVE) | **PASS** |
| `BenchmarkSocketEcho/udp4/64/cancellable` | 9,270 ns/op, 306 B/op, 6 allocs/op | **8,063 ns/op, 2 B/op, 0 allocs/op** | -100% allocs, -13.0% ns/op | **PASS** |
| `BenchmarkUDPFloatBoundTraffic/float_disabled` | 44,469 ns/op, 5,760 B/op, 24 allocs/op | **37,186 ns/op, 5,658 B/op, 18 allocs/op** | -25.0% allocs, -16.4% ns/op (+19.6% MB/s) | **PASS** |
| `BenchmarkUDPFloatBoundTraffic/float_enabled` | 48,911 ns/op, 5,760 B/op, 24 allocs/op | **44,831 ns/op, 5,657 B/op, 18 allocs/op** | -25.0% allocs, -8.3% ns/op (+9.1% MB/s) | **PASS** |
| `BenchmarkUDPDispatcherNativeWritePacket` (new) | NOT MEASURED | 5,052 ns/op, 277.1 MB/s, 264 B/op, 4 allocs/op | baseline not present | **PASS** |

#### 16-session `TestServerLoad` (Go-to-Go, mixed 64/256/1400/1400, 10 s measured + 2 s warmup, rekey 5 s, 3 alternating A-B rounds)

| Metric | UDP Baseline (`9c05f234`) | UDP Candidate | UDP Assessment | TCP Baseline (`9c05f234`) | TCP Candidate | TCP Assessment |
|---|---:|---:|---|---:|---:|---|
| Allocations / echo | 42.47 (±0.01) | **33.46 (±0.01)** | **-21.2%** | 39.46 (±0.05) | **31.45 (±0.02)** | **-20.3%** |
| Allocated B / echo | 9,519 (±1) | **9,264 (±1)** | **-2.7%** | 8,586 (±10) | **8,294 (±3)** | **-3.4%** |
| GC cycles (10 s window) | 606 (±18) | 575 (±22) | -5.1% (within variance) | 579 (±105) | 544 (±35) | -6.0% (within variance) |
| Driver CPU s (10 s window) | 19.47 (±1.44) | 19.73 (±0.05) | NO CONCLUSIVE IMPROVEMENT | 21.64 (±3.19) | 21.41 (±0.89) | NO CONCLUSIVE IMPROVEMENT |
| CPU s / Gbit | 12.19 (±1.31) | 12.46 (±0.41) | NO CONCLUSIVE IMPROVEMENT | 13.87 (±6.72) | 13.60 (±1.88) | NO CONCLUSIVE IMPROVEMENT |
| Throughput (Mbit/s) | 159.7 (±4.7) | 158.4 (±4.7) | NO CONCLUSIVE IMPROVEMENT | 156.0 (±27.6) | 157.4 (±12.0) | NO CONCLUSIVE IMPROVEMENT |
| RSS (MiB) | 27.11 (±0.23) | 27.89 (±0.41) | +2.9% (within variance) | 26.92 (±0.30) | 27.41 (±0.23) | +1.8% (within variance) |
| Heap / session (KiB) | 531 (±109) | 577 (±103) | within GC-phase variance | 568 (±106) | 529 (±48) | within GC-phase variance |
| Goroutines / session | 19.31 (±0.00) | 19.31 (±0.00) | 0.0% (309 total, bounded) | 19.31 (±0.00) | 19.31 (±0.00) | 0.0% (309 total, bounded) |
| Open FDs | 24 | 24 | unchanged | 40 | 40 | unchanged |
| p50 / p95 / p99 (ms) | 0.51 / 1.94 / 3.35 | 0.48 / 1.94 / 3.56 | NO CONCLUSIVE IMPROVEMENT | 0.58 / 2.33 / 3.78 | 0.54 / 2.19 / 3.78 | NO CONCLUSIVE IMPROVEMENT |
| Packet loss | 0 / 0 | 0 / 0 | **PASS_SHORT** | 0 / 0 | 0 / 0 | **PASS_SHORT** |
| Server rekeys completed | 32 / 32 | 32 / 32 | **PASS_SHORT** | 32 / 32 | 32 / 32 | **PASS_SHORT** |

#### Safe Surface concurrency observation (kernel UDP receive buffer)

On this four-core Surface WSL2 loopback environment, 32 simultaneous UDP
sessions with the default `212,992 B` `SO_RCVBUF` intermittently hit 1 kernel
`RcvbufErrors` drop with zero application or queue drops (**FAIL**), while
raising the test listener buffer via `OPENVPN_SERVER_LOAD_RCVBUF=1048576`
(clamped by unprivileged Linux to `425,984 B`) completed 32 UDP sessions with
zero drops (**PASS_SHORT**). Higher concurrency (`>= 64` sessions),
Community-peer runs, independent two-host runs and 4h/24h/72h soaks are
**NOT RUN** on this four-core laptop.

### Remaining qualification requirements (issues stay open)

- `#263`: Independent two-host capacity ramps, Community-client runs and 24h/72h soaks remain **NOT RUN**.
- `#212`: Sustained 256-session 4-hour qualification against independent peers remains **NOT RUN**.
- `#213`: Controlled multi-hour rekey and drop qualification against pinned Community peers remains **NOT RUN** on this host.
- `#115`: Multi-session scalability beyond simulated high-concurrency admission (`TestHighLogicalConcurrencyAdmissionAndCleanup`, 256 simulated leases) requires live encrypted multi-host qualification.
- `#120`: Dedicated calibrated hardware throughput and sustained-load regression baselines remain **NOT RUN**.
