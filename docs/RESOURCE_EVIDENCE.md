# Protocol stress and resource evidence

## Bounded loss and rekey soak

`TestLossySessionSoak` sends distinct authenticated traffic for
simultaneous clients through a seeded, two-direction loopback UDP
simulator. Each direction has a 32-packet bound. Seeded loss, duplication
and small scheduled delays produce out-of-order delivery. Seeds
reproduce decisions for the same arrival order. Linux scheduling and
control retransmission timing can change that order. The test checks
completion through repeated rekeys, correct payload and sequence,
replay rejection, queue peaks and the post-soak Go heap. Logs record
per-session seeds, losses, duplicates, reordering, elapsed time, heap
and goroutine count. The nightly workflow runs four clients and 400
echoes per client for each of three seeds. It requires progress in
every rekey phase and 70 percent total delivery. The short interop
run uses 96 echoes and requires two completed rekeys and 50 percent
delivery. The rekeys occupy a larger share of its observation time.
[Soak workflow](../.github/workflows/lossy-soak.yml) · [OpenVPN 3 Core stress reference](https://github.com/OpenVPN/openvpn3/blob/ff9dd3cdb9b993002d46bd3152ecc153b5cc03bd/test/unittests/README-proto-tests.md)

A race-enabled 2.6.23 run in Linux/amd64 verified all three long
scenarios. Measurements include the four simultaneous clients per seed.

| Seed | Verified echoes / sent | Largest queue | Elapsed | Post-soak heap | Post-soak goroutines |
|---:|---:|---:|---:|---:|---:|
| 34 | 1,501 / 1,600 | 5 | 10.29 s | 624,408 B | 5 |
| 2131 | 1,485 / 1,600 | 4 | 12.22 s | 629,880 B | 5 |
| 59341 | 1,493 / 1,600 | 4 | 11.76 s | 631,600 B | 5 |

## Same-peer comparison

Run `TestComparativeBenchmark` in the isolated Linux namespace
described in the interop instructions. Set `OPENVPN_GO_BENCH_BIN`
to a build of `cmd/ovpn-xray`, `OPENVPN_INTEROP_BIN` to the pinned
Community executable, and `OPENVPN3_INTEROP_BIN` and
`OPENVPN3_INTEROP_SHA256` to the pinned Core CLI and digest. The
test runs the three userspace clients sequentially against fresh
instances of the same Community 2.6.23 server. Each runs 4,096
1200-byte encrypted UDP echoes over TLS 1.2 and AES-256-GCM and then
reattaches following a controlled server replacement. Throughput is
successful echo payload bits per second in one direction. CPU time is
the client's Linux process ticks during the measured echo workload.
Peak RSS is the child process high-water mark including startup and
reconnection. Reconnect time starts at server replacement and ends at
the first verified response. The Go standalone microbenchmarks measure
and gate allocations using the existing median budgets.
Three local Go microbenchmark runs passed those budgets. Median
AES-256-GCM data round trips used 3,104 B and 4 allocations.
Reconnect used 2,966 B and 47 allocations. The retained heap was
12,533 B per undialed client.

Observed in an isolated Linux/amd64 WSL2 namespace with Go 1.26.11.
This short single sample includes Linux scheduling, measurement
resolution and adapter overhead.

| Client | Path | Payload Mbit/s | CPU seconds | Peak RSS MiB | Lost echoes | Reconnect ms |
|---|---|---:|---:|---:|---:|---:|
| OpenVPN Community 2.6.23 | Userspace | 656.9 | 0.03 | 10.39 | 0 / 4,096 | 4,973 |
| OpenVPN 3 Core 3.11.8 | Userspace | 696.1 | 0.03 | 13.40 | 0 / 4,096 | 6,172 |
| OpenVPN Go | Userspace via Linux TUN | 569.5 | 0.09 | 13.57 | 0 / 4,096 | 4,300 |

The benchmark requires at least 98 percent delivery in the quiet local
workload and gates Go on 96 MiB peak RSS and a 20-second reconnect
ceiling. It keeps throughput and CPU as observations because this short
sample varies with the host. Kernels with a working DCO device need
separate measurements and must report the driver and backend used.
[Benchmark harness](../tests/interop/comparative_bench_test.go) · [Go microbenchmark budgets](../tools/check_benchmarks.py) · [DCO decision](adr/0008-linux-data-offload.md)

## Reusable performance evidence

`make bench` now includes session-manager start/stop admission and cleanup in
addition to the existing client and data-path budgets. `make bench-transport`
runs portable UDP/TCP packet I/O, TCP framing and the Linux UDP batch prototype;
`make bench-evidence` measures native-load reply and drop-evidence accounting.
The exact commands, representative packet sizes, local observations, controlled
two-host protocol and outstanding 64/128/256/512/1,000-session experiments are
documented in [PERFORMANCE_BENCHMARKS.md](PERFORMANCE_BENCHMARKS.md). Transport
batching was evaluated and deferred on current evidence; see
[TRANSPORT_OPTIMIZATION.md](TRANSPORT_OPTIMIZATION.md).

## 2026-11-29 ARM64 and server-side follow-up

The pinned Go 1.26.11 Linux ARM64 race, vet, build, and three-sample benchmark gates passed on the current candidate tree. The native-load rekey counter correction, external two-host load harness, and detailed test limitations are recorded in the 2026-11-29 evidence report. The raw three-sample benchmark log is retained under docs/evidence.

The long-mode seeded impairment rerun still reproduces an intermittent seed-29 Key ID 2 timeout; it is not a clean pass. No 24h/72h external load run or 64–1,000 session capacity claim is recorded yet.

## 2026-12-14 pre-beta hardening evidence

- **Microbenchmark budgets (`make bench` + `tools/check_benchmarks.py`):**
  Passed on Go 1.26.11, `CGO_ENABLED=0`, Linux/amd64 WSL2 (Intel i7-1185G7):
  medians `AES-128-GCM` 1,509 ns/op, `AES-256-GCM` 2,464 ns/op,
  `ChaCha20-Poly1305` 3,548 ns/op (each 3,072 B / 2 allocs/op), invalid discard
  742 ns/op (1,536 B / 1 alloc/op), idle client 15,033 B/client, virtual
  reconnect 1.573 ms, manager start/stop 71.4 µs. These are local deterministic
  regression budgets, not sustained throughput or capacity certification.
- **Lossy soak & Seed 29 investigation:** Existing nightly seeds `34`, `2131`
  and `59341` passed 3/3 under `-race` against both pinned OpenVPN 2.6.23 and
  2.7.9. Under the unchanged 8-second `TestLossySessionSoak` fixture, Seed 29
  still fails intermittently (10/11 pass on 2.6.23, 5/8 pass on 2.7.9). On exact
  commit `11a45c3dda7988a58835d24cb49bdf9ee72d7791`, the separate opt-in
  production-budget diagnostic (`TestLossySessionSoakSeed29ProductionBudget`,
  default 60s `HandshakeTimeout`, `-race`) passed 5/5 on 2.6.23 and 5/5 on 2.7.9
  with `connections=1`, `reconnects=0`, and verified post-rekey traffic. Results
  are consistent with the 8-second fixture timeout intersecting lease 3's
  (`seed=32`) 5-loss cluster under 2-second exponential backoff; no production
  rekey defect was identified, though this bounded sample does not prove every
  historical failure mode or exclude rare defects. Seed 29 is not added to
  nightly CI, and `#120`/`#213` remain open.
  [Seed 29 diagnostic follow-up](evidence/soak-follow-up-2026-11-28.md#2026-12-14-pre-beta-diagnostic-follow-up-seed-29)
- **Warmup failure rejection:** Native and external load-harness warmup callers
  now reject both `CapHits != 0` and `FailedTunnels != 0` (including counter
  resets and fatal I/O errors) while preserving measured failed-row
  serialization.
- **Transport and DCO beta decisions:** Both Linux UDP batching/TCP
  scatter-gather and optional Linux DCO are explicitly **No-Go / Deferred** for
  `v0.1.0-beta`; the pure-Go userspace transport and data plane remain the sole
  shipped beta implementation. Sustained 64–1,000-session capacity, 256-session
  4-hour runs and physical-NIC qualification remain open outside beta scope.
  [Transport decision](TRANSPORT_OPTIMIZATION.md#decision) · [DCO ADR](adr/0008-linux-data-offload.md#pre-beta-decision-for-v010-beta-2026-12-14)

## 2026-12-30 efficiency and scalability follow-up

- **Budgeted microbenchmarks (`make bench` + `tools/check_benchmarks.py`):**
  Baseline `9c05f234a1d8d30845c36916b0cb7a62d66f890b` exceeded the
  `BenchmarkReconnect` budget (`58` vs `55` allocs/op) due to an unconditional
  child cancel context in `client/run.go`. Gating it on `sessionStatus`
  restored all seven budgeted benchmarks to **PASS** (`BenchmarkReconnect`
  `54` allocs/op, `3,326 B/op`).
- **Hot-path allocation and UDP contention fixes:** Reusable serialized
  `control.WriteDeadline` contexts, cached `ctx.Done()`-keyed socket watchers
  in `transport/socket.go`, embedded 2-byte TCP frame header buffer in
  `transport/tcp.go`, and `ReadFromUDPAddrPort`/`WriteToUDPAddrPort` +
  lock-free `atomic.Pointer[udpEndpoint]` in `server/udp.go` reduced
  alternating 16-session loopback allocations by **75.2%** on UDP (`42.56 -> 10.55`
  allocs/echo) and **76.1%** on TCP (`39.56 -> 9.47` allocs/echo), eliminated
  `udpDispatcher.mu` outbound write contention, and reduced cancellable
  `BenchmarkSocketEcho` allocations to `0` on both UDP and TCP.
- **Bounded validation & open hardware gates:** All root and
  `integrations/netstack` unit, `-race`, `go vet`, `make fuzz-smoke`, and
  77 Python evidence-validator tests passed on Linux/amd64 Go 1.27.5
  (`CGO_ENABLED=0`). Default 212 KiB `SO_RCVBUF` still hit 1 kernel
  `RcvbufErrors` drop at 32 simultaneous UDP sessions on the 4-core Surface,
  while `OPENVPN_SERVER_LOAD_RCVBUF=1048576` (Linux-clamped to `425,984 B`)
  passed 32 sessions / 64 rekeys / 241,896 echoes with 0 drops (**PASS_SHORT**).
  Community-peer runs, independent two-host tests, 64–1,000-session capacity,
  and 4h/24h/72h soaks are **NOT RUN**; `#115`, `#120`, `#212`, `#213`, and
  `#263` remain open.
  [Detailed alternating A-B measurements](PERFORMANCE_BENCHMARKS.md#2026-12-30-bounded-efficiency-and-scalability-hardening)
