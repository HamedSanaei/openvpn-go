# Transport optimization evidence and decision

Issue #117 asked for an evidence-based evaluation of batched UDP I/O and TCP
framing changes. This note records the current baseline, the decision and the
conditions for revisiting it. No production transport path was changed.

## Current implementation

The portable `PacketConn` path already reuses bounded per-connection buffers:

- UDP reads into a retained `MaxPacketSize+1` scratch buffer, classifies
  oversize and short-buffer datagrams, then copies the accepted datagram into
  the caller's buffer. Writes issue one datagram per call and preserve caller
  buffer ownership.
- TCP reads the two-byte length prefix and payload with `io.ReadFull`. A length
  above the configured frame limit closes the stream as invalid. A legal frame
  larger than the caller's destination is drained and returns
  `io.ErrShortBuffer`; a truncated frame closes the stream so the next read
  cannot misinterpret payload bytes as a prefix.
- TCP writes copy the frame into a retained `2+limit` buffer, handle partial
  writes in a loop and close on an unrecoverable partial frame.
- Both directions use direction-local gates and `context.AfterFunc` deadlines;
  cancellation does not reset the opposite direction's deadline.

These are the properties any optimization must preserve.

## Measurements

Measured on 2026-12-14 with Go 1.26.11, `CGO_ENABLED=0`, Linux/amd64 under
WSL2, Intel Core i5-13450HX, 16 logical CPUs. Single local samples:

| Path (1,400-byte payload) | Time/op | Rate | Allocations |
|---|---:|---:|---:|
| Portable UDP echo, control | 5.97 µs | 234.55 MB/s | 0 B / 0 |
| Portable UDP echo, cancellable | 7.43 µs | 188.53 MB/s | 304 B / 6 |
| Portable TCP echo, control | 7.90 µs | 177.29 MB/s | 2 B / 1 |
| Portable TCP echo, cancellable | 8.65 µs | 161.83 MB/s | 306 B / 7 |
| TCP frame copy write | 7.69 µs | 182.13 MB/s | 0 B / 0 |
| TCP scatter/gather write | 7.49 µs | 186.90 MB/s | 0 B / 0 |

The raw Linux batch prototype on loopback measured:

| Batch | Socket calls/packet | Loopback rate | p99 |
|---:|---:|---:|---:|
| 1 | 2.000 | 280.25 MB/s | 17.1 µs |
| 8 | 0.250 | 491.48 MB/s | 53.0 µs |
| 16 | 0.125 | 581.90 MB/s | 97.0 µs |
| 32 | 0.0625 | 637.16 MB/s | 182.9 µs |

The batch prototype reduces syscalls and raises raw loopback throughput, but
adds substantial p99 latency and is not integrated with authentication,
control-frame progress, rekey, cancellation or the portable fallback. The TCP
copy and scatter/gather paths are within roughly 3%; the difference is not
material for a production change.

### Multi-sample verification (2026-12-14, pre-beta hardening)

Re-evaluated across three 250-ms samples per case (`-benchtime 250ms -count 3`)
on WSL2 Linux `6.6.114.1-microsoft-standard-WSL2`, Intel Core i7-1185G7 (4
cores / 8 logical CPUs), Go 1.26.11, `CGO_ENABLED=0`, Linux/amd64. Reported
values are 3-sample medians (short local loopback development evidence, not
sustained two-host or production capacity):

| Raw Linux UDP batch (bytes / batch) | Socket calls/packet | Loopback rate | CPU s/Gbit | Batch p99 |
|---|---:|---:|---:|---:|
| 64 / 1 | 2.0000 | 18.27 MB/s | 10.04 | 17.98 µs |
| 64 / 8 | 0.2500 | 19.23 MB/s | 8.563 | 49.99 µs |
| 64 / 16 | 0.1250 | 25.27 MB/s | 7.272 | 65.68 µs |
| 64 / 32 | 0.0625 | 30.64 MB/s | 6.535 | 101.8 µs |
| 256 / 1 | 2.0000 | 71.19 MB/s | 2.570 | 18.96 µs |
| 256 / 8 | 0.2500 | 74.91 MB/s | 2.204 | 51.85 µs |
| 256 / 16 | 0.1250 | 99.93 MB/s | 1.847 | 68.23 µs |
| 256 / 32 | 0.0625 | 114.2 MB/s | 1.748 | 184.8 µs |
| 1,400 / 1 | 2.0000 | 330.6 MB/s | 0.5603 | 22.41 µs |
| 1,400 / 8 | 0.2500 | 369.8 MB/s | 0.4602 | 59.14 µs |
| 1,400 / 16 | 0.1250 | 285.2 MB/s | 0.6588 | 201.1 µs |
| 1,400 / 32 | 0.0625 | 543.6 MB/s | 0.3691 | 144.3 µs |

TCP length-prefixed frame writes (3-sample medians, 0 B / 0 allocs on both
paths):

| TCP payload | Copy rate / p99 | Scatter/gather rate / p99 |
|---:|---:|---:|
| 64 B | 5.79 MB/s / 33.96 µs | 5.31 MB/s / 31.15 µs |
| 256 B | 28.79 MB/s / 20.13 µs | 22.29 MB/s / 34.96 µs |
| 1,400 B | 117.2 MB/s / 38.26 µs | 129.2 MB/s / 29.59 µs |

Separately, authenticated VPN data-path microbenchmarks on the same host
recorded `BenchmarkDataRoundTrip/AES-256-GCM` at 2,464 ns/op (3,072 B, 2
allocs/op) and `BenchmarkAuthenticatedReceiveBurst` at 459–668 MB/s (UDP) and
570–1,442 MB/s (TCP) across 16–128-frame bursts, passing all budgets in
`tools/check_benchmarks.py`. Portable `BenchmarkSocketEcho` (`udp4`/`tcp4`,
64/256/1,400/mixed, control and cancellable modes) and
`TestLinuxUDPBatchDatagramBoundaries` passed under `-race`.

## Decision

**Beta release decision (`v0.1.0-beta`): No-Go / Deferred (Issue #117 remains open).**

Do not add a batched Linux UDP backend, worker pool, ring buffer, vector-I/O
path or public batching API for `v0.1.0-beta`. Do not switch TCP framing to
scatter/gather based on this evidence.

Reasons:

1. The measured TCP copy vs. scatter/gather difference is inconsistent across
   packet sizes (copy is faster at 64 B and 256 B; scatter/gather is ~10% faster
   at 1,400 B on local loopback) and falls short of the ~20% sustained target.
2. The UDP gain is demonstrated only for preassembled raw loopback batches while
   raising batch service p99 by 5.6×–9.7× (excluding batch-fill wait time). It
   does not establish authenticated VPN goodput, packet-drop behavior,
   control/rekey responsiveness under saturation or acceptable p99 behavior.
3. A vector-I/O backend would add Linux-only state, partial-batch handling,
   buffer ownership rules and a second cancellation model while the portable
   path remains the compatibility default.
4. The issue's acceptance bar (~20% sustained CPU/Gbit or PPS improvement
   without material p99 regression across controlled two-host workloads) has not
   been demonstrated.

The portable path, UDP datagram boundaries, TCP length-prefix framing, partial
I/O handling, short-buffer/oversize classification, terminal cleanup,
cancellation isolation, custom dialer support and CGO-free builds remain
unchanged.

## Reopen conditions

Revisit a bounded optimization only after an authorized independent two-host
comparison shows all of the following:

- At least a 20% CPU/Gbit or PPS improvement under sustained authenticated
  traffic, or a smaller improvement with a demonstrated capacity need.
- No p99 regression beyond the pre-declared budget on the same hardware.
- Control-channel, rekey and shutdown progress under saturated data traffic.
- Identical UDP boundaries, TCP framing, partial-I/O, oversize/short-buffer and
  truncated-frame behavior.
- A portable fallback and cross-build for non-Linux platforms.
- A small, reviewable implementation with before/after raw evidence.

Until then this work is deferred rather than implemented speculatively.
