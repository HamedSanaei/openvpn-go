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

## Decision

Do not add a batched Linux UDP backend, worker pool, ring buffer, vector-I/O
path or public batching API at this time. Do not switch TCP framing to
scatter/gather based on this evidence.

Reasons:

1. The measured TCP difference is within local noise and does not justify new
   platform-specific code or a second transport path.
2. The UDP gain is demonstrated only for raw loopback batching. It does not
   establish authenticated goodput, control/rekey responsiveness under
   saturation or acceptable p99 behavior.
3. A vector-I/O backend would add Linux-only state, partial-batch handling,
   buffer ownership rules and a second cancellation model while the portable
   path remains the compatibility default.
4. The current issue's proposed goal is a material sustained CPU/Gbit or PPS
   improvement without p99 regression. That goal has not been measured.

The portable path, UDP datagram boundaries, TCP length-prefix framing, partial
I/O handling, short-buffer/oversize classification, terminal cleanup,
cancellation isolation and custom dialer support remain unchanged.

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
