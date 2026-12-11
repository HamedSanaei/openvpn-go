# Server-side load and interop evidence — 2026-11-29

## Production operating target

OpenVPN-Go is intended to run **on Linux servers as a long-lived VPN client engine embedded in server-side software**, initially 3x-ui/Xray gateways. It is not an OpenVPN server implementation. A production host may maintain many concurrent outbound tunnels and carry sustained, high-volume traffic through them.

The product must therefore be qualified for bounded memory/queues, stable goroutine and FD counts, low per-packet allocations, CPU efficiency, packet throughput, p95/p99 latency, loss, fairness, and correct rekey/reconnect/cancellation under load. A successful handshake or a single-session test is functional evidence only; it is not a capacity claim.

## Test environments

| Role | Environment |
|---|---|
| Go client runner | Linux ARM64, 2 vCPU, approximately 3.7 GiB RAM, virtual `virtio_net` NIC |
| External VPN peer | Linux x86_64, 2 vCPU, approximately 3.7 GiB RAM, OpenVPN Access Server 3.2.4 |
| Local reference peer | OpenVPN Community 2.6.23, ARM64 build from the signed upstream release |
| Pinned Go toolchain | Go 1.26.11 linux/arm64 |
| Main source baseline | `fe4100c469ca1e1bda4de6ff4e4146100a30139e` |

The signed Community 2.6.23 binary used for the deterministic impairment tests had SHA-256:

`f36624daf7fb21b4809461171efd698fb21a5ff71eac625e1e42d1eade94b5fc`

The Access Server interop exploration described below was initially run with Go 1.27.4, not the pinned Go 1.26.11. It is explicitly marked exploratory and must be repeated with the pinned toolchain before being treated as final release evidence.

## Pinned ARM64 correctness gates

The candidate working tree included the external-load test harness and the per-window rekey-metric correction. With Go 1.26.11:

| Gate | Result |
|---|---|
| `go test -race ./...` | PASS |
| `go vet ./...` | PASS |
| `go build ./...` | PASS |
| `TestNewRekeysSinceCountsOnlyNewReports` | PASS |
| Full `go test -run '^$' -bench . -benchmem -benchtime=3s ./...` | PASS |
| Three-sample `make bench` + `tools/check_benchmarks.py` | PASS |

### Three-sample performance budget medians

All measurements are ARM64 microbenchmarks, not network throughput.

| Benchmark | Median | Budget | Result |
|---|---:|---:|---|
| AES-128-GCM data round trip | 3,219 ns/op; 3,072 B/op; 2 allocs | 10,000 ns; 3,300 B; 4 allocs | PASS |
| AES-256-GCM data round trip | 3,437 ns/op; 3,072 B/op; 2 allocs | 10,000 ns; 3,300 B; 4 allocs | PASS |
| ChaCha20-Poly1305 data round trip | 8,541 ns/op; 3,072 B/op; 2 allocs | 10,000 ns; 3,300 B; 4 allocs | PASS |
| Discard unauthenticated frame | 1,792 ns/op; 1,536 B/op; 1 alloc | 8,000 ns; 1,650 B; 2 allocs | PASS |
| Idle client | 94,671 ns/op; 20,259 B/op; 164 allocs; 15,030 idle B/client | 150,000 ns; 24,576 B; 185 allocs; 16,384 idle B/client | PASS |
| Reconnect | 1.255 ms/op; 3,169 B/op; 54 allocs | 5 ms; 4,096 B; 55 allocs | PASS |

Raw three-sample benchmark output is retained in [arm64-bench-gate-2026-11-29.txt](arm64-bench-gate-2026-11-29.txt).

The broader three-second microbenchmark run also measured socket-echo and frame-write paths. On this ARM64 VM, UDP control echo was approximately 10.8–11.1 µs/op with p99 around 31–34 µs; TCP control echo was approximately 15.1–16.5 µs/op with p99 around 45–49 µs. Cancellable paths used additional allocations. TCP copy and scatter/gather frame-write paths were close in this microbenchmark, with no per-operation allocations. These are local socket benchmarks and must not be interpreted as physical-network throughput.

## Seeded impairment and rekey regression

The deterministic `TestLossySessionSoak` suite used the signed OpenVPN Community 2.6.23 reference peer and the pinned Go 1.26.11 toolchain.

### Short mode

- Base seed 29, race-enabled, `-count=5`: PASS 5/5.

### Long mode

`OPENVPN_SOAK_LONG=1`: four concurrent leases, 400 packets per lease, with packet loss, duplication, reordering, and rekey.

| Base seed | Result | Details |
|---:|---|---|
| 29 | INTERMITTENT FAILURE | Three runs: two failed and one passed. Both failures timed out waiting for Key ID 2 while the affected client remained at Key ID 1; the failing lease was subtest seed 32. |
| 34 | PASS | Four leases completed |
| 2131 | PASS | Four leases completed |
| 59341 | PASS | Four leases completed |

This is a real unresolved regression signal, not a clean pass. The short 5/5 result does not override the long-mode failure. The long-mode runs are deterministic impairment tests lasting seconds, not 24-hour soak tests. Track this under [issue #119](https://github.com/HamedSanaei/openvpn-go/issues/119).

## Access Server 3.2.4 exploratory two-host interop

The private Auto-login profile used for the Go 1.27.4 exploratory tests was removed after that run. For the new pinned-toolchain soak, a fresh profile was exported and transferred to the separate ARM64 runner with restrictive file permissions; it remains outside Git and will be removed after the run. No profile, client private key, password, or server endpoint is stored in this repository.

The Go 1.27.4 exploratory run covered:

- UDP remote: TLS 1.3, TLS-Crypt control protection, client certificate authentication, AES-256-GCM, TLS exporter key derivation, and Data Channel V2.
- TCP remote: TLS 1.3, AES-256-GCM, TLS exporter, Data Channel V2, successful data exchange, and reconnect.
- UDP rekey: three consecutive forced rekeys; the peer acknowledged Key IDs 1, 2, and 3 without replacing the session.
- AES-128-GCM: a profile variant negotiated AES-128-GCM and completed data exchange/reconnect.
- TLS proxy: TCP4 and TCP6 loopback listeners, certificate identity validation for two administrator-controlled DNS names, and rejection of an incorrect proxy identity before forwarding.

For UDP and TCP, the external test reported two successful packet round trips across the initial and reconnect generations. The TLS-proxy test also completed two round trips across both generations.

Scope limits:

- This was a short interoperability test, not a throughput or capacity test.
- The TCP/IPv6 result refers to the local TLS-proxy listener path. It does not prove direct IPv6 transport to the Access Server or inner IPv6 tunnel traffic.
- TLS 1.2 was not independently re-qualified by this follow-up.
- Access Server's current lab license allows at most two concurrent sessions; it cannot qualify 64–1,000 session capacity.
- The result must be repeated using Go 1.26.11 before being treated as the pinned-toolchain release gate. See [issue #17](https://github.com/HamedSanaei/openvpn-go/issues/17).

## Pinned Go 1.26.11 external two-host smoke

A fresh external smoke was run against Access Server 3.2.4 from the separate Linux ARM64 runner with CGO_ENABLED=0 and Go 1.26.11. The run used two simultaneous UDP sessions, mixed 64/256/1400-byte payloads, a 5-second warmup, a 30-second measurement window, a 1 ms batch pause, and the private tunnel-side UDP echo service.

The clients received distinct addresses in the Access Server UDP pool (172.27.232.0/21). The echo service is bound to the firewall-approved server tunnel gateway 172.27.224.1:26618 and only accepts source addresses from the UDP client pool. It is not exposed on the public interface.

| Metric | Result |
|---|---:|
| Sessions | 2 |
| Packets sent in measured window | 9,352 |
| Echoes received in measured window | 9,344 |
| Echoes per tunnel (min/max) | 4,672 / 4,672 |
| Payload bytes | 7,026,688 |
| p50 / p95 / p99 latency | 24.76 / 26.31 / 26.31 ms |
| Client driver CPU | 1.401 s |
| Driver allocations | 180,035; 33,673,936 bytes |
| Heap / RSS | 2,658,208 / 14,999,552 bytes |
| Goroutines / FDs | 22 / 10 |
| GC cycles / pause | 13 / 2.96 ms |
| Queue drops / high-water mark | 0 / 3 |
| Kernel UDP input / receive-buffer / send-buffer errors | 0 / 0 / 0 |
| Silent / failed tunnels | 0 / 0 |

The peer echo service independently recorded 10,912 packets and 8,205,824 received bytes during the run interval, including the warmup phase. The eight-packet difference between measured sends and measured echoes is retained as a window-boundary observation; it is not reported as zero packet loss. No client queue drops or kernel UDP errors were observed.

This is a successful two-session external data-plane smoke on the pinned Go toolchain. It is not a throughput or concurrency-capacity claim. The lab Access Server remains limited to two concurrent sessions; the 64-1,000 session target requires a separate Community peer and load host.

## 24-hour external soak: running

- Start time: 2026-11-29T12:02:37Z
- Measurement plan: 1,440 windows x 60 seconds (24 hours), plus 60 seconds of warmup
- Rekey interval: 60 seconds
- Concurrent sessions: 2 (the current Access Server lab limit)
- Client runner: Linux ARM64, Go 1.26.11, CGO_ENABLED=0
- Transport and workload: UDP, mixed 64/256/1400-byte packets, 1 ms batch pause
- Client service: ovpn-go-external-24h-20261129b
- Client JSONL: /var/tmp/ovpn-go-external-24h-20261129.jsonl
- Client log: /var/tmp/ovpn-go-external-24h-20261129-run.log
- Peer telemetry service: ovpn-go-peer-monitor-20261129 (60-second samples)
- Peer JSONL: /var/tmp/ovpn-go-peer-monitor-20261129.jsonl
- Echo service: tunnel-only UDP endpoint, bound to the firewall-approved server tunnel gateway and restricted to the UDP client pool

The expected completion is approximately 2026-11-30T12:03:37Z if the run reaches all windows. The systemd service has a 26-hour runtime guard. These files remain on their respective lab hosts and are not committed; only sanitized evidence and summaries are stored in Git.

## Interim UDP echo response shortfall (2026-11-29 12:18 UTC)

After 15 of 1,440 windows, the active two-session soak reported 154,644 client packets queued/sent and 140,305 matching echo replies consumed, leaving 14,339 unmatched (9.272%). Per-window unmatched ratios were 9.13%-9.34%. The maximum p95 among received replies was 26.31 ms; client queue drops, kernel UDP input/receive-buffer/send-buffer errors, silent tunnels, and failed tunnels all remained zero. The run had observed 29 rekeys.

The peer-side echo service was logging approximately 10.3k received-and-echoed packets per minute, broadly consistent with the send rate. This does not yet prove whether the gap is actual return-path packet loss or a measurement/client receive-path issue. The load harness uses a 250 ms context deadline for each four-packet batch, so late replies discarded after the sequence advances are one specific hypothesis to test.

Tracked as [issue #209](https://github.com/HamedSanaei/openvpn-go/issues/209). Do not treat the shortfall as zero loss, and do not close performance qualification issues until sequence-level correlation, late-response accounting, and an independent capture explain it. The 24-hour soak remains active to collect further diagnostic evidence.

### Updated checkpoint — 2026-11-29 12:24 UTC

At 21 of 1,440 windows, the aggregate was 216,280 client sends and 196,185 matching echo replies consumed, leaving 20,095 unmatched (9.291%). Per-window unmatched ratios were 9.13%-9.375%; maximum p95 among received replies remained 26.31 ms. The harness observed 41 rekeys, with zero client queue drops, zero kernel UDP input/receive/send-buffer errors, and no silent or failed tunnels.

The shortfall remains stable. The per-batch 250 ms context deadline and late-response accounting remain hypotheses, not a confirmed root cause. Updated details are recorded in issue #209. The soak is still active.

## Live external soak checkpoint - 2026-11-29 12:35 UTC

The independent client runner and Access Server peer were re-inspected directly. The client JSONL had 31 completed measurement rows through 2026-11-29T12:34:38Z; the peer monitor had 37 samples through 12:35:23Z. The second client service, ovpn-go-external-24h-20261129b, is active with zero restarts. The earlier ovpn-go-external-24h-20261129 launch unit is failed and is not the active run. The active process has remained up since 12:02:37Z. Do not restart or interrupt it.

### Client cumulative results (31 / 1,440 windows)

| Metric | Result |
|---|---:|
| Client packets queued/sent | 319,264 |
| Matching echo replies consumed | 289,601 |
| Unmatched at measurement-window end | 29,663 (9.2911%) |
| Per-window unmatched ratio | 9.1304%-9.375%; median 9.2816% |
| Received payload bytes | 217,779,236 |
| Successful rekeys observed in these windows | 61 |
| p50 latency | 24.76 ms |
| Maximum observed p95 | 26.31 ms |
| Maximum observed p99 | 27.95 ms |
| Client queue drops | 0 |
| Kernel UDP input / receive-buffer / send-buffer errors | 0 / 0 / 0 |
| Silent / failed tunnel windows | 0 / 0 |
| Goroutines / FDs | 22 / 10 throughout |
| Client RSS | 15.21-15.51 MB; median 15.37 MB |
| Client heap | 0.90-3.72 MB; median 3.02 MB |
| Driver CPU across the 31 measured windows | 54.41 seconds |

The latest measured window (31) queued 10,304 packets and consumed 9,348 matching replies. The aggregate unmatched ratio remains stable rather than trending toward zero. These are harness-accounted unmatched responses, not yet confirmed tunnel packet loss.

### Independent peer observations

- Access Server 3.2.4 reports two active sessions from the client lab VPS, assigned 172.27.232.21 and 172.27.232.22; both negotiate AES-256-GCM and have remained connected since 12:02:37Z.
- The peer-side echo service and 60-second monitor are both active with zero service restarts.
- The peer monitor recorded 37 samples. CPU busy was 0.23%-1.97% (median 0.685%); the latest available memory was approximately 2.81 GB.
- The three OpenVPN process RSS values at the latest sample were approximately 11.8 MB, 3.3 MB and 11.0 MB, with 8, 5 and 7 file descriptors respectively.
- Kernel UDP InErrors, RcvbufErrors and SndbufErrors remained zero. No increase in the sampled tunnel-interface error/drop counters was observed.
- The echo service's receive counter advanced by 10,284 packets in its last 60-second health interval, close to the 10,304 client packets queued in window 31. The interval boundaries are not identical, and this counter is not a per-sequence delivery proof.

### Harness accounting review - concrete late-response hazard

A source review of tests/interop/native_load_test.go confirmed a measurement-harness hazard:

1. Each four-packet batch uses a 250 ms context deadline (batchCtx).
2. When ReadPacket reaches that deadline, the receive loop exits.
3. The code then advances the sequence by the configured batch size.
4. A reply arriving late from the previous batch has an ID below the new sequence and is discarded by the subsequent stale-ID check.

Therefore, a response arriving after the 250 ms batch deadline can be counted as unmatched even if it eventually reaches the client. This is a confirmed accounting risk in the harness and a plausible contributor to the observed 9.2911% gap; it has not yet been quantified, and it does not prove that all unmatched packets are late replies. The active test binary has not been changed. Keep the current soak running unchanged, then validate a corrected drain/deadline strategy with sequence-level correlation and an independent packet capture before classifying the result as actual data-plane loss or a clean pass.

This remains a two-session lifecycle/rekey soak, not a 64-1,000 session capacity qualification. The 24-hour run is only 31/1,440 windows complete at this checkpoint; 72-hour qualification remains a separate later gate.

## Live external soak checkpoint - 2026-11-29 12:45 UTC

A fresh direct check at 2026-11-29T12:44:57Z confirms the second client unit is still active, has zero restarts, and has run continuously since 12:02:37Z. The client JSONL now contains 41/1,440 completed measurement windows. The peer monitor is active with 46 samples through 12:44:23Z, and the echo service is active with zero restarts.

### Client cumulative results (41 / 1,440 windows)

| Metric | Result |
|---|---:|
| Client packets queued/sent | 422,288 |
| Matching echo replies consumed | 383,057 |
| Unmatched at measurement-window end | 39,231 (9.2901%) |
| Per-window unmatched ratio | 9.1304%-9.375%; median 9.2888% |
| Successful rekeys observed | 81 |
| p50 latency | 24.76 ms |
| Median / maximum p95 | 26.31 / 26.31 ms |
| Maximum observed p99 | 27.95 ms |
| Client RSS | 15.21-15.95 MB; median 15.38 MB |
| Client heap | 0.90-3.72 MB; median 3.04 MB |
| Goroutines / FDs | 22 / 10 throughout |
| Driver CPU across 41 measured windows | 71.64 seconds |
| Driver allocations / allocated bytes | 8,178,943 / 1,506,003,504 bytes |
| Client queue drops | 0 |
| Kernel UDP input / receive-buffer / send-buffer errors | 0 / 0 / 0 |
| Silent / failed tunnel windows | 0 / 0 |

Window 41 queued 10,284 packets and consumed 9,324 matching replies. The aggregate unmatched ratio remains approximately 9.29%.

### Peer-side cross-check

- Both AES-256-GCM sessions remain active on Access Server 3.2.4 from the client VPS, with tunnel addresses 172.27.232.21 and 172.27.232.22.
- The 46-sample peer monitor reports CPU busy 0.23%-1.97% (median 0.68%), available memory 2.79-2.82 GB, stable OpenVPN process RSS (approximately 11.8 MB, 3.3 MB and 11.0 MB) and stable FD counts (8, 5 and 7).
- UDP InErrors, RcvbufErrors, SndbufErrors and InCsumErrors remained zero. No increase in sampled tunnel-interface error/drop counters was observed.
- The echo server implementation was inspected: it calls socket.sendto(payload, peer) before incrementing its HEALTH packet counter. The last health interval advanced from 441,617 to 451,905 packets (+10,288) in 60 seconds, close to the client's approximately 10.3k sends/minute. This confirms the peer's sendto calls are succeeding for those counted datagrams; it does not prove that every reply is delivered to or consumed by the client.

### Interpretation

The peer receive-and-send counters now align closely with the client send rate, while the client still accounts for approximately 9.29% fewer matching replies. Combined with zero client/server kernel UDP errors and the confirmed 250 ms batch-deadline / sequence-advance hazard described in the prior checkpoint, late-response accounting is the leading hypothesis. It is not yet a proven complete explanation: the return path and client receive path still need sequence-level correlation and an independent packet capture.

The active binary remains unchanged. Do not restart or interrupt the soak. It is still a two-session lifecycle/rekey run, not a 64-1,000 session capacity test. At this checkpoint it has completed 41/1,440 windows; the 24-hour run remains far from completion and 72-hour qualification remains pending.

## Measurement defect found and tracked

The native-load JSON field `recent_rekeys` previously counted the full retained `RekeyReports()` history on every sample window, so it was cumulative rather than per-window. This would distort long-soak analysis.

A per-tunnel timestamp cursor and deterministic regression test were added in the candidate branch. The report now counts only newly observed successful rekeys since the previous window. The client currently retains a bounded rekey-report history; the documented six-minute window with a 60-second rekey interval stays below that retention limit. Track the correction under [issue #207](https://github.com/HamedSanaei/openvpn-go/issues/207).

## Long-duration and capacity status

The pinned Go 1.26.11 external smoke passed with two live data-plane sessions. The 24-hour run was started at 2026-11-29T12:02:37Z with 1,440 one-minute windows, a 60-second warmup, and a 60-second rekey interval. The peer-side monitor is active and records CPU, memory, interface, UDP/TCP, OpenVPN process RSS/FD, and system file-handle telemetry every 60 seconds. The run is not considered complete until all 1,440 windows finish and the final JSONL report is reviewed.

The next Access Server run is limited to two sessions by the server's license. It can provide useful two-host sustained-load and resource-growth evidence, but it cannot qualify the 64–1,000 session capacity target. That requires an independent Community peer and a separate load host.

## Remaining qualification blockers

- **#119 — Soak/rekey:** investigate the intermittent seed-29 long-mode Key ID 2 timeout, then run 24h and 72h independent-host soaks.
- **#120 — Native load:** start the two-host external load run; then qualify higher concurrency with a separate Community peer.
- **#115 — Session capacity:** the two-session Access Server lab is insufficient for the 64–1,000 session target.
- **#117 — Batched UDP I/O:** current microbenchmarks are a baseline, not a saturated two-host batch-backend comparison.
- **#118 — DCO:** available hosts expose virtual `virtio_net` NICs, not physical 1/10GbE hardware. The in-tree `ovpn` module exists, but an isolated `ip link add type ovpn` probe returned `Unknown device type`; no DCO throughput claim is made.
- **#16 — RouterOS:** the existing CHR 7.25.2 virtual evidence remains documented; physical RB5009 qualification is still pending.
- **#17 — Access Server/provider matrix:** repeat the exploratory run with Go 1.26.11 and continue the remaining provider-profile coverage.

## Release interpretation

The current evidence demonstrates functional interoperability and passing in-process performance budgets on a small ARM64 VM. It does **not** establish production capacity, high-throughput behavior on physical NICs, 64–1,000 concurrent sessions, or 24h/72h stability. OpenVPN-Go remains targeted at long-lived, server-side, high-traffic use, and those requirements remain release gates.

## 2026-11-29 migration to OpenVPN Community Edition

### Access Server run archived, not classified as a failure

The Go 1.26.11 / CGO_ENABLED=0 Access Server run was intentionally stopped at 2026-11-29 13:06:19 UTC to move the primary lab peer to OpenVPN Community Edition. It completed 62 of 1,440 one-minute windows and is an interrupted exploratory run, not a completed pass/fail qualification.

| Metric | Final Access Server checkpoint |
|---|---:|
| Windows | 62 / 1,440 |
| Packets queued/sent | 636,540 |
| Matching replies consumed by the old harness | 576,969 |
| Unmatched by the old harness | 59,571 (9.3586%) |
| Observed rekeys | 123 |
| p50 / max p95 / max p99 | 24.758 / 26.305 / 27.949 ms |
| Client RSS | 15.21-15.99 MB |
| Client goroutines / FDs | 22 / 10 |
| Queue drops / kernel UDP errors | 0 / 0 |
| Silent / failed tunnel windows | 0 / 0 |

The 9.3586% value is an old-harness accounting result, not a verified network packet-loss rate. The harness had a stale-sequence accounting defect; see the corrected accounting section below.

Access Server remains installed, but openvpnas.service is stopped and disabled so Community Edition owns the standard UDP/1194 endpoint. Its configuration, database and certificates were backed up to /root/openvpnas-backup-20261129/; the config/database/certificate archive SHA-256 is e91a9f2b0fde1ac2be0c4f9b756ce956f7f3fda5d39d292eadb224db582accc9. The client-side Access Server run evidence archive is /root/openvpn-go-access-server-run-20261129.tar.gz, SHA-256 b52446f47873b4c161e19ee26d3e8da3381577f04e413de0aba1c3a2be0af191. The original private Access Server profile remains outside Git on the client runner. No private profile, key or password was added to the repository.

### Community Edition lab peer

The existing OpenVPN Community package on the x86_64 peer is version 2.7.0. It is now the primary external test peer.

| Setting | Value |
|---|---|
| Server | Linux x86_64, Ubuntu 26.04, 2 vCPU / approximately 3.7 GiB RAM |
| OpenVPN | Community Edition 2.7.0 |
| Listener | UDP/1194 |
| Tunnel interface | tun0, server address 10.77.0.1/16 |
| Echo endpoint | 10.77.0.1:26619/UDP |
| Data ciphers | AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305 |
| TLS | TLS 1.3 in the smoke run; ECDSA P-256 test certificates |
| Rekey | 60 seconds in server configuration |
| Max clients | 4,096 configured |
| Service limits | NOFILE 65,536; NPROC 8,192; TasksMax unlimited |

A dedicated 60-second peer monitor records CPU, memory, process RSS/FDs, UDP/TCP counters and tun0 counters to /var/tmp/ovpn-go-community-peer-monitor-20261129.jsonl. The UDP echo endpoint is a separate systemd service. The Community server, echo endpoint and peer monitor are active and enabled at boot. The Access Server package and backup remain available for later compatibility testing.

The test profile uses certificate authentication and is stored only on the client runner under /root/community-openvpn-go*; the CA/server private material remains on the peer under /root/openvpn-community-pki/. These are lab credentials and are not committed.

### External Community smoke results

The Go 1.26.11 Linux ARM64 client (CGO_ENABLED=0) connected to the Community 2.7.0 peer over UDP/1194. Two simultaneous sessions received tunnel addresses 10.77.0.2 and 10.77.0.3. The test used mixed 64/256/1400-byte packets, a 1 ms batch pause and 30-second rekey intervals.

The final tail-guard smoke completed two 30-second windows:

| Metric | Result |
|---|---:|
| Packets sent | 18,480 |
| Matching replies | 18,472 |
| Unmatched after the 1-second drain | 8 (0.04329%) |
| Late responses counted | 0 |
| Successful rekeys | 4 |
| p50 / max p95 / max p99 | 24.758 / 26.305 / 26.305 ms |
| Client RSS | 13.83-14.23 MB |
| Goroutines / FDs | 22 / 11 |
| Queue drops / kernel UDP errors | 0 / 0 |
| Silent / failed tunnels | 0 / 0 |

Window 1 matched all 9,280 sends. Window 2 matched 9,192 of 9,200 sends; eight remain unmatched after the one-second drain. This is a small residual that still needs sequence-level capture/correlation; it is not being declared clean packet-loss evidence. The test process and the peer monitor both remained healthy.

### Load-harness accounting correction

The external test previously matched replies only against the current four-packet batch. A delayed reply from an earlier batch could arrive after the next batch advanced the sequence and be discarded as stale. The corrected harness now:

1. Keeps a pending map of sequence IDs across batches within each measurement window.
2. Matches delayed replies against their original request, including the original tunnel source address.
3. Counts replies arriving after the 250 ms batch deadline in late_responses.
4. Drains pending responses for up to one second at the end of each window and records unmatched_after_drain.
5. Stops starting new batches when less than one full batch timeout remains in the window.
6. Waits for the configured measurement window to finish, so the final window duration remains accurate.

Added unit tests verify that late responses are counted exactly once and wrong-sized responses do not consume pending requests. Both unit tests pass on Go 1.26.11. An intermediate smoke showed 24 late replies being recovered by the pending map; the final tail-guard smoke above is the current baseline. Issue #209 remains open until the residual is explained and the long soak confirms stable behavior.

### 24-hour runner prepared

The client runner script /root/run-openvpn-go-community-24h.sh and systemd unit ovpn-go-community-24h.service are prepared but are not yet started at this report checkpoint. The planned run uses two sessions, 1,440 one-minute windows, 60-second rekeys, mixed UDP payloads and the corrected response accounting. This two-session lifecycle soak is not a 64-4,096 session capacity qualification. Capacity ramp, saturated UDP/TCP A/B, SoftEther compatibility and physical-NIC/DCO comparisons remain separate gates.

## Live Community 24-hour soak started - 2026-11-29 13:23:58 UTC

The prepared systemd unit ovpn-go-community-24h.service was started on the independent client runner at 2026-11-29T13:23:58Z. At the immediate post-start check it was active/running with MainPID 75669, test binary PID 75698 and NRestarts=0. The JSONL was initially empty because the configured 60-second warmup had just begun.

Run configuration: Go 1.26.11, Linux ARM64, CGO_ENABLED=0, OpenVPN Community Edition 2.7.0 on UDP/1194, two simultaneous UDP sessions, mixed 64/256/1400-byte payloads, 1 ms batch pause, 60-second rekey interval, 1,440 one-minute measurement windows, pending-sequence accounting, a 1-second final response drain and a 26-hour systemd/runtime timeout. The peer-side 60-second monitor and UDP echo service are active.

Expected measurement completion is approximately 2026-11-30T13:24:58Z (after the 60-second warmup plus 24 hours of windows). This is an active two-session lifecycle/rekey soak only; it is not a capacity qualification. No completion or passing result is claimed at start.

## 2026-11-29 13:25 UTC early-run verification

A direct check at 13:25:08Z confirms the 24-hour client unit is active/running with zero restarts. The Go test process authenticated both sessions and reported tunnel addresses 10.77.0.2 and 10.77.0.3. The client JSONL still had zero completed measurement rows at this instant, as expected: the 60-second warmup and first 60-second measurement window had not yet completed.

On the peer, openvpn-server@community.service, the Community UDP echo service and the peer monitor were all active/running with zero restarts. The peer monitor had 22 samples. OpenVPN Community status explicitly reports GLOBAL_STATS,dco_enabled,1: server-side DCO is enabled. This does not imply DCO on the pure-Go client or a physical-NIC offload benchmark.
