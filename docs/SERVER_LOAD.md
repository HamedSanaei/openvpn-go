# Multi-peer load on the Go server

`TestServerLoad` runs a synthetic IPv4 UDP echo workload through an authenticated
Go server over UDP or TCP. It reuses the [native driver](NATIVE_LOAD.md), its
sequence and source matching, 250 ms batch deadlines, late reply accounting,
one-second drain and bounded RTT histogram. Go clients use the packet API.
Each pinned Community client runs in its own process with a disposable TUN,
DCO disabled and a UDP socket bound to that device. Both paths use TLS 1.3,
certificate authentication, AES-256-GCM, subnet topology, a shared synthetic
client certificate and distinct leases. Only the server schedules timed rekeys.

## Isolated Linux smoke

Use the Go version in `go.mod`, a clean checkout and private output outside
the checkout. Build the [signed Community reference](../tests/interop/README.md)
first. Use an absolute path for `PEER`. The Community test requires iproute2,
TUN and a fresh privileged network namespace with only loopback up.

```sh
set -eu
umask 077
out=$(mktemp -d)
export GOTOOLCHAIN=local CGO_ENABLED=0
go test -c -o "$out/interop.test" ./tests/interop
{
  git rev-parse HEAD
  git status --porcelain
  go version
  uname -srmo
  "$PEER" --version
  sha256sum "$PEER" "$out/interop.test" tests/interop/*load_test.go
} > "$out/environment.txt"

for network in udp tcp; do
  for client in go community; do
    sudo -n env OPENVPN_SERVER_LOAD="$client" OPENVPN_LOAD_NETWORK="$network" \
      OPENVPN_INTEROP_BIN="$PEER" OPENVPN_INTEROP_VERSION=2.6.23 \
      OPENVPN_LOAD_SESSIONS=2 OPENVPN_LOAD_WINDOWS=2 OPENVPN_LOAD_SECONDS=3 \
      OPENVPN_LOAD_WARMUP=1 OPENVPN_LOAD_REKEY=2 OPENVPN_LOAD_PAUSE_US=1000 \
      OPENVPN_LOAD_JSON="$out/$client-$network.jsonl" \
      unshare --net --pid --fork --kill-child --mount-proc sh -ec \
      'ip link set lo up && exec "$1" -test.v -test.run "^TestServerLoad$" -test.timeout=90s' \
      sh "$out/interop.test" > "$out/$client-$network.log" 2>&1
  done
done
```

The Go-only path also runs unprivileged with no reference binary. Run its
accounting and two-peer smoke tests with
`go test -count=1 -run '^TestServerLoad(Delta|StageAccounting|Profile|Loopback)$' ./tests/interop`.
Use `CGO_ENABLED=1 go test -race -c` for separate race checks. Exclude those
measurements from performance comparisons.

Set `OPENVPN_LOAD_PACKETS` to `mixed` (64, 256, 1400, 1400 bytes), `64`, `256`
or `1400`. Batch size defaults to four and caps at eight. The driver permits
2–1,000 sessions, one worker per session, at most 1,024 pending requests per
worker and eight packets per packet-pipe direction. Server session queues
hold 32 packets. One echo worker serves the shared pipe. These are limits on
the experiment. Choose peer counts and pacing within both hosts' budgets.
Restarts and managed clients are excluded. Runs over one hour require
`OPENVPN_LOAD_ALLOW_LONG=1`.

## Reading the evidence

The loopback report contains one JSON object per window. Window zero is
warmup. Only consider complete runs with successful test and cleanup exits.
The first failing sample can be present in the file.

| Field | Observation |
| --- | --- |
| `driver.write_accepted` | Requests accepted by the local packet pipe or bound UDP socket |
| `driver.session_write_successes` | Successful Go client transport writes |
| `server.authenticated_to_tunnel` | Authenticated, source-checked client packets delivered to the server tunnel |
| `server.transport_writes` | Successful server data writes to the peer transport |
| `driver.delivered_to_application` | Authenticated packets delivered by the Go client |
| `driver.received` and `driver.p95_ns` | Matching echoes consumed by the driver and their RTT p95 |
| `server.drops` | Per-reason deltas for session and server drops |
| `server.rekeys` and `server.min_peer_rekeys` | Successful key promotions on stable session IDs |
| `server.min_peer_*`, `server.max_peer_*`, `driver.min_tunnel_echoes`, `driver.max_tunnel_echoes` | Per-window fairness across peers |

Community client transport and queue counters are unavailable. The driver
omits them and sets the stage and drop schema indicators to zero. For either
peer, assess throughput from matching payload bytes and elapsed seconds.
An unmatched sequence after drain requires investigation. It cannot identify
the loss location. Server counters exclude keepalives and count inner IP bytes.
The server-wide `udp_queue_full` and `udp_queue_shutdown` counters include
raw datagrams for pending and established endpoints before authentication.
Do not attribute them to a specific user's data traffic.
Use the server promotion counter for long intervals because Go client
`recent_rekeys` uses bounded report history.

Loopback CPU, allocations, allocated bytes, RSS, heap, FD and goroutine counts
describe the whole Go test process, including driver and server, plus Go
clients when used. Monitor Community processes separately. Kernel counters
cover the network namespace. There is no isolated server CPU comparison in
the loopback report.

## Independent hosts

On an authorized isolated lab network, firewall the listener to the driver
host. Use a fresh private directory and the same build procedure on each
host. Start the server on its own private IPv4 address and port. Loopback
is allowed for testing the two processes locally.

```sh
OPENVPN_SERVER_LOAD=serve OPENVPN_SERVER_LOAD_LISTEN="$LAB_IP:1194" \
OPENVPN_LOAD_SESSIONS=2 OPENVPN_LOAD_WINDOWS=3 OPENVPN_LOAD_SECONDS=60 \
OPENVPN_LOAD_WARMUP=10 OPENVPN_LOAD_REKEY=30 OPENVPN_LOAD_PAUSE_US=1000 OPENVPN_LOAD_JSON="$out/server.jsonl" \
  "$out/interop.test" -test.v -test.run '^TestServerLoad$' -test.timeout=12m
```

Leave `OPENVPN_SERVER_LOAD_RCVBUF` unset for the kernel default. For a
controlled UDP comparison, set it on the server to a positive byte count
up to 64 MiB, for example `1048576`. This changes only the test listener.
Compare `udp_rcvbuf_requested_bytes` (zero for default) with
`udp_rcvbuf_effective_bytes` as reported by the socket. Linux can clamp
the request and reports buffer space including overhead. Server
`kernel_udp_*` fields are interval deltas from the network namespace.
The initial baseline precedes client admission. The driver reports
cumulative namespace counters. Use dedicated namespaces and never add
the two sets together if they share a namespace. Any server namespace
UDP input or socket buffer errors invalidate this comparison.

After the readiness message, transfer only the disposable
`server.jsonl.client.ovpn` over a private channel. Keep it mode 0600 and
outside the checkout. The server waits up to five minutes for all peers.
On the other host, set `PROFILE` to the received file and run the existing
[UDP external driver](NATIVE_LOAD.md). Leave client rekey scheduling disabled.

```sh
OVPN_EXTERNAL_PROFILE="$PROFILE" OPENVPN_LOAD_ECHO_ADDR=10.49.0.1:26619 \
OPENVPN_LOAD_NETWORK=udp OPENVPN_LOAD_SESSIONS=2 OPENVPN_LOAD_WINDOWS=3 \
OPENVPN_LOAD_SECONDS=60 OPENVPN_LOAD_WARMUP=10 OPENVPN_LOAD_REKEY=0 \
OPENVPN_LOAD_PAUSE_US=1000 bash tests/interop/external-load.sh "$out/driver"
```

Remove private profile copies after testing. The server deletes its generated
copy on normal exit. Keep private logs and raw captures out of Git. Match
`profile_sha256` to the driver's environment metadata. The server emits
independent CPU, allocation, RSS, heap, FD, goroutine and packet deltas
starting when all peers are online. Packet totals include initial traffic,
warmup and final callback accounting. The last row has `final=true` and can
include dead-peer timeout. Compare overlapping UTC intervals. Server and
driver windows do not align exactly, and the external driver excludes warmup
from its measured rows. Synchronize host clocks to within one second.
After both processes exit successfully, copy the server report to the
driver host and run the following check.

```sh
python3 tools/check_external_load.py "$out/driver" --server-telemetry "$out/server.jsonl"
```

This mode requires UDP, schema 2 server telemetry, a clean driver checkout
and complete client stage and drop counters. It checks the disposable
profile digest, timing, settings, sample sequence, per-peer bounds, rekeys,
drops, packet and inner byte totals. When warmup is enabled the driver
saves window zero in `metrics.jsonl.warmup.json`. Reconciliation includes
that window, while reported throughput and latency still exclude it.
Any loss invalidates this comparison even if a Community loss budget was
specified. The final delta may include idle shutdown time. A `PASS_SHORT`
checks the supplied records only. Verify the server exit status, peer builds,
clock synchronization, host separation and resource trends independently.
Keep the original monitor mode for Community peer evidence.

The separate-host recipe covers Go clients. Community runs above share a host.

## Qualification gates

* Require stable peer IDs, no counter resets, silent peers, queue saturation,
  unexplained stage gaps or drops. The local test checks request, delivery,
  transport and matched reply counts, inner byte totals and successful rekeys
  on every peer when measurement spans at least two configured intervals.
  The server-only test checks aggregate forwarding through final snapshots.
  Each peer must send final-window traffic spanning the configured interval
  less two 250 ms batch deadlines and the driver's pacing delay. Use the same
  pause on both hosts. The separate server rejects windows too short to
  observe that span. The server cannot attest to driver receipt. Require a matching
  completed driver report even when the server test passes.
  Review the full time series for stalled rekeys and fairness.
* Compare repeated runs at identical peer versions and hashes, workload,
  rekey policy, Go build flags, host topology, CPU affinity and frequency,
  memory limits, kernel, NIC, MTU and offload settings. Define acceptable p95,
  throughput, fairness and resource budgets before each ramp. Retain both
  hosts' telemetry, error and queue counters, and post-cleanup measurements.
  Reject sustained RSS, FD or goroutine growth and any missing samples.
* Complete uninterrupted independent 24-hour and 72-hour runs at each claimed
  workload, including the intended peer implementation. At 180 seconds per
  window use 480 and 1,440 windows respectively. Increase both timeouts for
  setup, warmup, bounded drain and shutdown. Keep per-window rekey counts
  within the driver's retained history.

Linux/amd64 Go 1.26.11 race smoke exercised two Go and two Community 2.6.23
peers separately over loopback UDP and TCP using the short settings above.
An initial Community run exposed source-ownership drops. The fixture now
suppresses IPv6 address autoconfiguration only on the disposable IPv4 TUNs.
The separate-process TCP smoke also used loopback. Independent-host capacity,
long soaks, hardware throughput and deployment qualification remain open.
