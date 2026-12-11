#!/usr/bin/env python3
"""Validate an external two-host load run before calling it a pass.

The gate accepts a run directory produced by tests/interop/external-load.sh and
requires the peer evidence collected by tests/interop/peer_evidence.py. It
keeps the native-load comparison gate unchanged.
"""

from __future__ import annotations

import argparse
import bisect
import datetime as dt
import json
import math
import os
import re
from pathlib import Path
import sys

try:
    from check_native_load import check_payload
except ImportError:  # pragma: no cover - direct script execution adds tools/ to sys.path
    def check_payload(_row, _received, _octets):
        raise ValueError("native payload validator is unavailable")


SCHEMA = 1
DEFAULT_MAX_LOSS_PPM = 10_000
HASH_KEYS = ("native_load_test_sha256", "external_load_test_sha256", "profile_sha256")
UDP_KEYS = ("InDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts")
INTERFACE_KEYS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "tx_errors",
                  "rx_dropped", "tx_dropped")
SOCKET_KEYS = ("pid", "pid_start_ticks", "inode", "rb", "r", "d", "epoch")
ECHO_COUNTERS = ("received", "rejected", "sent", "send_errors_total", "recv_errors_total")
PROCESS_KEYS = ("pid", "start_ticks", "cpu_ticks", "rss_bytes")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
HASH_RE = re.compile(r"[0-9a-f]{64}")


class InvalidEvidence(Exception):
    pass


def write_json(path: Path, value: object) -> None:
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def read_object(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as error:
        raise InvalidEvidence(f"missing {label}") from error
    except (OSError, ValueError) as error:
        raise InvalidEvidence(f"unreadable {label}") from error
    if not isinstance(value, dict):
        raise InvalidEvidence(f"{label} is not an object")
    return value


def read_jsonl(path: Path, label: str) -> list[dict]:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as error:
        raise InvalidEvidence(f"missing or unreadable {label}") from error
    rows = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except ValueError as error:
            raise InvalidEvidence(f"malformed {label}") from error
        if not isinstance(value, dict):
            raise InvalidEvidence(f"{label} contains a non-object sample")
        rows.append(value)
    if not rows:
        raise InvalidEvidence(f"{label} has no samples")
    return rows


def count(value: object, key: str, maximum: int = 1 << 63) -> int:
    if not isinstance(value, dict):
        raise InvalidEvidence("sample is not an object")
    number = value.get(key)
    if type(number) is not int or not 0 <= number <= maximum:
        raise InvalidEvidence(f"invalid {key} count")
    return number


def number(value: object, key: str) -> float:
    if not isinstance(value, dict):
        raise InvalidEvidence("sample is not an object")
    number = value.get(key)
    if type(number) not in (float, int) or not math.isfinite(number) or number < 0:
        raise InvalidEvidence(f"invalid {key} measurement")
    return float(number)


def timestamp(value: object, key: str) -> dt.datetime:
    if not isinstance(value, dict) or not isinstance(value.get(key), str):
        raise InvalidEvidence(f"missing {key} timestamp")
    try:
        parsed = dt.datetime.fromisoformat(value[key].replace("Z", "+00:00"))
    except ValueError as error:
        raise InvalidEvidence(f"invalid {key} timestamp") from error
    if parsed.tzinfo is None:
        raise InvalidEvidence(f"invalid {key} timestamp")
    return parsed.astimezone(dt.timezone.utc)


def source(value: object) -> dict:
    if not isinstance(value, dict):
        raise InvalidEvidence("missing source provenance")
    commit = value.get("commit")
    if not isinstance(commit, str) or not COMMIT_RE.fullmatch(commit):
        raise InvalidEvidence("invalid source commit")
    if value.get("dirty") is not False:
        raise InvalidEvidence("source checkout was dirty; qualification requires a committed tree")
    for key in HASH_KEYS:
        digest = value.get(key)
        if not isinstance(digest, str) or not HASH_RE.fullmatch(digest):
            raise InvalidEvidence(f"invalid source {key}")
    return value


def validate_environment(environment: dict) -> dict:
    if environment.get("schema") != SCHEMA:
        raise InvalidEvidence("external environment schema is not 1")
    run_id = environment.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise InvalidEvidence("missing run_id")
    timestamp(environment, "started_at")
    network = environment.get("network")
    workload = environment.get("workload")
    if network not in ("udp", "tcp"):
        raise InvalidEvidence("invalid network")
    if workload not in ("64", "256", "1400", "mixed"):
        raise InvalidEvidence("invalid workload")
    sessions = count(environment, "sessions", 1000)
    seconds = count(environment, "window_seconds", 3600)
    windows = count(environment, "windows", 2000)
    warmup = count(environment, "warmup_seconds", 600)
    rekey = count(environment, "rekey_seconds", 3600)
    batch = count(environment, "batch", 8)
    pause = count(environment, "pause_us", 1_000_000)
    if min(sessions, seconds, windows) < 1 or windows * seconds > 72 * 3600:
        raise InvalidEvidence("invalid external load settings")
    source(environment.get("source"))
    return {
        "run_id": run_id,
        "network": network,
        "workload": workload,
        "sessions": sessions,
        "window_seconds": seconds,
        "windows": windows,
        "warmup_seconds": warmup,
        "rekey_seconds": rekey,
        "batch": batch,
        "pause_us": pause,
        "source": environment["source"],
    }


def validate_manifest(path: Path, environment: dict, first_start: dt.datetime, last_finish: dt.datetime) -> dict:
    manifest = read_object(path, "run manifest")
    if manifest.get("schema") != SCHEMA:
        raise InvalidEvidence("run manifest schema is not 1")
    if manifest.get("run_id") != environment["run_id"]:
        raise InvalidEvidence("run manifest run_id does not match environment")
    exit_status = manifest.get("test_exit")
    if type(exit_status) is not int or exit_status < 0:
        raise InvalidEvidence("invalid test exit status")
    if exit_status != 0:
        raise InvalidEvidence(f"test exited with status {exit_status}")
    started = timestamp(manifest, "started_at")
    finished = timestamp(manifest, "finished_at")
    if finished < started or started > first_start or finished < last_finish:
        raise InvalidEvidence("run manifest timestamps do not cover the measurement")
    manifest_source = source(manifest.get("source"))
    expected_source = environment["source"]
    for key in ("commit", "dirty", *HASH_KEYS):
        if manifest_source.get(key) != expected_source.get(key):
            raise InvalidEvidence("run manifest source does not match environment")
    return manifest


def validate_cleanup(path: Path) -> dict:
    cleanup = read_object(path, "cleanup record")
    if set(cleanup) != {"initial", "after_cleanup"}:
        raise InvalidEvidence("cleanup record requires initial and after_cleanup")
    for label in ("initial", "after_cleanup"):
        row = cleanup[label]
        if not isinstance(row, dict):
            raise InvalidEvidence(f"invalid {label} cleanup record")
        for key in ("heap_bytes", "stack_bytes", "rss_bytes", "fds", "goroutines"):
            count(row, key)
        if count(row, "fds") < 1:
            raise InvalidEvidence(f"invalid {label} descriptor count")
    return cleanup


def validate_rows(rows: list[dict], settings: dict) -> tuple[list[dict], dict]:
    if len(rows) != settings["windows"]:
        raise InvalidEvidence("complete ordered window set is required")
    aggregate = {"sent": 0, "received": 0, "payload_bytes": 0}
    previous_finish = None
    for index, row in enumerate(rows, 1):
        if count(row, "window", 2000) != index:
            raise InvalidEvidence("non-consecutive window set")
        if row.get("run_id") != settings["run_id"]:
            raise InvalidEvidence("window run_id does not match environment")
        if (row.get("network"), row.get("workload")) != (settings["network"], settings["workload"]):
            raise InvalidEvidence("window network or workload differs from environment")
        for key, expected in (
            ("sessions", settings["sessions"]),
            ("window_packets", settings["batch"]),
            ("configured_seconds", settings["window_seconds"]),
            ("warmup_seconds", settings["warmup_seconds"]),
            ("expected_windows", settings["windows"]),
            ("pause_us", settings["pause_us"]),
            ("rekey_seconds", settings["rekey_seconds"]),
        ):
            if count(row, key, 1_000_000) != expected:
                raise InvalidEvidence(f"window {key} differs from environment")
        if count(row, "restart_every", 720) != 0:
            raise InvalidEvidence("external qualification does not permit peer restart windows")
        if row.get("managed", False) is not False:
            raise InvalidEvidence("external qualification requires unmanaged clients")
        started = timestamp(row, "started_at")
        finished = timestamp(row, "finished_at")
        if finished <= started or (previous_finish is not None and started < previous_finish):
            raise InvalidEvidence("overlapping or non-increasing window timestamps")
        previous_finish = finished
        seconds = number(row, "seconds")
        if seconds < settings["window_seconds"] * 0.99:
            raise InvalidEvidence("measurement window is shorter than configured")
        sent = count(row, "sent")
        received = count(row, "received")
        payload = count(row, "payload_bytes")
        p50 = count(row, "p50_ns")
        p95 = count(row, "p95_ns")
        p99 = count(row, "p99_ns")
        if sent < 1 or received < 1 or received > sent or payload < 1:
            raise InvalidEvidence("invalid sent, received or payload accounting")
        if not 0 < p50 <= p95 <= p99:
            raise InvalidEvidence("invalid latency percentiles")
        if count(row, "failed_tunnels", 1000) != 0 or count(row, "silent_tunnels", 1000) != 0:
            raise InvalidEvidence("failed or silent tunnels invalidate the run")
        minimum = count(row, "min_tunnel_echoes")
        maximum = count(row, "max_tunnel_echoes")
        if minimum < 1 or maximum < minimum:
            raise InvalidEvidence("invalid per-tunnel echo accounting")
        for key in ("heap_bytes", "stack_bytes", "rss_bytes", "driver_allocations", "driver_allocated_bytes",
                    "gc_cycles", "gc_pause_ns", "kernel_udp_input_errors",
                    "kernel_udp_receive_buffer_errors", "kernel_udp_send_buffer_errors"):
            count(row, key)
        if count(row, "rss_bytes") < 1 or count(row, "fds") < 1 or count(row, "goroutines") < 1:
            raise InvalidEvidence("missing resource measurements")
        number(row, "driver_cpu_seconds")
        if number(row, "driver_cpu_seconds") <= 0:
            raise InvalidEvidence("missing driver CPU measurement")
        if "late_responses" in row and count(row, "late_responses") > received:
            raise InvalidEvidence("late response count exceeds received replies")
        if "unmatched_after_drain" in row and count(row, "unmatched_after_drain") > sent:
            raise InvalidEvidence("drain loss count exceeds sent packets")
        sizes = row.get("received_by_size")
        if not isinstance(sizes, list) or len(sizes) != 3 or any(type(value) is not int or value < 0 for value in sizes):
            raise InvalidEvidence("missing per-size reply accounting")
        if sum(sizes) != received:
            raise InvalidEvidence("per-size replies do not sum to received")
        if check_payload is not None:
            try:
                check_payload(row, received, payload)
            except (KeyError, TypeError, ValueError) as error:
                raise InvalidEvidence("payload accounting does not match the workload") from error
        aggregate["sent"] += sent
        aggregate["received"] += received
        aggregate["payload_bytes"] += payload
    return rows, aggregate


def validate_echo(stats: object, run_id: str) -> dict:
    if not isinstance(stats, dict):
        raise InvalidEvidence("missing echo status evidence")
    if stats.get("schema") != SCHEMA or stats.get("run_id") != run_id:
        raise InvalidEvidence("echo status schema or run_id is invalid")
    if not isinstance(stats.get("bind"), str) or not stats["bind"]:
        raise InvalidEvidence("echo status is missing its bind address")
    if count(stats, "pid") < 1 or count(stats, "rcvbuf") < 1 or count(stats, "sndbuf") < 1:
        raise InvalidEvidence("echo status is missing socket identity")
    timestamp(stats, "started_at")
    timestamp(stats, "updated_at")
    if stats.get("fatal"):
        raise InvalidEvidence(f"echo failed: {stats['fatal']}")
    for key in ECHO_COUNTERS:
        count(stats, key)
    send_errors = stats.get("send_errors")
    recv_errors = stats.get("recv_errors")
    if not isinstance(send_errors, dict) or not isinstance(recv_errors, dict):
        raise InvalidEvidence("echo status is missing errno counters")
    for label, values, total in (
        ("send", send_errors, count(stats, "send_errors_total")),
        ("receive", recv_errors, count(stats, "recv_errors_total")),
    ):
        if any(not isinstance(key, str) or type(value) is not int or value < 0 for key, value in values.items()):
            raise InvalidEvidence(f"invalid echo {label} errno counters")
        if sum(values.values()) != total:
            raise InvalidEvidence(f"echo {label} errno counters do not match their total")
    received = count(stats, "received")
    rejected = count(stats, "rejected")
    sent = count(stats, "sent")
    failed = count(stats, "send_errors_total")
    if received < rejected or received - rejected != sent + failed:
        raise InvalidEvidence("echo receive and send counters do not balance")
    return stats


def monotonic(previous: dict, current: dict, keys: tuple[str, ...], label: str) -> None:
    for key in keys:
        before = count(previous, key)
        after = count(current, key)
        if after < before:
            raise InvalidEvidence(f"{label} {key} counter decreased")


def validate_monitor(path: Path, rows: list[dict], environment: dict) -> dict:
    samples = read_jsonl(path, "peer monitor evidence")
    run_id = environment["run_id"]
    times: list[dt.datetime] = []
    previous = None
    interval = None
    for index, sample in enumerate(samples, 1):
        if sample.get("schema") != SCHEMA or sample.get("run_id") != run_id:
            raise InvalidEvidence("peer monitor schema or run_id is invalid")
        if count(sample, "sample") != index:
            raise InvalidEvidence("peer monitor samples are not consecutive")
        sampled_at = timestamp(sample, "utc")
        if times and sampled_at <= times[-1]:
            raise InvalidEvidence("peer monitor timestamps are not strictly increasing")
        if previous is not None and count(sample, "elapsed_ns") < count(previous, "elapsed_ns"):
            raise InvalidEvidence("peer monitor elapsed time decreased")
        current_interval = number(sample, "interval_seconds")
        if current_interval <= 0:
            raise InvalidEvidence("peer monitor interval is invalid")
        if interval is None:
            interval = current_interval
        elif current_interval != interval:
            raise InvalidEvidence("peer monitor interval changed within the run")
        if sample.get("errors"):
            errors = sample["errors"]
            raise InvalidEvidence(f"peer monitor is missing evidence: {errors[0] if isinstance(errors, list) and errors else 'unknown'}")
        if sample.get("discontinuities"):
            items = sample["discontinuities"]
            raise InvalidEvidence(f"peer socket or TUN discontinuity: {items[0] if isinstance(items, list) and items else 'unknown'}")
        sockets = sample.get("sockets")
        if not isinstance(sockets, dict):
            raise InvalidEvidence("peer monitor is missing socket evidence")
        for name in ("openvpn", "echo"):
            socket = sockets.get(name)
            if not isinstance(socket, dict):
                raise InvalidEvidence(f"peer monitor is missing the {name} socket")
            if not isinstance(socket.get("local"), str) or not socket["local"]:
                raise InvalidEvidence(f"peer monitor {name} socket has no local address")
            for key in SOCKET_KEYS:
                count(socket, key)
            if count(socket, "pid") < 1 or count(socket, "pid_start_ticks") < 1 or count(socket, "inode") < 1:
                raise InvalidEvidence(f"peer monitor {name} socket identity is incomplete")
            if count(socket, "epoch") != 0 or count(socket, "rb") < 1:
                raise InvalidEvidence(f"peer monitor {name} socket was replaced")
        udp = sample.get("udp")
        if not isinstance(udp, dict):
            raise InvalidEvidence("peer monitor is missing UDP counters")
        for key in UDP_KEYS:
            count(udp, key)
        cpus = sample.get("cpu")
        if not isinstance(cpus, dict) or not cpus:
            raise InvalidEvidence("peer monitor is missing per-core CPU counters")
        for values in cpus.values():
            if not isinstance(values, dict):
                raise InvalidEvidence("peer monitor CPU counters are malformed")
            for key in ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"):
                count(values, key)
        pressure = sample.get("pressure_cpu")
        if not isinstance(pressure, dict):
            raise InvalidEvidence("peer monitor is missing CPU pressure evidence")
        for name in ("some", "full"):
            values = pressure.get(name)
            if not isinstance(values, dict):
                raise InvalidEvidence("peer monitor CPU pressure is malformed")
            for key in ("avg10", "avg60", "avg300", "total"):
                if key not in values:
                    raise InvalidEvidence("peer monitor CPU pressure is incomplete")
        softnet = sample.get("softnet")
        if not isinstance(softnet, list) or not softnet:
            raise InvalidEvidence("peer monitor is missing softnet counters")
        for values in softnet:
            if not isinstance(values, dict):
                raise InvalidEvidence("peer monitor softnet counters are malformed")
            for key in ("processed", "dropped", "time_squeeze"):
                count(values, key)
        interfaces = sample.get("interfaces")
        if not isinstance(interfaces, dict):
            raise InvalidEvidence("peer monitor is missing interface counters")
        tun = sample.get("tun")
        nic = sample.get("nic")
        if not isinstance(tun, str) or not isinstance(nic, str) or tun not in interfaces or nic not in interfaces:
            raise InvalidEvidence("peer monitor is missing the TUN or NIC interface")
        tun_ifindex = count(sample, "tun_ifindex")
        if tun_ifindex < 1 or count(interfaces[tun], "ifindex") != tun_ifindex:
            raise InvalidEvidence("peer monitor TUN identity is invalid")
        for name in (tun, nic):
            if count(interfaces[name], "ifindex") < 1:
                raise InvalidEvidence("peer monitor interface identity is invalid")
            for key in INTERFACE_KEYS:
                count(interfaces[name], key)
        processes = sample.get("process")
        if not isinstance(processes, dict):
            raise InvalidEvidence("peer monitor is missing process counters")
        for name in ("openvpn", "echo"):
            values = processes.get(name)
            if not isinstance(values, dict):
                raise InvalidEvidence(f"peer monitor is missing the {name} process")
            for key in PROCESS_KEYS:
                count(values, key)
            if count(values, "pid") < 1 or count(values, "start_ticks") < 1:
                raise InvalidEvidence(f"peer monitor {name} process identity is incomplete")
            socket = sockets[name]
            if (values["pid"], values["start_ticks"]) != (socket["pid"], socket["pid_start_ticks"]):
                raise InvalidEvidence(f"peer monitor {name} process and socket identity differ")
        echo = validate_echo(sample.get("echo_stats"), run_id)
        if echo["pid"] != processes["echo"]["pid"]:
            raise InvalidEvidence("echo status and process identity differ")
        updated = timestamp(echo, "updated_at")
        if sampled_at - updated > dt.timedelta(seconds=max(5.0, interval * 3)):
            raise InvalidEvidence("echo status is stale")
        if previous is not None:
            monotonic(previous["udp"], udp, UDP_KEYS, "UDP")
            if set(cpus) != set(previous["cpu"]):
                raise InvalidEvidence("peer monitor CPU set changed")
            for cpu_name, values in cpus.items():
                monotonic(previous["cpu"][cpu_name], values, tuple(values), f"{cpu_name}")
            for before, after in zip(previous["softnet"], softnet, strict=False):
                monotonic(before, after, ("processed", "dropped", "time_squeeze"), "softnet")
            if len(previous["softnet"]) != len(softnet):
                raise InvalidEvidence("peer monitor softnet CPU set changed")
            for name in (tun, nic):
                if name not in previous["interfaces"]:
                    raise InvalidEvidence("peer monitor interface set changed")
                monotonic(previous["interfaces"][name], interfaces[name], INTERFACE_KEYS, name)
            for name in ("openvpn", "echo"):
                before = previous["process"][name]
                after = processes[name]
                if (before.get("pid"), before.get("start_ticks")) != (after.get("pid"), after.get("start_ticks")):
                    raise InvalidEvidence(f"peer {name} process restarted")
                monotonic(before, after, ("cpu_ticks",), f"{name} process")
                previous_socket = previous["sockets"][name]
                current_socket = sockets[name]
                identity = ("pid", "pid_start_ticks", "inode", "local")
                if tuple(previous_socket.get(key) for key in identity) != tuple(current_socket.get(key) for key in identity):
                    raise InvalidEvidence(f"{name} socket identity changed within the run")
                monotonic(previous_socket, current_socket, ("d",), f"{name} socket")
                if previous_socket.get("rb") != current_socket.get("rb"):
                    raise InvalidEvidence(f"{name} socket buffer changed within the run")
            if previous.get("tun_ifindex") != sample.get("tun_ifindex") or previous.get("tun") != tun:
                raise InvalidEvidence("peer TUN identity changed within the run")
            monotonic(previous["echo_stats"], echo, ECHO_COUNTERS, "echo")
        previous = sample
        times.append(sampled_at)

    if interval is None or times[0] > timestamp(rows[0], "started_at"):
        raise InvalidEvidence("peer monitor did not start before the first window")
    if times[-1] < timestamp(rows[-1], "finished_at"):
        raise InvalidEvidence("peer monitor did not cover the last window")
    max_gap = max(5.0, interval * 3)
    for before, after in zip(times, times[1:], strict=False):
        if (after - before).total_seconds() > max_gap:
            raise InvalidEvidence("peer monitor has a missing sample gap")

    peer_windows = []
    for row in rows:
        started = timestamp(row, "started_at")
        finished = timestamp(row, "finished_at")
        baseline = bisect.bisect_right(times, started) - 1
        end = bisect.bisect_left(times, finished)
        if baseline < 0 or end >= len(times) or end <= baseline:
            raise InvalidEvidence("peer monitor does not cover a measurement window")
        before = samples[baseline]
        after = samples[end]
        peer_windows.append({
            "window": row["window"],
            "baseline_utc": before["utc"],
            "end_utc": after["utc"],
            "socket_drops": {
                name: count(after["sockets"][name], "d") - count(before["sockets"][name], "d")
                for name in ("openvpn", "echo")
            },
            "udp": {
                key: count(after["udp"], key) - count(before["udp"], key)
                for key in ("InErrors", "RcvbufErrors", "SndbufErrors")
            },
            "softnet": {
                key: sum(count(item, key) for item in after["softnet"]) -
                     sum(count(item, key) for item in before["softnet"])
                for key in ("dropped", "time_squeeze")
            },
            "cpu_steal": sum(count(item, "steal") for item in after["cpu"].values()) -
                         sum(count(item, "steal") for item in before["cpu"].values()),
            "interfaces": {
                name: {
                    key: count(after["interfaces"][name], key) - count(before["interfaces"][name], key)
                    for key in ("rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped")
                }
                for name in (after["tun"], after["nic"])
            },
            "echo": {
                key: count(after["echo_stats"], key) - count(before["echo_stats"], key)
                for key in ("received", "sent", "send_errors_total", "recv_errors_total")
            },
        })
    return {
        "samples": len(samples),
        "interval_seconds": interval,
        "started_at": samples[0]["utc"],
        "finished_at": samples[-1]["utc"],
        "windows": peer_windows,
    }


def evaluate(directory: Path, max_loss_ppm: int, monitor_path: Path | None) -> tuple[dict, int]:
    environment_path = directory / "environment.json"
    rows_path = directory / "metrics.jsonl"
    cleanup_path = directory / "metrics.jsonl.cleanup.json"
    manifest_path = directory / "run.json"
    monitor_path = monitor_path or directory / "peer-monitor.jsonl"

    environment = read_object(environment_path, "environment")
    settings = validate_environment(environment)
    rows = read_jsonl(rows_path, "load samples")
    rows, aggregate = validate_rows(rows, settings)
    manifest = validate_manifest(manifest_path, settings, timestamp(rows[0], "started_at"),
                                 timestamp(rows[-1], "finished_at"))
    cleanup = validate_cleanup(cleanup_path)
    peer = validate_monitor(monitor_path, rows, settings)

    unmatched = aggregate["sent"] - aggregate["received"]
    loss_ppm = unmatched * 1_000_000 / aggregate["sent"]
    result = {
        "schema": SCHEMA,
        "status": "PASS_SHORT" if unmatched * 1_000_000 <= max_loss_ppm * aggregate["sent"] else "FAIL",
        "max_loss_ppm": max_loss_ppm,
        "aggregate": {
            **aggregate,
            "windows": settings["windows"],
            "sessions": settings["sessions"],
            "unmatched": unmatched,
            "loss_ppm": loss_ppm,
        },
        "settings": {key: value for key, value in settings.items() if key != "source"},
        "source": settings["source"],
        "manifest": {
            "started_at": manifest["started_at"],
            "finished_at": manifest["finished_at"],
            "test_exit": manifest["test_exit"],
        },
        "cleanup": cleanup,
        "peer": peer,
        "notes": [
            "PASS_SHORT is scoped to this evidence set and is not a capacity, long-duration or release qualification.",
        ],
    }
    if result["status"] == "FAIL":
        result["reason"] = f"aggregate loss {loss_ppm:.3f} ppm exceeds {max_loss_ppm} ppm"
        return result, 1
    return result, 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run_directory", type=Path)
    parser.add_argument("--max-loss-ppm", type=int, default=DEFAULT_MAX_LOSS_PPM)
    parser.add_argument("--peer-monitor", type=Path)
    parser.add_argument("--write-result", type=Path)
    args = parser.parse_args()
    if not 0 <= args.max_loss_ppm <= 1_000_000:
        parser.error("loss budget must be between 0 and 1000000 ppm")
    try:
        result, code = evaluate(args.run_directory, args.max_loss_ppm, args.peer_monitor)
    except InvalidEvidence as error:
        result, code = {"schema": SCHEMA, "status": "INVALID", "reason": str(error)}, 2
    except (KeyError, OSError, OverflowError, TypeError, ValueError) as error:
        result, code = {"schema": SCHEMA, "status": "INVALID", "reason": f"unreadable evidence: {error}"}, 2
    text = json.dumps(result, indent=2, sort_keys=True)
    print(text)
    if args.write_result:
        write_json(args.write_result, result)
    return code


if __name__ == "__main__":
    sys.exit(main())
