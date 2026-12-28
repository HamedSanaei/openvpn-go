#!/usr/bin/env python3
"""Validate an external two-host load run before calling it a pass.

The gate accepts a run directory produced by tests/interop/external-load.sh and
requires either the Community peer monitor or explicit Go server telemetry.
The Go server mode reconciles all traffic, including a separate warmup.
"""

from __future__ import annotations

import argparse
import bisect
import datetime as dt
import ipaddress
import json
import math
import os
import re
import tempfile
from pathlib import Path
import sys

from check_native_load import check_drop_counters, check_payload, check_stage_counters


SCHEMA = 1
DEFAULT_MAX_LOSS_PPM = 10_000
MAX_LOSS_PPM = 10_000
CLOCK_TOLERANCE_SECONDS = 1.0
MONOTONIC_TOLERANCE_SECONDS = 1.0
MAX_MONITOR_INTERVAL_SECONDS = 5.0
HASH_KEYS = ("native_load_test_sha256", "external_load_test_sha256", "profile_sha256")
UDP_KEYS = ("InDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts")
INTERFACE_KEYS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes", "rx_errors", "tx_errors",
                  "rx_dropped", "tx_dropped")
SOCKET_KEYS = ("pid", "pid_start_ticks", "inode", "rb", "r", "d", "epoch")
CPU_MONOTONIC_KEYS = ("user", "nice", "system", "irq", "softirq", "steal")
ECHO_COUNTERS = ("received", "rejected", "sent", "send_errors_total", "recv_errors_total")
PROCESS_KEYS = ("pid", "start_ticks", "cpu_ticks", "rss_bytes")
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
HASH_RE = re.compile(r"[0-9a-f]{64}")


class InvalidEvidence(Exception):
    pass


def write_json(path: Path, value: object) -> None:
    descriptor, temporary = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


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


def endpoint(value: object) -> str:
    if not isinstance(value, str):
        raise InvalidEvidence("missing lab echo endpoint")
    try:
        address, port = value.rsplit(":", 1)
        parsed = ipaddress.ip_address(address)
        port_number = int(port)
    except (ValueError, TypeError) as error:
        raise InvalidEvidence("invalid lab echo endpoint") from error
    if parsed.version != 4 or not 0 < port_number <= 65535:
        raise InvalidEvidence("lab echo endpoint must be IPv4 with a valid port")
    return f"{parsed}:{port_number}"


def validate_environment(environment: dict) -> dict:
    if environment.get("schema") != SCHEMA:
        raise InvalidEvidence("external environment schema is not 1")
    run_id = environment.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        raise InvalidEvidence("missing run_id")
    timestamp(environment, "started_at")
    network = environment.get("network")
    workload = environment.get("workload")
    if network != "udp":
        raise InvalidEvidence("external peer evidence currently qualifies UDP only")
    if workload not in ("64", "256", "1400", "mixed"):
        raise InvalidEvidence("invalid workload")
    sessions = count(environment, "sessions", 1000)
    seconds = count(environment, "window_seconds", 3600)
    windows = count(environment, "windows", 2000)
    warmup = count(environment, "warmup_seconds", 600)
    rekey = count(environment, "rekey_seconds", 3600)
    batch = count(environment, "batch", 8)
    pause = count(environment, "pause_us", 1_000_000)
    if "drop_schema" not in environment:
        drop_schema = None
    else:
        drop_schema = environment["drop_schema"]
        if type(drop_schema) is not int or drop_schema not in (0, 1):
            raise InvalidEvidence("invalid external drop_schema")
    if "stage_schema" not in environment:
        stage_schema = None
    else:
        stage_schema = environment["stage_schema"]
        if type(stage_schema) is not int or stage_schema != 1:
            raise InvalidEvidence("invalid external stage_schema")
    if min(sessions, seconds, windows) < 1 or windows * seconds > 72 * 3600:
        raise InvalidEvidence("invalid external load settings")
    source(environment.get("source"))
    return {
        "run_id": run_id,
        "drop_schema": drop_schema,
        "stage_schema": stage_schema,
        "network": network,
        "echo_addr": endpoint(environment.get("echo_addr")),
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
    if exit_status == 124:
        raise InvalidEvidence("test exceeded the finite outer wall-clock limit")
    if exit_status != 0:
        raise InvalidEvidence(f"test exited with status {exit_status}")
    if manifest.get("wall_seconds") is not None:
        number(manifest, "wall_seconds")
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


def possible_bounds(low: int, high: int, total: int, sessions: int) -> bool:
    # At least one peer must attain each reported extreme.
    return low <= high and low * (sessions - 1) + high <= total <= high * (sessions - 1) + low


def validate_rows(rows: list[dict], settings: dict, *, warmup: bool = False) -> tuple[list[dict], dict]:
    duration = settings["warmup_seconds" if warmup else "window_seconds"]
    if len(rows) != (1 if warmup else settings["windows"]):
        raise InvalidEvidence("complete ordered window set is required")
    aggregate = {
        "sent": 0, "received": 0, "payload_bytes": 0, "queue_drops": 0,
        "queue_high_water": 0, "kernel_udp_input_errors": 0,
        "kernel_udp_receive_buffer_errors": 0, "kernel_udp_send_buffer_errors": 0,
    }
    previous_finish = None
    previous_client = {}
    client_resets = set()
    for index, row in enumerate(rows, 0 if warmup else 1):
        if count(row, "window", 2000) != index:
            raise InvalidEvidence("non-consecutive window set")
        if row.get("run_id") != settings["run_id"]:
            raise InvalidEvidence("window run_id does not match environment")
        if (row.get("network"), row.get("workload")) != (settings["network"], settings["workload"]):
            raise InvalidEvidence("window network or workload differs from environment")
        for key, expected in (
            ("sessions", settings["sessions"]),
            ("window_packets", settings["batch"]),
            ("configured_seconds", duration),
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
        utc_seconds = (finished - started).total_seconds()
        duration_tolerance = max(0.05, min(1.0, duration * 0.01))
        if utc_seconds < duration * 0.99 or seconds < duration * 0.99:
            raise InvalidEvidence("measurement window is shorter than configured")
        if abs(utc_seconds - seconds) > duration_tolerance:
            raise InvalidEvidence("reported window duration does not match UTC elapsed time")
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
        if "cap_hits" in row and count(row, "cap_hits", settings["sessions"]) != 0:
            raise InvalidEvidence("load harness pending safety ceiling reached")
        if count(row, "failed_tunnels", 1000) != 0 or count(row, "silent_tunnels", 1000) != 0:
            raise InvalidEvidence("failed or silent tunnels invalidate the run")
        minimum = count(row, "min_tunnel_echoes")
        maximum = count(row, "max_tunnel_echoes")
        if minimum < 1 or not possible_bounds(minimum, maximum, received, settings["sessions"]):
            raise InvalidEvidence("invalid per-tunnel echo accounting")
        for key in ("heap_bytes", "stack_bytes", "rss_bytes", "driver_allocations", "driver_allocated_bytes",
                    "gc_cycles", "gc_pause_ns", "queue_drops", "queue_high_water", "kernel_udp_input_errors",
                    "kernel_udp_receive_buffer_errors", "kernel_udp_send_buffer_errors"):
            count(row, key)
        if count(row, "rss_bytes") < 1 or count(row, "fds") < 1 or count(row, "goroutines") < 1:
            raise InvalidEvidence("missing resource measurements")
        number(row, "driver_cpu_seconds")
        if number(row, "driver_cpu_seconds") <= 0:
            raise InvalidEvidence("missing driver CPU measurement")
        late = count(row, "late_responses")
        drained = count(row, "unmatched_after_drain")
        if late > received:
            raise InvalidEvidence("late response count exceeds received replies")
        if sent != received + drained:
            raise InvalidEvidence("sent does not equal received plus unmatched-after-drain")
        if drained > sent:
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
        try:
            check_drop_counters(row, settings["drop_schema"])
            check_stage_counters(row, settings["stage_schema"])
        except (KeyError, TypeError, ValueError) as error:
            raise InvalidEvidence(f"drop or stage accounting is invalid: {error}") from error
        aggregate["sent"] += sent
        aggregate["received"] += received
        aggregate["payload_bytes"] += payload
        aggregate["queue_drops"] = max(aggregate["queue_drops"], count(row, "queue_drops"))
        aggregate["queue_high_water"] = max(aggregate["queue_high_water"], count(row, "queue_high_water"))
        for key in ("kernel_udp_input_errors", "kernel_udp_receive_buffer_errors", "kernel_udp_send_buffer_errors"):
            value = count(row, key)
            if key in previous_client and value < previous_client[key]:
                client_resets.add(key)
            previous_client[key] = value
    for key in ("kernel_udp_input_errors", "kernel_udp_receive_buffer_errors", "kernel_udp_send_buffer_errors"):
        first, last = count(rows[0], key), count(rows[-1], key)
        aggregate[key] = last - first if key not in client_resets else None
    aggregate["client_counter_scope"] = "first-to-last observed; no pre-run baseline"
    aggregate["stage_evidence"] = {
        "schema": settings["stage_schema"],
        "coverage": "fields-present" if settings["stage_schema"] == 1 else "legacy-unavailable",
        "attribution": "diagnostic-unreconciled" if settings["stage_schema"] == 1 else "unavailable",
    }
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


def note_optional(notes: list[str], text: str) -> None:
    if text not in notes:
        notes.append(text)


def optional_int(row: object, key: str) -> int | None:
    if not isinstance(row, dict):
        return None
    value = row.get(key)
    return value if type(value) is int and value >= 0 else None


def optional_softnet_delta(samples: list[dict], baseline: int, end: int, notes: list[str]) -> dict | None:
    first = previous = None
    keys = ("dropped", "time_squeeze")
    for sample in samples[baseline:end + 1]:
        rows = sample.get("softnet")
        if not isinstance(rows, list) or not rows:
            note_optional(notes, "softnet evidence is incomplete")
            return None
        current = {}
        for item in rows:
            cpu_id = item.get("cpu") if isinstance(item, dict) else None
            values = {key: optional_int(item, key) for key in keys}
            if type(cpu_id) is not int or any(value is None for value in values.values()):
                note_optional(notes, "softnet evidence is incomplete")
                return None
            current[cpu_id] = values
        if not current or (previous is not None and set(current) != set(previous)):
            note_optional(notes, "softnet CPU identities changed; softnet deltas are unavailable")
            return None
        if previous is not None and any(
                current[cpu_id][key] < previous[cpu_id][key] for cpu_id in current for key in keys):
            note_optional(notes, "softnet counters reset; softnet deltas are unavailable")
            return None
        if first is None:
            first = current
        previous = current
    return {key: sum(previous[cpu_id][key] - first[cpu_id][key] for cpu_id in previous) for key in keys}


def optional_cpu_steal_delta(samples: list[dict], baseline: int, end: int, notes: list[str]) -> int | None:
    first = previous = None
    for sample in samples[baseline:end + 1]:
        cpus = sample.get("cpu")
        if not isinstance(cpus, dict) or not cpus:
            note_optional(notes, "CPU/steal evidence is incomplete")
            return None
        current = {}
        for cpu_id, values in cpus.items():
            steal = optional_int(values, "steal")
            if steal is None:
                note_optional(notes, "CPU/steal evidence is incomplete")
                return None
            current[cpu_id] = steal
        if previous is not None and set(current) != set(previous):
            note_optional(notes, "CPU identities changed; CPU/steal deltas are unavailable")
            return None
        if previous is not None and any(current[cpu_id] < previous[cpu_id] for cpu_id in current):
            note_optional(notes, "CPU counters reset; CPU/steal deltas are unavailable")
            return None
        if first is None:
            first = current
        previous = current
    return sum(previous[cpu_id] - first[cpu_id] for cpu_id in previous)


def optional_interface_delta(samples: list[dict], baseline: int, end: int, name: str,
                             notes: list[str]) -> dict | None:
    first = previous = None
    keys = ("rx_packets", "tx_packets", "rx_errors", "tx_errors", "rx_dropped", "tx_dropped")
    for sample in samples[baseline:end + 1]:
        interfaces = sample.get("interfaces")
        if not isinstance(interfaces, dict) or name not in interfaces:
            note_optional(notes, f"{name} evidence is incomplete")
            return None
        interface = interfaces[name]
        current = {"ifindex": optional_int(interface, "ifindex")}
        for key in keys:
            current[key] = optional_int(interface, key)
        if current["ifindex"] is None or any(current[key] is None for key in keys):
            note_optional(notes, f"{name} counters are incomplete")
            return None
        if previous is not None:
            if current["ifindex"] != previous["ifindex"] or any(current[key] < previous[key] for key in keys):
                note_optional(notes, f"{name} identity or counters reset; interface deltas are unavailable")
                return None
        if first is None:
            first = current
        previous = current
    return {key: previous[key] - first[key] for key in keys}


def window_bounds(times: list[dt.datetime], finishes: list[dt.datetime],
                  start: dt.datetime, finish: dt.datetime) -> tuple[int, int]:
    baseline = bisect.bisect_right(finishes, start) - 1
    end = bisect.bisect_left(times, finish)
    if baseline < 0 or end >= len(times) or end <= baseline:
        raise InvalidEvidence("peer monitor does not cover a measurement window with non-straddling samples")
    return baseline, end


def echo_status_bounds(samples: list[dict], times: list[dt.datetime], finishes: list[dt.datetime],
                       first_start: dt.datetime, last_finish: dt.datetime) -> tuple[int, int]:
    margin = dt.timedelta(seconds=CLOCK_TOLERANCE_SECONDS)
    baseline = -1
    for index in range(bisect.bisect_right(finishes, first_start - margin) - 1, -1, -1):
        updated = timestamp(samples[index].get("echo_stats"), "updated_at")
        if updated <= first_start - margin:
            baseline = index
            break
    if baseline < 0:
        raise InvalidEvidence("peer echo has no completed pre-measurement status")
    post = -1
    for index in range(bisect.bisect_left(times, last_finish + margin), len(samples)):
        updated = timestamp(samples[index].get("echo_stats"), "updated_at")
        if updated >= last_finish + margin:
            post = index
            break
    if post < 0 or post <= baseline:
        raise InvalidEvidence("peer echo has no fresh post-measurement status")
    return baseline, post


def validate_monitor(path: Path, rows: list[dict], environment: dict) -> dict:
    samples = read_jsonl(path, "peer monitor evidence")
    run_id = environment["run_id"]
    times: list[dt.datetime] = []
    finishes: list[dt.datetime] = []
    optional_notes: list[str] = []
    previous = None
    interval = None
    for index, sample in enumerate(samples, 1):
        if sample.get("schema") != SCHEMA or sample.get("run_id") != run_id:
            raise InvalidEvidence("peer monitor schema or run_id is invalid")
        monitor_namespace = sample.get("namespace")
        if not isinstance(monitor_namespace, str) or not monitor_namespace.startswith("net:["):
            raise InvalidEvidence("peer monitor is missing its network namespace")
        if count(sample, "sample") != index:
            raise InvalidEvidence("peer monitor samples are not consecutive")
        sampled_at = timestamp(sample, "utc")
        sampled_finished = timestamp(sample, "finished_at")
        if sampled_finished < sampled_at:
            raise InvalidEvidence("peer monitor collection boundaries are reversed")
        if times and sampled_at <= times[-1]:
            raise InvalidEvidence("peer monitor timestamps are not strictly increasing")
        if finishes and sampled_finished <= finishes[-1]:
            raise InvalidEvidence("peer monitor collection finish times are not increasing")
        elapsed_ns = count(sample, "elapsed_ns")
        if previous is not None:
            previous_elapsed = count(previous, "elapsed_ns")
            if elapsed_ns <= previous_elapsed:
                raise InvalidEvidence("peer monitor elapsed time is not strictly increasing")
            utc_delta = (sampled_at - timestamp(previous, "utc")).total_seconds()
            monotonic_delta = (elapsed_ns - previous_elapsed) / 1_000_000_000
            if abs(utc_delta - monotonic_delta) > MONOTONIC_TOLERANCE_SECONDS:
                raise InvalidEvidence("peer monitor UTC and monotonic elapsed times disagree")
        current_interval = number(sample, "interval_seconds")
        if not 0 < current_interval <= MAX_MONITOR_INTERVAL_SECONDS:
            raise InvalidEvidence("peer monitor interval is outside the supported short range")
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
            if not isinstance(socket.get("namespace"), str) or not socket["namespace"].startswith("net:["):
                raise InvalidEvidence(f"peer monitor {name} socket has no network namespace")
            if socket["namespace"] != monitor_namespace:
                raise InvalidEvidence(f"peer monitor {name} socket is outside the monitor namespace")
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
        if cpus is not None:
            if not isinstance(cpus, dict) or not cpus:
                raise InvalidEvidence("peer monitor CPU counters are malformed")
            for values in cpus.values():
                if not isinstance(values, dict):
                    raise InvalidEvidence("peer monitor CPU counters are malformed")
                for key in ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal"):
                    count(values, key)
        pressure = sample.get("pressure_cpu")
        if pressure is not None:
            if not isinstance(pressure, dict):
                raise InvalidEvidence("peer monitor CPU pressure is malformed")
            for name in ("some", "full"):
                values = pressure.get(name)
                if not isinstance(values, dict):
                    raise InvalidEvidence("peer monitor CPU pressure is malformed")
                for key in ("avg10", "avg60", "avg300"):
                    number(values, key)
                count(values, "total")
        softnet = sample.get("softnet")
        if softnet is not None:
            if not isinstance(softnet, list) or not softnet:
                raise InvalidEvidence("peer monitor softnet counters are malformed")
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
        if not isinstance(tun, str) or tun not in interfaces:
            raise InvalidEvidence("peer monitor is missing the TUN interface")
        if nic is not None and (not isinstance(nic, str) or nic not in interfaces):
            raise InvalidEvidence("peer monitor NIC evidence is malformed")
        tun_ifindex = count(sample, "tun_ifindex")
        if tun_ifindex < 1 or count(interfaces[tun], "ifindex") != tun_ifindex:
            raise InvalidEvidence("peer monitor TUN identity is invalid")
        for name in [tun] + ([nic] if nic is not None else []):
            if count(interfaces[name], "ifindex") < 1:
                raise InvalidEvidence("peer monitor interface identity is invalid")
            for key in INTERFACE_KEYS:
                if interfaces[name].get(key) is not None:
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
            if values.get("namespace") != monitor_namespace:
                raise InvalidEvidence(f"peer monitor {name} process is outside the monitor namespace")
            socket = sockets[name]
            if (values["pid"], values["start_ticks"]) != (socket["pid"], socket["pid_start_ticks"]):
                raise InvalidEvidence(f"peer monitor {name} process and socket identity differ")
        echo = validate_echo(sample.get("echo_stats"), run_id)
        if echo["pid"] != processes["echo"]["pid"]:
            raise InvalidEvidence("echo status and process identity differ")
        echo_socket = sockets["echo"]
        if echo["bind"] != echo_socket["local"]:
            raise InvalidEvidence("echo status bind does not match the selected socket")
        if endpoint(environment.get("echo_addr")) != endpoint(echo_socket["local"]):
            raise InvalidEvidence("peer echo socket does not match the client workload endpoint")
        if echo["pid"] != echo_socket["pid"] or echo["rcvbuf"] != echo_socket["rb"]:
            raise InvalidEvidence("echo status and selected socket identity or buffer differ")
        updated = timestamp(echo, "updated_at")
        if updated > sampled_finished + dt.timedelta(seconds=1):
            raise InvalidEvidence("echo status timestamp is in the future")
        last_finish = timestamp(rows[-1], "finished_at")
        if echo.get("exited") is True and sampled_finished <= last_finish:
            raise InvalidEvidence("echo exited during the measurement")
        if previous is not None:
            monotonic(previous["udp"], udp, UDP_KEYS, "UDP")
            for name in ("openvpn", "echo"):
                before = previous["process"][name]
                after = processes[name]
                if (before.get("pid"), before.get("start_ticks")) != (after.get("pid"), after.get("start_ticks")):
                    raise InvalidEvidence(f"peer {name} process restarted")
                if count(after, "cpu_ticks") < count(before, "cpu_ticks"):
                    note_optional(optional_notes, f"{name} process CPU counter reset")
                previous_socket = previous["sockets"][name]
                current_socket = sockets[name]
                identity = ("pid", "pid_start_ticks", "inode", "local", "namespace")
                if tuple(previous_socket.get(key) for key in identity) != tuple(current_socket.get(key) for key in identity):
                    raise InvalidEvidence(f"{name} socket identity changed within the run")
                monotonic(previous_socket, current_socket, ("d",), f"{name} socket")
                if previous_socket.get("rb") != current_socket.get("rb"):
                    raise InvalidEvidence(f"{name} socket buffer changed within the run")
            if previous.get("tun_ifindex") != sample.get("tun_ifindex") or previous.get("tun") != tun:
                raise InvalidEvidence("peer TUN identity changed within the run")
            previous_interfaces = previous["interfaces"]
            if tun not in previous_interfaces or count(previous_interfaces[tun], "ifindex") != tun_ifindex:
                raise InvalidEvidence("peer TUN identity changed within the run")
            previous_tun = previous_interfaces[tun]
            if any(optional_int(interfaces[tun], key) is None or optional_int(previous_tun, key) is None
                   for key in INTERFACE_KEYS) or not all(
                    optional_int(interfaces[tun], key) >= optional_int(previous_tun, key) for key in INTERFACE_KEYS):
                note_optional(optional_notes, "TUN interface counters reset or are incomplete")
            previous_cpu = previous.get("cpu")
            if cpus is not None and previous_cpu is not None:
                if set(cpus) != set(previous_cpu):
                    note_optional(optional_notes, "CPU set changed; CPU/steal deltas are incomplete")
                elif any(count(cpus[name], key) < count(previous_cpu[name], key)
                         for name in cpus for key in CPU_MONOTONIC_KEYS):
                    note_optional(optional_notes, "CPU counters reset; CPU/steal deltas are approximate")
            elif (cpus is None) != (previous_cpu is None):
                note_optional(optional_notes, "CPU evidence appeared or disappeared")
            previous_softnet = previous.get("softnet")
            if softnet is not None and previous_softnet is not None:
                if len(softnet) != len(previous_softnet) or any(
                    count(after, key) < count(before, key)
                    for before, after in zip(previous_softnet, softnet, strict=False)
                    for key in ("processed", "dropped", "time_squeeze")
                ):
                    note_optional(optional_notes, "softnet counters wrapped or reset; softnet deltas are approximate")
            if nic is not None and nic in previous_interfaces:
                previous_nic = previous_interfaces[nic]
                if count(interfaces[nic], "ifindex") != count(previous_nic, "ifindex"):
                    note_optional(optional_notes, "NIC identity changed; NIC deltas are unavailable")
                elif any(optional_int(interfaces[nic], key) is None or optional_int(previous_nic, key) is None
                         for key in INTERFACE_KEYS) or not all(
                        optional_int(interfaces[nic], key) >= optional_int(previous_nic, key) for key in INTERFACE_KEYS):
                    note_optional(optional_notes, "NIC counters reset or are incomplete")
            monotonic(previous["echo_stats"], echo, ECHO_COUNTERS, "echo")
        previous = sample
        times.append(sampled_at)
        finishes.append(sampled_finished)

    first_start = timestamp(rows[0], "started_at")
    last_finish = timestamp(rows[-1], "finished_at")
    if interval is None or finishes[0] > first_start:
        raise InvalidEvidence("peer monitor did not start before the first window")
    if times[-1] < last_finish:
        raise InvalidEvidence("peer monitor did not cover the last window")
    max_gap = max(5.0, interval * 3)
    for before, after in zip(times, times[1:], strict=False):
        if (after - before).total_seconds() > max_gap:
            raise InvalidEvidence("peer monitor has a missing sample gap")

    corroboration_baseline, corroboration_post = echo_status_bounds(
        samples, times, finishes, first_start, last_finish)
    baseline_echo = samples[corroboration_baseline]["echo_stats"]
    post_echo = samples[corroboration_post]["echo_stats"]
    baseline_socket = samples[corroboration_baseline]["sockets"]["echo"]
    post_socket = samples[corroboration_post]["sockets"]["echo"]
    if (baseline_echo["pid"], baseline_socket["inode"], baseline_socket["namespace"]) != (
            post_echo["pid"], post_socket["inode"], post_socket["namespace"]):
        raise InvalidEvidence("peer echo process or socket identity changed across the measurement")
    peer_sent_delta = count(post_echo, "sent") - count(baseline_echo, "sent")
    required_replies = sum(count(row, "received") for row in rows)
    if peer_sent_delta < required_replies:
        raise InvalidEvidence(
            f"peer echo successful sends {peer_sent_delta} cannot corroborate {required_replies} matched replies")

    peer_windows = []
    for row in rows:
        started = timestamp(row, "started_at")
        finished = timestamp(row, "finished_at")
        baseline, end = window_bounds(times, finishes, started, finished)
        before = samples[baseline]
        after = samples[end]
        softnet = optional_softnet_delta(samples, baseline, end, optional_notes)
        cpu_steal = optional_cpu_steal_delta(samples, baseline, end, optional_notes)
        interfaces = {}
        for name in (after["tun"], after.get("nic")):
            if not isinstance(name, str):
                continue
            interfaces[name] = optional_interface_delta(samples, baseline, end, name, optional_notes)
        peer_windows.append({
            "window": row["window"],
            "approximate": True,
            "baseline_utc": before["utc"],
            "baseline_finished_utc": before["finished_at"],
            "end_utc": after["utc"],
            "end_finished_utc": after["finished_at"],
            "socket_drops": {
                name: count(after["sockets"][name], "d") - count(before["sockets"][name], "d")
                for name in ("openvpn", "echo")
            },
            "udp": {
                key: count(after["udp"], key) - count(before["udp"], key)
                for key in ("InErrors", "RcvbufErrors", "SndbufErrors")
            },
            "softnet": softnet,
            "cpu_steal": cpu_steal,
            "interfaces": interfaces,
            "echo": {
                key: count(after["echo_stats"], key) - count(before["echo_stats"], key)
                for key in ("received", "sent", "send_errors_total", "recv_errors_total")
            },
        })
    return {
        "samples": len(samples),
        "interval_seconds": interval,
        "started_at": samples[0]["utc"],
        "finished_at": samples[-1]["finished_at"],
        "approximate": True,
        "optional_notes": optional_notes,
        "corroboration": {
            "baseline_utc": samples[corroboration_baseline]["utc"],
            "post_utc": samples[corroboration_post]["utc"],
            "peer_sent_delta": peer_sent_delta,
            "required_matched_replies": required_replies,
        },
        "windows": peer_windows,
    }


SERVER_DROPS = {
    "invalid_tunnel_input", "route_miss", "udp_float", "udp_queue_full", "udp_queue_shutdown",
    "invalid_payload", "source_ownership", "authentication", "inbound_queue", "outbound_queue",
    "early_rekey", "forwarding_write", "shutdown_queue",
}
SERVER_TOTALS = ("authenticated_to_tunnel", "transport_writes", "authenticated_bytes", "written_bytes", "rekeys")


def check_server_counts(counters: dict, sessions: int, *, final: bool = False) -> None:
    drops = counters.get("drops") if isinstance(counters, dict) else None
    if not isinstance(drops, dict) or drops.keys() != SERVER_DROPS or any(count(drops, k) for k in drops):
        raise InvalidEvidence("missing, unknown or nonzero server drop counters")
    for stage, suffix in (("authenticated_to_tunnel", "delivered"), ("transport_writes", "writes")):
        low = count(counters, "min_peer_" + suffix)
        high = count(counters, "max_peer_" + suffix)
        packets = count(counters, stage)
        if (final and not low) or not possible_bounds(low, high, packets, sessions):
            raise InvalidEvidence("inconsistent per-peer server packet bounds")
    if count(counters, "min_peer_rekeys") * sessions > count(counters, "rekeys"):
        raise InvalidEvidence("inconsistent per-peer server rekeys")


def check_peer_bounds(intervals: list[tuple[int, int]], minimum: int, maximum: int | None = None) -> None:
    # The busiest peer can change each interval. Even so, the peer with
    # the smallest count in one interval cannot exceed all other maxima.
    low = sum(pair[0] for pair in intervals)
    high = sum(pair[1] for pair in intervals)
    spread = max(b - a for a, b in intervals)
    if not low <= minimum <= high - spread or (maximum is not None and not low + spread <= maximum <= high):
        raise InvalidEvidence("per-peer totals contradict interval bounds")


def validate_go_server(path: Path, directory: Path, rows: list[dict], settings: dict, manifest: dict) -> dict:
    sessions = settings["sessions"]
    if sessions < 2 or settings["stage_schema"] != 1 or settings["drop_schema"] != 1:
        raise InvalidEvidence("Go server comparison requires multiple peers and full client counters")
    if settings["rekey_seconds"] != 0:
        raise InvalidEvidence("Go server comparison requires server-only timed rekeys")
    driver = rows
    if settings["warmup_seconds"]:
        warmup = read_object(directory / "metrics.jsonl.warmup.json", "warmup")
        validate_rows([warmup], settings, warmup=True)
        if timestamp(warmup, "started_at") < timestamp(manifest, "started_at"):
            raise InvalidEvidence("run manifest does not cover warmup")
        if timestamp(warmup, "finished_at") > timestamp(rows[0], "started_at"):
            raise InvalidEvidence("warmup overlaps measured traffic")
        driver = [warmup, *rows]
    samples = read_jsonl(path, "Go server telemetry")
    sums = dict.fromkeys(SERVER_TOTALS, 0)
    first = samples[0]
    rekey = count(first, "rekey_seconds", 3600)
    requested = count(first, "udp_rcvbuf_requested_bytes", 64 << 20)
    effective = count(first, "udp_rcvbuf_effective_bytes")
    if not effective:
        raise InvalidEvidence("missing effective server UDP receive buffer")
    previous = timestamp(first, "started_at")
    tolerance = dt.timedelta(seconds=CLOCK_TOLERANCE_SECONDS)
    if abs(previous - timestamp(driver[0], "started_at")) > tolerance:
        raise InvalidEvidence("server and driver start times differ")
    cpu = 0.0
    for index, sample in enumerate(samples, 1):
        final = index == len(samples)
        if (count(sample, "server_telemetry_schema") != 2 or count(sample, "sequence") != index
                or sample.get("final") is not final or ("total" in sample) != final):
            raise InvalidEvidence("incomplete or unordered Go server telemetry")
        if (sample.get("network") != settings["network"] or sample.get("echo_addr") != settings["echo_addr"]
                or sample.get("profile_sha256") != settings["source"]["profile_sha256"]
                or count(sample, "rekey_seconds") != rekey
                or any(count(sample, k) != settings[k] for k in ("sessions", "windows", "window_seconds", "warmup_seconds", "pause_us"))):
            raise InvalidEvidence("server profile or workload mismatch")
        if (count(sample, "udp_rcvbuf_requested_bytes") != requested
                or count(sample, "udp_rcvbuf_effective_bytes") != effective):
            raise InvalidEvidence("server UDP receive buffer changed")
        for key in ("kernel_udp_receive_buffer_errors", "kernel_udp_send_buffer_errors", "kernel_udp_input_errors"):
            errors = count(sample, key)
            if errors:
                raise InvalidEvidence(f"server namespace sample {index} recorded {key}={errors}")
        end = timestamp(sample, "finished_at")
        if timestamp(sample, "started_at") != previous or end <= previous:
            raise InvalidEvidence("noncontiguous server intervals")
        if not final and abs((end - previous).total_seconds() - settings["window_seconds"]) > CLOCK_TOLERANCE_SECONDS:
            raise InvalidEvidence("missing server interval")
        previous = end
        if not all(count(sample, k) for k in ("rss_bytes", "heap_bytes", "goroutines", "fds", "gomaxprocs")):
            raise InvalidEvidence("missing server resource evidence")
        count(sample, "allocations")
        count(sample, "allocated_bytes")
        cpu += number(sample, "cpu_seconds")
        counters = sample.get("server")
        check_server_counts(counters, sessions)
        for k in sums:
            sums[k] += count(counters, k)
    if end + tolerance < timestamp(driver[-1], "finished_at") or cpu <= 0:
        raise InvalidEvidence("server measurements do not cover driver traffic")
    # The last row can span the UDP dead-peer timeout, but the measured
    # workload must still have periodic samples up to its last interval.
    if timestamp(driver[-1], "finished_at") - timestamp(samples[-1], "started_at") > dt.timedelta(
            seconds=settings["window_seconds"]) + tolerance:
        raise InvalidEvidence("missing server samples during the workload")
    total = samples[-1]["total"]
    check_server_counts(total, sessions, final=True)
    if any(count(total, k) != value for k, value in sums.items()):
        raise InvalidEvidence("server samples disagree with final totals")
    for row in driver:
        if (count(row, "connections") != sessions or row["sent"] != row["received"]
                or row["session_write_successes"] != row["sent"] or row["delivered_to_application"] != row["received"]
                or row["unmatched_responses"]):
            raise InvalidEvidence("client stage mismatch, loss or reconnect")

    packets = sum(row["received"] for row in driver)
    size = sum(row["payload_bytes"] for row in driver) + 28 * packets
    if not (sums["authenticated_to_tunnel"] == sums["transport_writes"] == packets
            and sums["authenticated_bytes"] == sums["written_bytes"] == size):
        raise InvalidEvidence("server and driver packet or byte totals differ")
    bounds = (total["min_peer_delivered"], total["max_peer_delivered"])
    if bounds != (total["min_peer_writes"], total["max_peer_writes"]):
        raise InvalidEvidence("per-peer server delivery and write bounds differ")
    check_peer_bounds([(row["min_tunnel_echoes"], row["max_tunnel_echoes"]) for row in driver], *bounds)
    deltas = [sample["server"] for sample in samples]
    for field in ("delivered", "writes"):
        check_peer_bounds([(d["min_peer_" + field], d["max_peer_" + field]) for d in deltas], *bounds)
    # Only the minimum is recorded for rekeys. Bound the maximum by
    # assigning every other peer its minimum.
    check_peer_bounds([(d["min_peer_rekeys"], d["rekeys"] - (sessions - 1) * d["min_peer_rekeys"])
                       for d in deltas], total["min_peer_rekeys"])
    if rekey and settings["windows"] * settings["window_seconds"] >= 2 * rekey and not total["min_peer_rekeys"]:
        raise InvalidEvidence("missing per-peer server rekey")
    return {"kind": "go-server", "samples": len(samples), "rekey_seconds": rekey, "cpu_seconds": cpu,
            "udp_rcvbuf_requested_bytes": requested, "udp_rcvbuf_effective_bytes": effective,
            "started_at": first["started_at"], "finished_at": samples[-1]["finished_at"], "including_warmup": total}


def evaluate(directory: Path, max_loss_ppm: int, monitor_path: Path | None,
             server_path: Path | None = None) -> tuple[dict, int]:
    if not 0 <= max_loss_ppm <= MAX_LOSS_PPM:
        raise InvalidEvidence(f"loss budget must be between 0 and {MAX_LOSS_PPM} ppm")
    environment_path = directory / "metrics.jsonl.environment.json"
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
    cleanup_delta = {
        key: cleanup["after_cleanup"][key] - cleanup["initial"][key]
        for key in ("heap_bytes", "stack_bytes", "rss_bytes", "fds", "goroutines")
    }
    if server_path is None:
        peer = validate_monitor(monitor_path, rows, settings)
        note = "Peer counter deltas are approximate sampled bounds. Adjacent windows may share boundary samples."
    else:
        peer = validate_go_server(server_path, directory, rows, settings, manifest)
        max_loss_ppm = 0
        aggregate["stage_evidence"]["attribution"] = "reconciled"
        note = "Go server totals include warmup. Driver aggregates cover measured windows only."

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
        "drop_evidence": {
            "schema": settings["drop_schema"],
            "coverage": "full" if settings["drop_schema"] == 1 else "legacy-unavailable",
        },
        "source": settings["source"],
        "manifest": {
            "started_at": manifest["started_at"],
            "finished_at": manifest["finished_at"],
            "test_exit": manifest["test_exit"],
            "wall_seconds": manifest.get("wall_seconds"),
        },
        "cleanup": cleanup,
        "cleanup_delta": cleanup_delta,
        "peer": peer,
        "notes": [
            "PASS_SHORT is scoped to this response evidence set and is not a capacity, long-duration or release qualification.",
            note,
            "A pass does not prove zero drops, no leak or peer headroom.",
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
    evidence = parser.add_mutually_exclusive_group()
    evidence.add_argument("--peer-monitor", type=Path)
    evidence.add_argument("--server-telemetry", type=Path, help="require exact Go server accounting including warmup")
    parser.add_argument("--write-result", type=Path)
    args = parser.parse_args()
    if not 0 <= args.max_loss_ppm <= MAX_LOSS_PPM:
        parser.error(f"loss budget must be between 0 and {MAX_LOSS_PPM} ppm")
    try:
        result, code = evaluate(args.run_directory, args.max_loss_ppm, args.peer_monitor, args.server_telemetry)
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
