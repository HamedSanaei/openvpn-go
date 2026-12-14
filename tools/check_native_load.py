"""Compare native-load samples recorded on the same controlled runner."""

import argparse
import json
import math
from pathlib import Path
from statistics import median, pstdev
import sys


IP_SIZES = (64, 256, 1400)
PAYLOAD_SIZES = tuple(size - 28 for size in IP_SIZES)
DROP_FIELDS = ("early_rekey_drops", "packet_drops", "invalid_payload_drops", "oversized_payload_drops",
               "ipv6_policy_drops", "fragment_rejected_drops", "fragment_expired_drops",
               "fragment_overflow_drops", "control_lane_overflow", "transport_short_buffer",
               "transport_oversize", "transport_empty", "malformed_header", "unexpected_data_format")
STAGE_FIELDS = ("write_accepted", "write_deadline_exits", "write_canceled", "write_errors",
                "read_deadline_exits", "drain_deadline_exits", "read_canceled", "read_errors",
                "unmatched_responses", "pending_cap_rejections", "session_write_successes",
                "delivered_to_application")


def count(row, key, maximum=(1 << 64) - 1):
    value = row[key]
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f"invalid {key} count")
    return value


def settings(row):
    managed = row.get("managed", False)
    if type(managed) is not bool:
        raise ValueError("invalid managed workload flag")
    network, workload = row["network"], row["workload"]
    if network not in ("udp", "tcp") or workload not in ("64", "256", "1400", "mixed"):
        raise ValueError("invalid network or packet workload")
    limits = (("sessions", 1000), ("window_packets", 8), ("configured_seconds", 3600),
              ("warmup_seconds", 600), ("expected_windows", 720), ("restart_every", 720),
              ("rekey_seconds", 3600), ("pause_us", 1000000))
    parameters = tuple(count(row, key, cap) for key, cap in limits)
    sessions, batch, seconds, _, windows = parameters[:5]
    if min(sessions, batch, seconds, windows) < 1 or windows * seconds > 72 * 3600:
        raise ValueError("invalid native load settings")
    return (network, workload) + parameters + (managed,)


def check_payload(row, received, octets):
    workload = row["workload"]
    if workload != "mixed" and octets != received * (int(workload) - 28):
        raise ValueError("payload_bytes does not match the fixed packet workload")
    if "received_by_size" in row:
        sizes = row["received_by_size"]
        if (type(sizes) is not list or len(sizes) != len(IP_SIZES) or
                any(type(n) is not int or not 0 <= n <= received for n in sizes) or
                sum(sizes) != received or
                sum(n * size for n, size in zip(sizes, PAYLOAD_SIZES)) != octets or
                (workload != "mixed" and sizes[IP_SIZES.index(int(workload))] != received)):
            raise ValueError("invalid received_by_size or payload_bytes accounting")
    elif workload == "mixed" and not received * PAYLOAD_SIZES[0] <= octets <= received * PAYLOAD_SIZES[-1]:
        raise ValueError("payload_bytes is outside the mixed packet workload bounds")


def run_markers(directory):
    """Read the drop and stage declarations written before the first row."""
    path = directory / "metrics.jsonl.drop-schema.json"
    if not path.exists():
        return None, None
    try:
        marker = json.loads(path.read_text())
        value = marker.get("schema")
        stage = marker["stage_schema"] if "stage_schema" in marker else None
    except (OSError, ValueError, AttributeError) as error:
        raise ValueError("invalid drop-schema marker") from error
    if type(value) is not int or value not in (0, 1):
        raise ValueError("invalid drop-schema marker")
    if "stage_schema" in marker and (type(stage) is not int or stage != 1):
        raise ValueError("invalid run-level stage_schema")
    return value, stage


def check_drop_counters(row, schema):
    has_schema = "drop_schema" in row
    carries_fields = any(key in row for key in DROP_FIELDS) or "drop_resets" in row
    if schema is None:
        if has_schema or carries_fields:
            raise ValueError("drop evidence requires an explicit run-level schema")
        return
    if not has_schema:
        raise ValueError("missing row drop_schema")
    row_schema = row["drop_schema"]
    if type(row_schema) is not int or row_schema not in (0, 1):
        raise ValueError("invalid row drop_schema")
    if row_schema != schema:
        raise ValueError("mixed row drop schema")
    if schema == 0:
        if carries_fields:
            raise ValueError("legacy drop schema carries new drop evidence")
        return
    if schema != 1:
        raise ValueError("unsupported drop schema")
    for key in DROP_FIELDS:
        if key not in row:
            raise ValueError(f"missing {key}")
        count(row, key)
    if "drop_resets" not in row:
        raise ValueError("missing drop_resets")
    resets = count(row, "drop_resets", 1 << 31)
    if resets != 0:
        raise ValueError("load counter reset invalidated drop evidence")
    nonzero = [key for key in DROP_FIELDS if count(row, key) != 0]
    if nonzero:
        raise ValueError("unexpected packet drops: " + ", ".join(nonzero))


def check_stage_counters(row, expected):
    """Validate stage evidence against the run marker, never inferred rows."""
    if "queue_drops" in row and count(row, "queue_drops") != 0:
        raise ValueError("unexpected queue drops")
    if "cap_hits" in row and count(row, "cap_hits", 1000) != 0:
        raise ValueError("load harness pending safety ceiling reached")
    has_schema = "stage_schema" in row
    carries_fields = any(key in row for key in STAGE_FIELDS) or "stage_resets" in row
    if expected is None:
        if has_schema or carries_fields:
            raise ValueError("stage evidence requires an explicit run-level stage_schema")
        return False
    if type(expected) is not int or expected != 1:
        raise ValueError("invalid run-level stage_schema")
    if not has_schema:
        raise ValueError("missing row stage_schema")
    if type(row["stage_schema"]) is not int or row["stage_schema"] != 1:
        raise ValueError("invalid row stage_schema")
    if "stage_resets" not in row:
        raise ValueError("missing stage_resets")
    for key in STAGE_FIELDS:
        if key not in row:
            raise ValueError(f"missing {key}")
        count(row, key)
    if count(row, "stage_resets", 1 << 31) != 0:
        raise ValueError("traffic counter reset invalidated stage evidence")
    sent = count(row, "sent")
    received = count(row, "received")
    if count(row, "write_accepted") != sent:
        raise ValueError("write_accepted does not match sent")
    if "unmatched_after_drain" not in row:
        raise ValueError("missing unmatched_after_drain")
    if sent != received + count(row, "unmatched_after_drain"):
        raise ValueError("sent does not equal received plus unmatched-after-drain")
    if count(row, "late_responses") > received:
        raise ValueError("late response count exceeds received replies")
    if count(row, "write_errors") or count(row, "read_errors"):
        raise ValueError("harness I/O errors invalidate stage evidence")
    if count(row, "write_canceled") or count(row, "read_canceled"):
        raise ValueError("unexpected cancellation invalidated stage evidence")
    if count(row, "pending_cap_rejections") != 0:
        raise ValueError("load harness pending safety ceiling reached")
    if "queue_drops" not in row:
        raise ValueError("missing queue_drops")
    # Snapshots can lag one bounded batch per tunnel and may include prior
    # window traffic. Zero logical counters beyond that allowance cannot
    # describe a window with accepted or matched traffic.
    sessions = count(row, "sessions", 1000) if "sessions" in row else 1
    batch = count(row, "window_packets", 8) if "window_packets" in row else 1
    allowance = max(1, sessions * batch)
    if received > allowance and count(row, "session_write_successes") == 0 and \
            count(row, "delivered_to_application") == 0:
        raise ValueError("matched replies have no logical forwarding or delivery evidence")
    return True


def report(directory, *, require_fds=False):
    environment = json.loads((directory / "environment.json").read_text())
    if environment.get("schema") != 2:
        raise ValueError("native load comparison requires scheduling metadata schema 2")
    system = environment["system"]
    if environment["dirty"] or system["profiled"]:
        raise ValueError("comparison requires clean commits and unprofiled samples")
    system["constraints"] = process_constraints(directory / "metrics.jsonl.constraints.json")
    rows = [json.loads(line) for line in (directory / "metrics.jsonl").read_text().splitlines()]
    if len(rows) < 3 or len(rows) != count(rows[0], "expected_windows", 720):
        raise ValueError("at least three windows and the complete sample set are required")
    workload = settings(rows[0])
    schema, stage_schema = run_markers(directory)

    def numeric(row, key):
        value = row[key]
        if type(value) not in (float, int) or not math.isfinite(value) or value < 0:
            raise ValueError(f"invalid {key} measurement")
        return value

    samples = {}
    for window, row in enumerate(rows, 1):
        if count(row, "window", 720) != window or settings(row) != workload:
            raise ValueError("non-consecutive or inconsistent windows")
        sent, received, octets, latency, failed, silent, rss = (
            count(row, key) for key in ("sent", "received", "payload_bytes", "p99_ns",
                                        "failed_tunnels", "silent_tunnels", "rss_bytes")
        )
        seconds, cpu = (numeric(row, key) for key in ("seconds", "driver_cpu_seconds"))
        if not (seconds >= row["configured_seconds"] * 0.99 and 0 < received <= sent and octets > 0 and
                0 < latency and 0 < cpu and 0 < rss and failed == silent == 0):
            raise ValueError("incomplete window, failed tunnel or missing measurement")
        check_payload(row, received, octets)
        check_drop_counters(row, schema)
        check_stage_counters(row, stage_schema)
        values = {"payload_mbit_s": octets * 8 / seconds / 1e6, "cpu_s_per_gbit": cpu / (octets * 8 / 1e9),
                  "p99_ns": latency, "loss_ppm": (sent - received) * 1e6 / sent,
                  "rss_bytes": rss}
        if require_fds:
            values["fds"] = count(row, "fds")
        if values["payload_mbit_s"] <= 0 or values["cpu_s_per_gbit"] <= 0:
            raise ValueError("derived goodput or CPU efficiency underflow")
        for name, value in values.items():
            if not math.isfinite(value):
                raise ValueError(f"invalid derived {name}")
            samples.setdefault(name, []).append(value)
    stats = {name: {"median": median(values), "stddev": pstdev(values), "samples": len(values), "max": max(values)}
             for name, values in samples.items()}
    losses = samples["loss_ppm"]
    stats["loss_ppm"]["worst_window"] = losses.index(max(losses)) + 1
    stats["drop_evidence"] = {"schema": schema, "coverage": "full" if schema == 1 else "legacy-unavailable"}
    stats["stage_evidence"] = {
        "schema": stage_schema,
        "coverage": "fields-present" if stage_schema == 1 else "legacy-unavailable",
        "attribution": "diagnostic-unreconciled" if stage_schema == 1 else "unavailable",
    }
    return system, workload, stats


def process_constraints(path):
    data = json.loads(path.read_text())
    if type(data) is not dict or set(data) != {"driver", "peer"}:
        raise ValueError("missing native-load participant scheduling metadata")
    for value in data.values():
        if type(value) is not dict:
            raise ValueError("invalid native-load participant scheduling metadata")
        nice, policy = value.get("nice"), value.get("scheduler")
        quota, cpus, affinity = (value.get(k) for k in ("quota_period_us", "cpuset_effective", "affinity"))
        if (type(nice) is not int or not -20 <= nice <= 19 or type(policy) is not int or policy < 0 or
                type(affinity) is not list or not affinity or
                any(type(cpu) is not int or cpu < 0 for cpu in affinity) or
                type(cpus) is not str or not cpus or type(quota) is not list or
                any(type(item) is not list or len(item) != 2 or
                    any(type(number) is not int or number <= 0 for number in item) for item in quota)):
            raise ValueError("invalid native-load participant scheduling metadata")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--regression", type=float, default=0.10)
    parser.add_argument("--max-loss-ppm", type=float, required=True)
    parser.add_argument("--max-window-loss-ppm", type=float, help="cap the loss of each measured window")
    parser.add_argument("--max-rss-bytes", type=int, help="cap the RSS of each measured window")
    parser.add_argument("--max-fds", type=int, help="cap the descriptors of each measured window")
    args = parser.parse_args()
    if (not 0 < args.regression < 1 or not 0 <= args.max_loss_ppm <= 1e6 or
            (args.max_window_loss_ppm is not None and not 0 <= args.max_window_loss_ppm <= 1e6)):
        parser.error("invalid regression or loss budget")
    limits = {"rss_bytes": args.max_rss_bytes, "fds": args.max_fds}
    if any(limit is not None and limit <= 0 for limit in limits.values()):
        parser.error("resource ceilings must be positive")
    try:
        base_system, base_workload, base = report(args.baseline, require_fds=args.max_fds is not None)
        system, workload, candidate = report(args.candidate, require_fds=args.max_fds is not None)
        if (system, workload) != (base_system, base_workload):
            raise ValueError("machine, peer, settings or workload differ")
        print(json.dumps({"baseline": base, "candidate": candidate}, indent=2))
        fail = []
        if max(base["loss_ppm"]["median"], candidate["loss_ppm"]["median"]) > args.max_loss_ppm:
            fail.append("median loss budget")
        if args.max_window_loss_ppm is not None:
            for label, run in (("baseline", base), ("candidate", candidate)):
                loss = run["loss_ppm"]
                if loss["max"] > args.max_window_loss_ppm:
                    fail.append(f"{label} window {loss['worst_window']} loss {loss['max']:g} ppm "
                                f"exceeds {args.max_window_loss_ppm:g} ppm")
        for metric, limit in limits.items():
            if limit is not None and max(base[metric]["max"], candidate[metric]["max"]) > limit:
                fail.append(metric)
        if fail:
            raise ValueError("native load limit exceeded: " + ", ".join(fail))
        for name in ("payload_mbit_s", "cpu_s_per_gbit", "p99_ns"):
            ref, current = base[name], candidate[name]
            if max(ref["stddev"] / ref["median"], current["stddev"] / current["median"]) > args.regression:
                raise ValueError(f"{name} samples are too noisy for a threshold decision")
            direction = -1 if name == "payload_mbit_s" else 1
            if direction * (current["median"] / ref["median"] - 1) > args.regression:
                fail.append(name)
        if fail:
            raise ValueError("native load limit exceeded: " + ", ".join(fail))
    except (KeyError, OSError, OverflowError, TypeError, ValueError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    main()
