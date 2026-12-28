import copy
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_external_load
from check_native_load import DROP_FIELDS


BASE = dt.datetime(2026, 12, 11, 0, 0, 0, tzinfo=dt.timezone.utc)
RUN_ID = "20261211T000000Z-test"
SOURCE = {
    "commit": "a" * 40,
    "dirty": False,
    "native_load_test_sha256": "b" * 64,
    "external_load_test_sha256": "c" * 64,
    "profile_sha256": "d" * 64,
}


def iso(value):
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


STAGE_FIELDS = ("write_accepted", "write_deadline_exits", "write_canceled", "write_errors",
                "read_deadline_exits", "drain_deadline_exits", "read_canceled", "read_errors",
                "unmatched_responses", "pending_cap_rejections", "session_write_successes",
                "delivered_to_application")


def stage_fields(sent=1000, received=999):
    return {
        "drop_schema": 0, "stage_schema": 1, "stage_resets": 0, "write_accepted": sent,
        "write_deadline_exits": 0, "write_canceled": 0, "write_errors": 0,
        "read_deadline_exits": 0, "drain_deadline_exits": 0, "read_canceled": 0,
        "read_errors": 0, "unmatched_responses": 0, "pending_cap_rejections": 0,
        "session_write_successes": sent, "delivered_to_application": received,
    }


class ExternalLoadGateTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.write_case()

    def write_case(self, windows=3, sent=1000, received=999):
        self.root.mkdir(exist_ok=True)
        settings = {
            "schema": 1,
            "run_id": RUN_ID,
            "started_at": iso(BASE),
            "go_version": "go1.26.11",
            "goos": "linux",
            "goarch": "amd64",
            "cpu_count": 2,
            "network": "udp",
            "echo_addr": "10.77.0.1:26619",
            "workload": "mixed",
            "sessions": 1,
            "window_seconds": 3,
            "windows": windows,
            "warmup_seconds": 1,
            "rekey_seconds": 0,
            "batch": 4,
            "pause_us": 0,
            "source": copy.deepcopy(SOURCE),
        }
        (self.root / "metrics.jsonl.environment.json").write_text(json.dumps(settings), encoding="utf-8")
        start = BASE + dt.timedelta(seconds=10)
        rows = []
        for index in range(1, windows + 1):
            finish = start + dt.timedelta(seconds=3)
            rows.append({
                "window": index,
                "run_id": RUN_ID,
                "network": "udp",
                "workload": "mixed",
                "sessions": 1,
                "window_packets": 4,
                "configured_seconds": 3,
                "warmup_seconds": 1,
                "expected_windows": windows,
                "pause_us": 0,
                "restart_every": 0,
                "rekey_seconds": 0,
                "late_response_grace_ms": 1000,
                "managed": False,
                "started_at": iso(start),
                "finished_at": iso(finish),
                "seconds": 3.01,
                "sent": sent,
                "received": received,
                "late_responses": 0,
                "unmatched_after_drain": sent - received,
                "payload_bytes": received * 36,
                "received_by_size": [received, 0, 0],
                "p50_ns": 100_000,
                "p95_ns": 150_000,
                "p99_ns": 200_000,
                "driver_cpu_seconds": 1.0,
                "driver_allocations": 10,
                "driver_allocated_bytes": 100,
                "heap_bytes": 8 << 20,
                "stack_bytes": 1 << 20,
                "rss_bytes": 16 << 20,
                "gc_cycles": 0,
                "gc_pause_ns": 0,
                "goroutines": 10,
                "fds": 16,
                "queue_drops": 0,
                "queue_high_water": 0,
                "connections": 1,
                "recent_rekeys": 0,
                "silent_tunnels": 0,
                "failed_tunnels": 0,
                "min_tunnel_echoes": received,
                "max_tunnel_echoes": received,
                "kernel_udp_input_errors": 0,
                "kernel_udp_receive_buffer_errors": 0,
                "kernel_udp_send_buffer_errors": 0,
            })
            start = finish + dt.timedelta(milliseconds=100)
        (self.root / "metrics.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )
        (self.root / "metrics.jsonl.cleanup.json").write_text(json.dumps({
            "initial": {"heap_bytes": 1, "stack_bytes": 1, "rss_bytes": 1, "fds": 5, "goroutines": 2},
            "after_cleanup": {"heap_bytes": 1, "stack_bytes": 1, "rss_bytes": 1, "fds": 5, "goroutines": 2},
        }), encoding="utf-8")
        (self.root / "run.json").write_text(json.dumps({
            "schema": 1,
            "run_id": RUN_ID,
            "test_exit": 0,
            "started_at": iso(BASE),
            "finished_at": iso(BASE + dt.timedelta(seconds=30, milliseconds=500)),
            "wall_seconds": 30.5,
            "source": copy.deepcopy(SOURCE),
        }), encoding="utf-8")
        samples = []
        for index in range(1, 32):
            sampled = BASE + dt.timedelta(seconds=index - 1)
            value = index - 1
            samples.append({
                "schema": 1,
                "run_id": RUN_ID,
                "sample": index,
                "namespace": "net:[1]",
                "utc": iso(sampled),
                "finished_at": iso(sampled + dt.timedelta(milliseconds=50)),
                "elapsed_ns": value * 1_000_000_000,
                "interval_seconds": 1.0,
                "sockets": {
                    "openvpn": {
                        "local": "0.0.0.0:1194", "pid": 101, "pid_start_ticks": 1001,
                        "inode": 111, "namespace": "net:[1]", "rb": 8 << 20, "r": 0,
                        "d": value * 10, "epoch": 0,
                    },
                    "echo": {
                        "local": "10.77.0.1:26619", "pid": 202, "pid_start_ticks": 2002,
                        "inode": 222, "namespace": "net:[1]", "rb": 8 << 20, "r": 0,
                        "d": value * 5, "epoch": 0,
                    },
                },
                "udp": {
                    "InDatagrams": value * 100, "InErrors": value, "RcvbufErrors": value,
                    "SndbufErrors": value, "NoPorts": value,
                },
                "cpu": {
                    "cpu0": {
                        "user": value, "nice": 0, "system": value, "idle": value,
                        "iowait": 0, "irq": 0, "softirq": value, "steal": value,
                    },
                    "cpu1": {
                        "user": value, "nice": 0, "system": value, "idle": value,
                        "iowait": 0, "irq": 0, "softirq": value, "steal": value,
                    },
                },
                "pressure_cpu": {
                    "some": {"avg10": 0.0, "avg60": 0.0, "avg300": 0.0, "total": value},
                    "full": {"avg10": 0.0, "avg60": 0.0, "avg300": 0.0, "total": value},
                },
                "softnet": [{"cpu": 0, "processed": value * 100, "dropped": value, "time_squeeze": value}],
                "interfaces": {
                    "tun0": {
                        "ifindex": 5, "rx_packets": value * 10, "tx_packets": value * 10,
                        "rx_bytes": value * 100, "tx_bytes": value * 100, "rx_errors": value,
                        "tx_errors": value, "rx_dropped": value, "tx_dropped": value,
                    },
                    "eth0": {
                        "ifindex": 2, "rx_packets": value * 20, "tx_packets": value * 20,
                        "rx_bytes": value * 200, "tx_bytes": value * 200, "rx_errors": value,
                        "tx_errors": value, "rx_dropped": value, "tx_dropped": value,
                    },
                },
                "tun": "tun0",
                "tun_ifindex": 5,
                "nic": "eth0",
                "process": {
                    "openvpn": {"pid": 101, "start_ticks": 1001, "cpu_ticks": value * 7,
                                "rss_bytes": 1 << 20, "namespace": "net:[1]"},
                    "echo": {"pid": 202, "start_ticks": 2002, "cpu_ticks": value * 3,
                             "rss_bytes": 1 << 20, "namespace": "net:[1]"},
                },
                "echo_stats": {
                    "schema": 1, "run_id": RUN_ID, "pid": 202, "started_at": iso(BASE),
                    "updated_at": iso(sampled), "bind": "10.77.0.1:26619",
                    "rcvbuf": 8 << 20, "sndbuf": 8 << 20,
                    "received": value * 10_000, "rejected": 0, "sent": value * 10_000,
                    "send_errors_total": 0, "send_errors": {}, "recv_errors_total": 0,
                    "recv_errors": {}, "last_error": None, "last_error_at": None,
                    "fatal": None, "exited": False,
                },
                "discontinuities": [],
                "optional_missing": [],
                "errors": [],
            })
        (self.root / "peer-monitor.jsonl").write_text(
            "".join(json.dumps(sample) + "\n" for sample in samples), encoding="utf-8"
        )

    def run_gate(self, *options):
        return subprocess.run([
            sys.executable, str(Path(__file__).with_name("check_external_load.py")),
            str(self.root), "--max-loss-ppm", "10000", *options,
        ], capture_output=True, text=True, check=False)

    def rewrite_json(self, name, **updates):
        path = self.root / name
        value = json.loads(path.read_text(encoding="utf-8"))
        value.update(updates)
        path.write_text(json.dumps(value), encoding="utf-8")

    def rewrite_rows(self, update):
        path = self.root / "metrics.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        for row in rows:
            update(row)
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def rewrite_monitor(self, update):
        path = self.root / "peer-monitor.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        for row in rows:
            update(row)
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")

    def set_counts(self, sent, received):
        self.rewrite_rows(lambda row: row.update(
            sent=sent, received=received, payload_bytes=received * 36,
            received_by_size=[received, 0, 0], min_tunnel_echoes=received,
            max_tunnel_echoes=received, unmatched_after_drain=sent - received,
        ))

    def go_server_case(self, warmup=1):
        self.write_case(sent=1000, received=1000)
        self.rewrite_json("metrics.jsonl.environment.json", drop_schema=1, stage_schema=1, sessions=2,
                          warmup_seconds=warmup, echo_addr="10.49.0.1:26619")
        fields = stage_fields(1000, 1000)
        fields.update(drop_schema=1, drop_resets=0, sessions=2, connections=2, warmup_seconds=warmup,
                      min_tunnel_echoes=500, max_tunnel_echoes=500, **dict.fromkeys(DROP_FIELDS, 0))
        self.rewrite_rows(lambda row: row.update(fields))
        start = BASE + dt.timedelta(seconds=10 - warmup)
        if warmup:
            row = json.loads((self.root / "metrics.jsonl").read_text().splitlines()[0])
            row.update(window=0, configured_seconds=1, seconds=1, started_at=iso(start),
                       finished_at=iso(start + dt.timedelta(seconds=1)))
            (self.root / "metrics.jsonl.warmup.json").write_text(json.dumps(row))

        def counters(n, rekeys):
            return dict(authenticated_to_tunnel=n, transport_writes=n, authenticated_bytes=64*n,
                        written_bytes=64*n, rekeys=rekeys, min_peer_rekeys=rekeys//2,
                        min_peer_delivered=n//2, max_peer_delivered=n//2, min_peer_writes=n//2,
                        max_peer_writes=n//2, drops=dict.fromkeys(check_external_load.SERVER_DROPS, 0))

        samples = []
        for i in range(1, 5):
            end = start + dt.timedelta(seconds=3 if i < 4 else 60)
            samples.append(dict(server_telemetry_schema=2, profile_sha256=SOURCE["profile_sha256"],
                                network="udp", echo_addr="10.49.0.1:26619", sequence=i, sessions=2, windows=3, window_seconds=3,
                                rekey_seconds=3, warmup_seconds=warmup, pause_us=0, final=i == 4,
                                started_at=iso(start), finished_at=iso(end), cpu_seconds=1.0, fds=5,
                                goroutines=5, gomaxprocs=2, heap_bytes=256, rss_bytes=512,
                                allocations=2, allocated_bytes=64,
                                udp_rcvbuf_requested_bytes=0, udp_rcvbuf_effective_bytes=212992,
                                kernel_udp_receive_buffer_errors=0, kernel_udp_send_buffer_errors=0,
                                kernel_udp_input_errors=0,
                                server=counters(1000 if i < 4 else 1000*warmup, 2 if i == 2 else 0)))
            start = end
        samples[-1]["total"] = counters(3000 + 1000*warmup, 2)
        return samples

    def check_go_server(self, samples):
        path = self.root / "server.jsonl"
        path.write_text("".join(json.dumps(row) + "\n" for row in samples))
        return check_external_load.evaluate(self.root, 10_000, None, path)[0]

    def test_go_server_reconciles_warmup_without_inflating_measurements(self):
        for warmup in (0, 1):
            samples = self.go_server_case(warmup)
            result = self.check_go_server(samples)
            self.assertEqual(result["status"], "PASS_SHORT")
            self.assertEqual(result["max_loss_ppm"], 0)
            self.assertEqual(result["aggregate"]["received"], 3000)
            self.assertEqual(result["peer"]["including_warmup"]["transport_writes"], 3000 + 1000*warmup)
        (self.root / "metrics.jsonl.warmup.json").unlink()
        with self.assertRaisesRegex(check_external_load.InvalidEvidence, "warmup"):
            self.check_go_server(samples)

    def test_go_server_allows_different_busiest_peers_and_server_only_rekey(self):
        samples = self.go_server_case()
        for sample in samples:
            sample["server"].update(min_peer_delivered=400, max_peer_delivered=600,
                                    min_peer_writes=400, max_peer_writes=600)
        self.assertEqual(self.check_go_server(samples)["status"], "PASS_SHORT")
        self.rewrite_json("metrics.jsonl.environment.json", rekey_seconds=3)
        self.rewrite_rows(lambda row: row.update(rekey_seconds=3))
        with self.assertRaisesRegex(check_external_load.InvalidEvidence, "server-only"):
            self.check_go_server(samples)

    def test_go_server_requires_stable_socket_evidence_even_when_all_echoes_match(self):
        samples = self.go_server_case()
        for sample in samples:
            sample.update(udp_rcvbuf_requested_bytes=1048576, udp_rcvbuf_effective_bytes=2097152)
        self.assertEqual(self.check_go_server(samples)["peer"]["udp_rcvbuf_effective_bytes"], 2097152)
        for key in ("kernel_udp_receive_buffer_errors", "kernel_udp_send_buffer_errors", "kernel_udp_input_errors"):
            bad = copy.deepcopy(samples)
            bad[0][key] = 3
            with self.assertRaisesRegex(check_external_load.InvalidEvidence, key):
                self.check_go_server(bad)
            del bad[0][key]
            with self.assertRaisesRegex(check_external_load.InvalidEvidence, key):
                self.check_go_server(bad)

    def test_go_server_rejects_incomplete_or_unrelated_evidence(self):
        for change in (
            lambda s: s[0].pop("udp_rcvbuf_requested_bytes"),
            lambda s: s[1].update(udp_rcvbuf_effective_bytes=1),
            lambda s: s.pop(), lambda s: s.pop(1), lambda s: s[1].update(final=True),
            lambda s: s[1].update(profile_sha256="f"*64), lambda s: s[0].update(pause_us=10),
            lambda s: s[1].update(started_at=iso(BASE)), lambda s: s[0].update(rss_bytes=0),
            lambda s: s[1]["server"]["drops"].pop("udp_queue_full"),
            lambda s: s[1]["server"]["drops"].update(udp_queue_shutdown=1),
            lambda s: s[-1]["total"].update(min_peer_rekeys=0),
            lambda s: s[1]["server"].update(min_peer_rekeys=0),
            lambda s: s[-1]["total"].update(min_peer_delivered=1, max_peer_delivered=3999),
            lambda s: s[-1]["total"].update(min_peer_delivered=1, max_peer_delivered=3999,
                                            min_peer_writes=1, max_peer_writes=3999),
            lambda s: self.rewrite_json("run.json", started_at=iso(BASE + dt.timedelta(seconds=10))),
            lambda s: self.rewrite_json("metrics.jsonl.environment.json", echo_addr="10.77.0.1:26619"),
            lambda s: s[0].update(echo_addr="10.77.0.1:26619"),
            lambda s: s[1]["server"].update(max_peer_delivered=700),
            lambda s: s[-1]["total"].update(authenticated_bytes=1),
            lambda s: (s[0]["server"].update(written_bytes=0), s[-1]["total"].update(written_bytes=192000)),
            lambda s: self.rewrite_rows(lambda row: row.update(session_write_successes=999)),
            lambda s: self.rewrite_rows(lambda row: row.update(connections=3)),
            lambda s: self.rewrite_rows(lambda row: row.update(min_tunnel_echoes=400, max_tunnel_echoes=650)),
        ):
            samples = self.go_server_case()
            change(samples)
            with self.subTest(change=change), self.assertRaises(check_external_load.InvalidEvidence):
                self.check_go_server(samples)

    def test_complete_99_percent_passes(self):
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "PASS_SHORT")
        self.assertEqual(report["aggregate"]["windows"], 3)
        self.assertEqual(len(report["peer"]["windows"]), 3)
        self.assertIn("openvpn", report["peer"]["windows"][0]["socket_drops"])

    def test_exact_99_percent_boundary_passes(self):
        self.set_counts(1000, 990)
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["aggregate"]["loss_ppm"], 10000.0)

    def test_below_99_percent_fails(self):
        self.set_counts(1000, 989)
        result = self.run_gate()
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "FAIL")

    def test_missing_window_is_invalid(self):
        path = self.root / "metrics.jsonl"
        lines = path.read_text(encoding="utf-8").splitlines()
        path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], "INVALID")

    def test_wrapper_success_with_inner_failure_is_invalid(self):
        self.rewrite_json("run.json", test_exit=124)
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("outer wall-clock limit", result.stdout)

    def test_pending_safety_ceiling_invalidates_evidence(self):
        self.rewrite_rows(lambda row: row.update(cap_hits=0))
        self.assertEqual(self.run_gate().returncode, 0)
        for value in (1, -1, True, 2):
            with self.subTest(cap_hits=value):
                self.rewrite_rows(lambda row: row.update(cap_hits=value))
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(json.loads(result.stdout)["status"], "INVALID")

    def test_relaxed_loss_budget_is_rejected(self):
        self.set_counts(1000, 800)
        result = self.run_gate("--max-loss-ppm", "200000")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("loss budget", result.stderr)

    def test_drain_conservation_and_tunnel_bounds_are_required(self):
        cases = (
            lambda row: row.pop("late_responses"),
            lambda row: row.pop("unmatched_after_drain"),
            lambda row: row.update(unmatched_after_drain=row["sent"] - row["received"] + 1),
            lambda row: row.update(late_responses=row["received"] + 1),
            lambda row: row.update(min_tunnel_echoes=row["received"] + 1),
            lambda row: row.update(max_tunnel_echoes=0),
        )
        for update in cases:
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_rows(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(json.loads(result.stdout)["status"], "INVALID")

    def test_tcp_evidence_is_out_of_scope(self):
        self.rewrite_json("metrics.jsonl.environment.json", network="tcp")
        self.rewrite_rows(lambda row: row.update(network="tcp"))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("UDP only", result.stdout)

    def test_missing_environment_sidecar_is_invalid(self):
        (self.root / "metrics.jsonl.environment.json").unlink()
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("missing environment", result.stdout)

    def test_missing_cleanup_or_monitor_is_invalid(self):
        for name in ("metrics.jsonl.cleanup.json", "peer-monitor.jsonl"):
            with self.subTest(name=name):
                self.write_case()
                (self.root / name).unlink()
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(json.loads(result.stdout)["status"], "INVALID")

    def test_malformed_metrics_and_impossible_counts_are_invalid(self):
        for update in (
            lambda row: row.update(sent="1000"),
            lambda row: row.update(sent=0, received=0, payload_bytes=0, received_by_size=[0, 0, 0]),
            lambda row: row.update(received=1001),
            lambda row: row.update(late_responses=1000),
            lambda row: row.update(p99_ns=0),
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_rows(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(json.loads(result.stdout)["status"], "INVALID")

    def test_peer_echo_must_corroborate_matched_replies(self):
        def low_peer_counts(row):
            value = row["echo_stats"]["sent"] // 1_000
            row["echo_stats"].update(received=value, sent=value)

        for update in (
            lambda row: row["echo_stats"].update(received=0, sent=0),
            low_peer_counts,
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_monitor(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertIn("cannot corroborate", result.stdout)

    def test_straddling_or_incomplete_monitor_bounds_are_invalid(self):
        self.write_case(windows=1)
        rows = [json.loads(line) for line in (self.root / "metrics.jsonl").read_text(encoding="utf-8").splitlines()]
        rows[0]["started_at"] = iso(BASE)
        rows[0]["finished_at"] = iso(BASE + dt.timedelta(seconds=3))
        (self.root / "metrics.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)

        self.write_case()
        path = self.root / "peer-monitor.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        first_start = dt.datetime.fromisoformat(json.loads(
            (self.root / "metrics.jsonl").read_text(encoding="utf-8").splitlines()[0]
        )["started_at"].replace("Z", "+00:00"))
        rows = [row for row in rows if dt.datetime.fromisoformat(row["finished_at"].replace("Z", "+00:00")) >
                first_start + dt.timedelta(seconds=1)]
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_monitor_duration_and_clock_consistency_are_checked(self):
        for update in (
            lambda row: row.update(elapsed_ns=(row["sample"] - 2) * 1_000_000_000) if row["sample"] == 5 else None,
            lambda row: row.update(utc=iso(BASE + dt.timedelta(seconds=100))) if row["sample"] == 5 else None,
            lambda row: row.update(interval_seconds=6.0) if row["sample"] == 5 else None,
            lambda row: row.pop("elapsed_ns") if row["sample"] == 5 else None,
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_monitor(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)

        self.write_case(windows=1)
        rows = [json.loads(line) for line in (self.root / "metrics.jsonl").read_text(encoding="utf-8").splitlines()]
        rows[0]["seconds"] = 5.0
        (self.root / "metrics.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("reported window duration", result.stdout)

        self.write_case(windows=1)
        rows = [json.loads(line) for line in (self.root / "metrics.jsonl").read_text(encoding="utf-8").splitlines()]
        started = dt.datetime.fromisoformat(rows[0]["started_at"].replace("Z", "+00:00"))
        rows[0]["finished_at"] = iso(started + dt.timedelta(seconds=2))
        (self.root / "metrics.jsonl").write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("shorter than configured", result.stdout)

    def test_peer_socket_or_tun_discontinuity_is_invalid(self):
        for update in (
            lambda row: row["sockets"]["openvpn"].update(inode=999) if row["sample"] == 5 else None,
            lambda row: row["sockets"]["echo"].update(epoch=1) if row["sample"] == 5 else None,
            lambda row: row.update(tun_ifindex=6) if row["sample"] == 5 else None,
            lambda row: row.update(discontinuities=["openvpn_socket_changed"]) if row["sample"] == 5 else None,
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_monitor(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(json.loads(result.stdout)["status"], "INVALID")

    def test_counter_reset_and_missing_sample_are_invalid(self):
        for update in (
            lambda row: row["sockets"]["openvpn"].update(d=0) if row["sample"] == 5 else None,
            lambda row: row["udp"].update(RcvbufErrors=0) if row["sample"] == 5 else None,
            lambda row: row["echo_stats"].update(sent=0) if row["sample"] == 5 else None,
            lambda row: row.update(sample=7) if row["sample"] == 5 else None,
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_monitor(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(json.loads(result.stdout)["status"], "INVALID")

    def test_duplicate_monitor_timestamp_is_invalid(self):
        path = self.root / "peer-monitor.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        rows[5]["utc"] = rows[4]["utc"]
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)

    def test_missing_mandatory_monitor_metric_is_invalid(self):
        for update in (
            lambda row: row.update(udp=None) if row["sample"] == 5 else None,
            lambda row: row.update(process={"openvpn": None, "echo": None}) if row["sample"] == 5 else None,
            lambda row: row.update(echo_stats=None) if row["sample"] == 5 else None,
            lambda row: row.update(sockets={"openvpn": None, "echo": None}) if row["sample"] == 5 else None,
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_monitor(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_missing_optional_diagnostics_does_not_create_a_false_invalid(self):
        self.rewrite_monitor(lambda row: row.update(
            pressure_cpu=None, cpu=None, softnet=None,
            optional_missing=["pressure_cpu_unavailable", "cpu_unavailable", "softnet_unavailable"],
        ))
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "PASS_SHORT")
        self.assertIsNone(report["peer"]["windows"][0]["softnet"])
        self.assertIsNone(report["peer"]["windows"][0]["cpu_steal"])

    def test_echo_failure_or_unbalanced_counters_is_invalid(self):
        for update in (
            lambda row: row["echo_stats"].update(fatal="ENETUNREACH") if row["sample"] == 5 else None,
            lambda row: row["echo_stats"].update(sent=0) if row["sample"] == 5 else None,
            lambda row: row["echo_stats"].update(updated_at=iso(BASE + dt.timedelta(seconds=100))) if row["sample"] == 5 else None,
            lambda row: row["echo_stats"].update(exited=True) if row["sample"] == 5 else None,
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_monitor(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_echo_endpoint_and_namespace_are_bound_to_the_workload(self):
        self.rewrite_json("metrics.jsonl.environment.json", echo_addr="10.88.0.1:26619")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("workload endpoint", result.stdout)

        self.write_case()
        def move_endpoint(row):
            row["sockets"]["echo"]["local"] = "10.88.0.1:26619"
            row["echo_stats"]["bind"] = "10.88.0.1:26619"
        self.rewrite_monitor(move_endpoint)
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)

        self.write_case()
        def move_namespace(row):
            row["sockets"]["echo"]["namespace"] = "net:[999]"
            row["process"]["echo"]["namespace"] = "net:[999]"
        self.rewrite_monitor(move_namespace)
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("namespace", result.stdout)

    def test_post_status_search_uses_later_fresh_sample(self):
        path = self.root / "peer-monitor.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        metric_rows = [json.loads(line) for line in (self.root / "metrics.jsonl").read_text(encoding="utf-8").splitlines()]
        last_finish = dt.datetime.fromisoformat(metric_rows[-1]["finished_at"].replace("Z", "+00:00"))
        eligible = [index for index, row in enumerate(rows)
                    if dt.datetime.fromisoformat(row["utc"].replace("Z", "+00:00")) >= last_finish + dt.timedelta(seconds=1)]
        self.assertTrue(eligible)
        rows[eligible[0]]["echo_stats"]["updated_at"] = iso(BASE)
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)

        for index in eligible:
            rows[index]["echo_stats"]["updated_at"] = iso(BASE)
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("post-measurement", result.stdout)

    def test_client_udp_sequence_reset_reports_null(self):
        values = iter((100, 0, 150))
        self.rewrite_rows(lambda row: row.update(kernel_udp_input_errors=next(values)))
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNone(json.loads(result.stdout)["aggregate"]["kernel_udp_input_errors"])

    def test_optional_per_core_resets_are_not_masked(self):
        softnet = [
            {"softnet": [{"cpu": 0, "dropped": 10, "time_squeeze": 1},
                         {"cpu": 1, "dropped": 10, "time_squeeze": 1}]},
            {"softnet": [{"cpu": 0, "dropped": 0, "time_squeeze": 0},
                         {"cpu": 1, "dropped": 20, "time_squeeze": 2}]},
            {"softnet": [{"cpu": 0, "dropped": 5, "time_squeeze": 1},
                         {"cpu": 1, "dropped": 30, "time_squeeze": 3}]},
        ]
        self.assertIsNone(check_external_load.optional_softnet_delta(softnet, 0, 2, []))
        cpus = [
            {"cpu": {"cpu0": {"steal": 10}, "cpu1": {"steal": 10}}},
            {"cpu": {"cpu0": {"steal": 0}, "cpu1": {"steal": 20}}},
            {"cpu": {"cpu0": {"steal": 5}, "cpu1": {"steal": 30}}},
        ]
        self.assertIsNone(check_external_load.optional_cpu_steal_delta(cpus, 0, 2, []))

    def test_new_drop_schema_and_historical_compatibility(self):
        fields = ("early_rekey_drops", "packet_drops", "invalid_payload_drops", "oversized_payload_drops",
                  "ipv6_policy_drops", "fragment_rejected_drops", "fragment_expired_drops",
                  "fragment_overflow_drops", "control_lane_overflow", "transport_short_buffer", "transport_oversize", "transport_empty", "malformed_header", "unexpected_data_format")
        self.rewrite_json("metrics.jsonl.environment.json", drop_schema=1)
        self.rewrite_rows(lambda row: row.update(drop_schema=1, drop_resets=0, **{field: 0 for field in fields}))
        self.assertEqual(self.run_gate().returncode, 0)
        self.rewrite_rows(lambda row: row.update(fragment_expired_drops=1))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("unexpected packet drops", result.stdout)
        self.rewrite_rows(lambda row: row.update(fragment_expired_drops=0))
        self.rewrite_rows(lambda row: row.pop("packet_drops"))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("packet_drops", result.stdout)

        self.write_case()
        self.rewrite_json("metrics.jsonl.environment.json", drop_schema=0)
        self.rewrite_rows(lambda row: row.update(drop_schema=0))
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["drop_evidence"]["coverage"], "legacy-unavailable")

        self.write_case()
        self.rewrite_json("metrics.jsonl.environment.json", drop_schema=None)
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("drop_schema", result.stdout)

        self.write_case()
        self.rewrite_json("metrics.jsonl.environment.json", drop_schema=1)
        self.rewrite_rows(lambda row: row.update(drop_schema=True, drop_resets=0,
                                                 **{field: 0 for field in fields}))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("drop_schema", result.stdout)

        self.write_case()
        self.assertEqual(self.run_gate().returncode, 0)

    def test_each_drop_reason_invalidates_qualification(self):
        fields = ("early_rekey_drops", "packet_drops", "invalid_payload_drops", "oversized_payload_drops",
                  "ipv6_policy_drops", "fragment_rejected_drops", "fragment_expired_drops",
                  "fragment_overflow_drops", "control_lane_overflow", "transport_short_buffer",
                  "transport_oversize", "transport_empty", "malformed_header", "unexpected_data_format")
        for field in fields:
            with self.subTest(field=field):
                self.write_case()
                self.rewrite_json("metrics.jsonl.environment.json", drop_schema=1)
                self.rewrite_rows(lambda row: row.update(
                    drop_schema=1, drop_resets=0, **{name: 1 if name == field else 0 for name in fields}))
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("unexpected packet drops", result.stdout)

    def stage_case(self, updates=None):
        self.write_case()
        self.rewrite_json("metrics.jsonl.environment.json", drop_schema=0, stage_schema=1)
        fields = stage_fields()
        if updates is not None:
            fields.update(updates)
        self.rewrite_rows(lambda row: row.update(**fields))

    def test_stage_schema_and_injected_harness_failures(self):
        self.stage_case()
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stdout)
        report = json.loads(result.stdout)
        self.assertEqual(report["aggregate"]["stage_evidence"]["coverage"], "fields-present")
        self.assertEqual(report["aggregate"]["stage_evidence"]["attribution"], "diagnostic-unreconciled")

        self.write_case()
        self.rewrite_json("metrics.jsonl.environment.json", drop_schema=0, stage_schema=1)
        fields = stage_fields()
        fields.pop("write_errors")
        self.rewrite_rows(lambda row: row.update(**fields))
        self.assertIn("missing write_errors", self.run_gate().stdout)

        self.write_case()
        self.rewrite_json("metrics.jsonl.environment.json", drop_schema=0, stage_schema=1)
        fields = stage_fields()
        fields.pop("stage_schema")
        self.rewrite_rows(lambda row: row.update(**fields))
        self.assertIn("missing row stage_schema", self.run_gate().stdout)

        for field, value in (("write_accepted", 999), ("unmatched_after_drain", 0),
                             ("write_errors", 1), ("read_errors", 1), ("queue_drops", 1),
                             ("pending_cap_rejections", 1), ("stage_resets", 1), ("cap_hits", 1)):
            with self.subTest(field=field):
                self.stage_case({field: value})
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertNotIn("Traceback", result.stderr)

        self.stage_case({"session_write_successes": 0, "delivered_to_application": 0})
        self.assertIn("no logical forwarding or delivery", self.run_gate().stdout)

        self.stage_case()
        path = self.root / "metrics.jsonl"
        rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        for row in rows:
            for key in ("stage_schema", "stage_resets", *STAGE_FIELDS):
                row.pop(key, None)
        path.write_text("".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8")
        self.assertIn("missing row stage_schema", self.run_gate().stdout)

        self.stage_case()
        environment_path = self.root / "metrics.jsonl.environment.json"
        environment = json.loads(environment_path.read_text(encoding="utf-8"))
        environment.pop("stage_schema")
        environment_path.write_text(json.dumps(environment), encoding="utf-8")
        self.assertIn("explicit run-level stage_schema", self.run_gate().stdout)

        for bad in (True, 1.0, "1", None, 0, 2):
            self.write_case()
            self.rewrite_json("metrics.jsonl.environment.json", drop_schema=0, stage_schema=bad)
            self.rewrite_rows(lambda row: row.update(**stage_fields()))
            self.assertIn("invalid external stage_schema", self.run_gate().stdout)

        for bad in (True, 1.0, "1", None, 0):
            self.stage_case()
            self.rewrite_rows(lambda row: row.update(stage_schema=bad))
            self.assertIn("invalid row stage_schema", self.run_gate().stdout)

    def test_source_mismatch_and_dirty_tree_are_invalid(self):
        self.rewrite_json("metrics.jsonl.environment.json", source=dict(SOURCE, dirty=True))
        self.rewrite_json("run.json", source=dict(SOURCE, dirty=True))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("dirty", result.stdout)

        self.write_case()
        self.rewrite_json("run.json", source=dict(SOURCE, commit="e" * 40))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("source does not match", result.stdout)

    def test_fractional_manifest_boundary_and_run_id_mismatch(self):
        rows = [json.loads(line) for line in (self.root / "metrics.jsonl").read_text(encoding="utf-8").splitlines()]
        last_finish = dt.datetime.fromisoformat(rows[-1]["finished_at"].replace("Z", "+00:00"))
        self.rewrite_json("run.json", finished_at=iso(last_finish - dt.timedelta(milliseconds=1)))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.rewrite_json("run.json", finished_at=iso(last_finish))
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)

        self.write_case()
        self.rewrite_json("run.json", run_id="different-run")
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("run_id", result.stdout)

        self.write_case()
        self.rewrite_rows(lambda row: row.update(run_id="different-run"))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)

        self.write_case()
        self.rewrite_json("metrics.jsonl.environment.json", run_id=None)
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("run_id", result.stdout)

    def test_result_file_is_written(self):
        result_path = self.root / "qualification.json"
        result = self.run_gate("--write-result", str(result_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "PASS_SHORT")


@unittest.skipIf(os.name == "nt", "the lab wrapper is a Linux shell entrypoint")
class ExternalWrapperContractTest(unittest.TestCase):
    def test_wrapper_produces_the_sidecar_consumed_by_the_gate(self):
        repository = Path(__file__).resolve().parents[1]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            checkout = root / "checkout"
            (checkout / "tests" / "interop").mkdir(parents=True)
            (checkout / "go.mod").write_text("module contract\n", encoding="utf-8")
            (checkout / "tests" / "interop" / "native_load_test.go").write_text("package interop\n", encoding="utf-8")
            (checkout / "tests" / "interop" / "external_load_test.go").write_text("package interop\n", encoding="utf-8")
            profile = checkout / "private.ovpn"
            profile.write_text("client\n", encoding="utf-8")
            subprocess.run(["git", "init", "-q"], cwd=checkout, check=True)
            subprocess.run(["git", "config", "user.email", "contract@example.invalid"], cwd=checkout, check=True)
            subprocess.run(["git", "config", "user.name", "contract"], cwd=checkout, check=True)
            subprocess.run(["git", "add", "."], cwd=checkout, check=True)
            subprocess.run(["git", "commit", "-qm", "contract"], cwd=checkout, check=True)

            fake_bin = root / "bin"
            fake_bin.mkdir()
            fake_go = fake_bin / "go"
            fake_go.write_text('''#!/usr/bin/env python3
import datetime as dt
import json
import os
import time
from pathlib import Path

out = Path(os.environ["OPENVPN_LOAD_JSON"])
run_id = os.environ["OPENVPN_LOAD_RUN_ID"]
now = dt.datetime.now(dt.timezone.utc)
def iso(value):
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")
start, finish = now, now + dt.timedelta(seconds=3)
source = {
    "commit": os.environ["OPENVPN_LOAD_SOURCE_COMMIT"],
    "dirty": os.environ["OPENVPN_LOAD_SOURCE_DIRTY"] == "true",
    "native_load_test_sha256": os.environ["OPENVPN_LOAD_NATIVE_HASH"],
    "external_load_test_sha256": os.environ["OPENVPN_LOAD_EXTERNAL_HASH"],
    "profile_sha256": os.environ["OPENVPN_LOAD_PROFILE_HASH"],
}
environment = {
    "schema": 1, "run_id": run_id, "started_at": iso(now), "network": "udp",
    "echo_addr": os.environ["OPENVPN_LOAD_ECHO_ADDR"],
    "workload": "mixed", "sessions": 1, "window_seconds": 3, "windows": 1,
    "warmup_seconds": 0, "rekey_seconds": 0, "batch": 4, "pause_us": 0,
    "source": source,
}
row = {
    "window": 1, "run_id": run_id, "network": "udp", "workload": "mixed",
    "sessions": 1, "window_packets": 4, "configured_seconds": 3,
    "warmup_seconds": 0, "expected_windows": 1, "pause_us": 0,
    "restart_every": 0, "rekey_seconds": 0, "late_response_grace_ms": 1000,
    "managed": False, "started_at": iso(start), "finished_at": iso(finish),
    "seconds": 3.01, "sent": 1000, "received": 990, "late_responses": 0,
    "unmatched_after_drain": 10, "payload_bytes": 990 * 36,
    "received_by_size": [990, 0, 0], "p50_ns": 100000, "p95_ns": 150000,
    "p99_ns": 200000, "driver_cpu_seconds": 1.0, "driver_allocations": 10,
    "driver_allocated_bytes": 100, "heap_bytes": 8 << 20, "stack_bytes": 1 << 20,
    "rss_bytes": 16 << 20, "gc_cycles": 0, "gc_pause_ns": 0, "goroutines": 10,
    "fds": 16, "queue_drops": 0, "queue_high_water": 0, "connections": 1,
    "recent_rekeys": 0, "silent_tunnels": 0, "failed_tunnels": 0,
    "min_tunnel_echoes": 990, "max_tunnel_echoes": 990,
    "kernel_udp_input_errors": 0, "kernel_udp_receive_buffer_errors": 0,
    "kernel_udp_send_buffer_errors": 0,
}
(out.parent / "metrics.jsonl.environment.json").write_text(json.dumps(environment), encoding="utf-8")
out.write_text(json.dumps(row) + "\\n", encoding="utf-8")
(out.parent / "metrics.jsonl.cleanup.json").write_text(json.dumps({
    "initial": {"heap_bytes": 1, "stack_bytes": 1, "rss_bytes": 1, "fds": 5, "goroutines": 2},
    "after_cleanup": {"heap_bytes": 1, "stack_bytes": 1, "rss_bytes": 1, "fds": 5, "goroutines": 2},
}), encoding="utf-8")
time.sleep(3.1)
''', encoding="utf-8")
            fake_go.chmod(0o755)
            out = root / "evidence"
            environment = dict(os.environ)
            environment.update({
                "PATH": str(fake_bin) + os.pathsep + environment.get("PATH", ""),
                "GOTOOLCHAIN": "local",
                "OVPN_EXTERNAL_PROFILE": str(profile),
                "OPENVPN_LOAD_ECHO_ADDR": "10.77.0.1:26619",
                "OPENVPN_LOAD_RUN_ID": "contract-run",
                "OPENVPN_LOAD_WINDOWS": "01",
                "OPENVPN_LOAD_SECONDS": "3",
                "OPENVPN_LOAD_WARMUP": "0",
                "OPENVPN_LOAD_WALL_SECONDS": "60",
            })
            result = subprocess.run(["bash", str(repository / "tests" / "interop" / "external-load.sh"), str(out)],
                                    cwd=checkout, env=environment, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((out / "metrics.jsonl.environment.json").is_file())
            self.assertFalse((out / "environment.json").exists())
            row = json.loads((out / "metrics.jsonl").read_text(encoding="utf-8").splitlines()[0])
            start = dt.datetime.fromisoformat(row["started_at"].replace("Z", "+00:00"))
            finish = dt.datetime.fromisoformat(row["finished_at"].replace("Z", "+00:00"))
            samples = []
            for index in range(1, 12):
                sampled = start - dt.timedelta(seconds=5) + dt.timedelta(seconds=index)
                value = index - 1
                samples.append({
                    "schema": 1, "run_id": "contract-run", "sample": index,
                    "namespace": "net:[1]",
                    "utc": iso(sampled), "finished_at": iso(sampled + dt.timedelta(milliseconds=10)),
                    "elapsed_ns": value * 1_000_000_000, "interval_seconds": 1.0,
                    "sockets": {
                        "openvpn": {"local": "0.0.0.0:1194", "pid": 101, "pid_start_ticks": 1001,
                                    "inode": 111, "namespace": "net:[1]", "rb": 8 << 20,
                                    "r": 0, "d": value * 10, "epoch": 0},
                        "echo": {"local": "10.77.0.1:26619", "pid": 202, "pid_start_ticks": 2002,
                                 "inode": 222, "namespace": "net:[1]", "rb": 8 << 20,
                                 "r": 0, "d": value * 5, "epoch": 0},
                    },
                    "udp": {"InDatagrams": value * 100, "InErrors": value, "RcvbufErrors": value,
                            "SndbufErrors": value, "NoPorts": value},
                    "cpu": None, "pressure_cpu": None, "softnet": None,
                    "interfaces": {"tun0": {"ifindex": 5, "rx_packets": value, "tx_packets": value,
                                             "rx_bytes": value, "tx_bytes": value, "rx_errors": 0,
                                             "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0}},
                    "tun": "tun0", "tun_ifindex": 5, "nic": None,
                    "process": {
                        "openvpn": {"pid": 101, "start_ticks": 1001, "cpu_ticks": value,
                                    "rss_bytes": 1 << 20, "namespace": "net:[1]"},
                        "echo": {"pid": 202, "start_ticks": 2002, "cpu_ticks": value,
                                 "rss_bytes": 1 << 20, "namespace": "net:[1]"},
                    },
                    "echo_stats": {"schema": 1, "run_id": "contract-run", "pid": 202,
                                   "started_at": iso(start - dt.timedelta(seconds=5)),
                                   "updated_at": iso(sampled), "bind": "10.77.0.1:26619",
                                   "rcvbuf": 8 << 20, "sndbuf": 8 << 20, "received": value * 10_000,
                                   "rejected": 0, "sent": value * 10_000, "send_errors_total": 0,
                                   "send_errors": {}, "recv_errors_total": 0, "recv_errors": {},
                                   "last_error": None, "last_error_at": None, "fatal": None,
                                   "exited": False},
                    "discontinuities": [], "optional_missing": ["cpu_unavailable",
                        "pressure_cpu_unavailable", "softnet_unavailable"], "errors": [],
                })
            (out / "peer-monitor.jsonl").write_text(
                "".join(json.dumps(sample) + "\n" for sample in samples), encoding="utf-8")
            gate = subprocess.run([
                sys.executable, str(repository / "tools" / "check_external_load.py"), str(out),
                "--max-loss-ppm", "10000",
            ], capture_output=True, text=True, check=False)
            self.assertEqual(gate.returncode, 0, gate.stdout + gate.stderr)
            self.assertEqual(json.loads(gate.stdout)["status"], "PASS_SHORT")


if __name__ == "__main__":
    unittest.main()
