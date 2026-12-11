import copy
import datetime as dt
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_external_load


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
        (self.root / "environment.json").write_text(json.dumps(settings), encoding="utf-8")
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
            "finished_at": iso(BASE + dt.timedelta(seconds=30)),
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
                "utc": iso(sampled),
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
                    "openvpn": {"pid": 101, "start_ticks": 1001, "cpu_ticks": value * 7, "rss_bytes": 1 << 20},
                    "echo": {"pid": 202, "start_ticks": 2002, "cpu_ticks": value * 3, "rss_bytes": 1 << 20},
                },
                "echo_stats": {
                    "schema": 1, "run_id": RUN_ID, "pid": 202, "started_at": iso(BASE),
                    "updated_at": iso(sampled), "bind": "10.77.0.1:26619",
                    "rcvbuf": 8 << 20, "sndbuf": 8 << 20,
                    "received": value * 10, "rejected": 0, "sent": value * 10,
                    "send_errors_total": 0, "send_errors": {}, "recv_errors_total": 0,
                    "recv_errors": {}, "last_error": None, "last_error_at": None,
                    "fatal": None, "exited": False,
                },
                "discontinuities": [],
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
        self.assertIn("test exited with status 124", result.stdout)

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
            lambda row: row.update(pressure_cpu=None) if row["sample"] == 5 else None,
            lambda row: row.update(process={"openvpn": None, "echo": None}) if row["sample"] == 5 else None,
            lambda row: row.update(echo_stats=None) if row["sample"] == 5 else None,
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_monitor(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_echo_failure_or_unbalanced_counters_is_invalid(self):
        for update in (
            lambda row: row["echo_stats"].update(fatal="ENETUNREACH") if row["sample"] == 5 else None,
            lambda row: row["echo_stats"].update(sent=0) if row["sample"] == 5 else None,
            lambda row: row["echo_stats"].update(updated_at=iso(BASE)) if row["sample"] == 20 else None,
        ):
            with self.subTest(update=update):
                self.write_case()
                self.rewrite_monitor(update)
                result = self.run_gate()
                self.assertEqual(result.returncode, 2, result.stderr)

    def test_source_mismatch_and_dirty_tree_are_invalid(self):
        self.rewrite_json("environment.json", source=dict(SOURCE, dirty=True))
        self.rewrite_json("run.json", source=dict(SOURCE, dirty=True))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("dirty", result.stdout)

        self.write_case()
        self.rewrite_json("run.json", source=dict(SOURCE, commit="e" * 40))
        result = self.run_gate()
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("source does not match", result.stdout)

    def test_result_file_is_written(self):
        result_path = self.root / "qualification.json"
        result = self.run_gate("--write-result", str(result_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "PASS_SHORT")


if __name__ == "__main__":
    unittest.main()
