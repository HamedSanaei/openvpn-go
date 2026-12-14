import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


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
        "late_responses": 0, "unmatched_after_drain": sent - received, "queue_drops": 0,
    }


class NativeLoadGateTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.baseline = self.root / "baseline"
        self.candidate = self.root / "candidate"
        for directory in (self.baseline, self.candidate):
            directory.mkdir()
            (directory / "environment.json").write_text(json.dumps({
                "schema": 2, "dirty": False, "system": {"profiled": False, "runner": "synthetic"},
            }))
            self.write_constraints(directory)
            self.write_samples(directory)

    def write_constraints(self, directory, **changes):
        participant = {"nice": 0, "scheduler": 0, "affinity": [0, 1],
                       "quota_period_us": [[200000, 100000]], "cpuset_effective": "0-1"}
        constraints = {"driver": participant, "peer": dict(participant, **changes)}
        (directory / "metrics.jsonl.constraints.json").write_text(json.dumps(constraints))

    def write_samples(self, directory, count=3, *, latency=200_000, cpu=1, managed=None, **updates):
        sample = {
            "network": "udp", "workload": "mixed", "sessions": 64,
            "window_packets": 4, "configured_seconds": 3, "warmup_seconds": 1,
            "expected_windows": 3, "restart_every": 0, "rekey_seconds": 0, "pause_us": 0,
            "seconds": 3, "sent": 1000, "received": 999, "payload_bytes": 700_000,
            "driver_cpu_seconds": cpu, "p99_ns": latency, "failed_tunnels": 0,
            "silent_tunnels": 0, "rss_bytes": 16 << 20, "fds": 16,
        }
        if managed is not None:
            sample["managed"] = managed
        sample.update(updates)
        (directory / "metrics.jsonl").write_text("".join(
            json.dumps(dict(sample, window=i)) + "\n" for i in range(1, count + 1)
        ))
        marker = directory / "metrics.jsonl.drop-schema.json"
        declaration = {}
        if "drop_schema" in sample:
            declaration["schema"] = sample["drop_schema"]
        if "stage_schema" in sample:
            declaration["stage_schema"] = sample["stage_schema"]
        if declaration:
            marker.write_text(json.dumps(declaration))
        elif marker.exists():
            marker.unlink()

    def run_gate(self, *options):
        return subprocess.run([
            sys.executable, str(Path(__file__).with_name("check_native_load.py")),
            str(self.baseline), str(self.candidate), "--max-loss-ppm", "2000",
            *options,
        ], capture_output=True, text=True, check=False)

    def set_sent_counts(self, directory, *counts):
        path = directory / "metrics.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        for row, sent in zip(rows, counts, strict=True):
            row["sent"] = sent
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))

    def test_comparable_samples_pass(self):
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["candidate"]["p99_ns"]["samples"], 3)

    def test_scheduler_nice_and_cgroup_constraints_are_compared(self):
        for change in ({"nice": 5}, {"scheduler": 3}, {"affinity": [0]},
                       {"quota_period_us": []}, {"cpuset_effective": "0"}):
            with self.subTest(change=change):
                self.write_constraints(self.candidate, **change)
                result = self.run_gate()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("settings or workload differ", result.stderr)

    def test_legacy_and_missing_scheduling_metadata_fail(self):
        path = self.candidate / "environment.json"
        metadata = json.loads(path.read_text())
        path.write_text(json.dumps(dict(metadata, schema=1)))
        self.assertIn("requires scheduling metadata schema 2", self.run_gate().stderr)
        path.write_text(json.dumps(metadata))
        (self.candidate / "metrics.jsonl.constraints.json").write_text("{}")
        self.assertIn("missing native-load participant", self.run_gate().stderr)

    def test_missing_sample_fails(self):
        self.write_samples(self.candidate, count=2)
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("complete sample set", result.stderr)

    def test_nonfinite_sample_fails(self):
        self.write_samples(self.candidate, cpu=float("nan"))
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid driver_cpu_seconds", result.stderr)

    def test_latency_regression_fails(self):
        self.write_samples(self.candidate, latency=240_000)
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("p99_ns", result.stderr)

    def test_managed_and_direct_samples_are_not_comparable(self):
        self.write_samples(self.candidate, managed=True)
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("workload differ", result.stderr)

    def test_fixed_payload_cannot_be_inflated(self):
        self.write_samples(self.baseline, workload="1400", payload_bytes=999 * 1372)
        self.write_samples(self.candidate, workload="1400", payload_bytes=999 * 2744, cpu=2)
        result = self.run_gate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("fixed packet workload", result.stderr)

    def test_all_supported_workloads_pass_with_exact_histograms(self):
        for workload, bins in [
            ("64", [999, 0, 0]), ("256", [0, 999, 0]), ("1400", [0, 0, 999]),
            ("mixed", [199, 300, 500]),
        ]:
            with self.subTest(workload=workload):
                octets = sum(n * payload for n, payload in zip(bins, [36, 228, 1372]))
                for directory in (self.baseline, self.candidate):
                    self.write_samples(directory, workload=workload, payload_bytes=octets, received_by_size=bins)
                result = self.run_gate()
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_inconsistent_samples_fail(self):
        for sample in [
            {"received": 998.5}, {"sent": True}, {"sessions": "64"}, {"workload": "1550"},
            {"expected_windows": True}, {"window_packets": 9}, {"received_by_size": [True, 0, 998]},
            {"received_by_size": [1, 0, 998]}, {"received_by_size": [1, 0, 999]},
            {"workload": "mixed", "payload_bytes": 999 * 1372 + 1},
            {"driver_cpu_seconds": 1.7e308, "payload_bytes": 999 * 36},
            {"seconds": 1.7e308, "driver_cpu_seconds": 5e-324, "payload_bytes": 999 * 1372},
        ]:
            with self.subTest(sample=sample):
                self.write_samples(self.candidate, **sample)
                result = self.run_gate()
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Traceback", result.stderr)

    def test_explicit_resource_ceilings(self):
        result = self.run_gate("--max-rss-bytes", str(16 << 20), "--max-fds", "16")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.write_samples(self.candidate, rss_bytes=17 << 20, fds=17)
        result = self.run_gate("--max-rss-bytes", str(16 << 20), "--max-fds", "16")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rss_bytes", result.stderr)
        self.assertIn("fds", result.stderr)

    def test_separate_window_loss_ceiling_catches_spike(self):
        for directory in (self.baseline, self.candidate):
            self.write_samples(directory, workload="1400", payload_bytes=999 * 1372)
        self.set_sent_counts(self.candidate, 1000, 1998, 1000)
        median = self.run_gate()
        self.assertEqual(median.returncode, 0, median.stderr)
        hard = self.run_gate("--max-window-loss-ppm", "2000")
        self.assertNotEqual(hard.returncode, 0)
        self.assertIn("candidate window 2 loss 500000 ppm exceeds 2000 ppm", hard.stderr)
        report = json.loads(hard.stdout)["candidate"]["loss_ppm"]
        self.assertEqual((report["median"], report["max"], report["worst_window"]), (1000, 500000, 2))

    def test_new_drop_schema_requires_complete_zero_counters(self):
        fields = ("early_rekey_drops", "packet_drops", "invalid_payload_drops", "oversized_payload_drops",
                  "ipv6_policy_drops", "fragment_rejected_drops", "fragment_expired_drops",
                  "fragment_overflow_drops", "control_lane_overflow", "transport_short_buffer", "transport_oversize", "transport_empty", "malformed_header", "unexpected_data_format")
        for directory in (self.baseline, self.candidate):
            self.write_samples(directory, drop_schema=1, drop_resets=0, **{field: 0 for field in fields})
        self.assertEqual(self.run_gate().returncode, 0)
        for field in fields:
            with self.subTest(field=field):
                self.write_samples(self.candidate, drop_schema=1, drop_resets=0, **{
                    name: 1 if name == field else 0 for name in fields})
                self.assertIn("unexpected packet drops", self.run_gate().stderr)
        self.write_samples(self.candidate, drop_schema=1, drop_resets=1,
                           **{field: 0 for field in fields})
        self.assertIn("counter reset", self.run_gate().stderr)

    def test_drop_schema_marker_is_fail_closed(self):
        fields = ("early_rekey_drops", "packet_drops", "invalid_payload_drops", "oversized_payload_drops",
                  "ipv6_policy_drops", "fragment_rejected_drops", "fragment_expired_drops",
                  "fragment_overflow_drops", "control_lane_overflow", "transport_short_buffer",
                  "transport_oversize", "transport_empty", "malformed_header", "unexpected_data_format")
        for directory in (self.baseline, self.candidate):
            self.write_samples(directory, drop_schema=1, drop_resets=0, **{field: 0 for field in fields})
        self.assertEqual(self.run_gate().returncode, 0)
        (self.candidate / "metrics.jsonl.drop-schema.json").unlink()
        self.assertIn("explicit run-level schema", self.run_gate().stderr)
        (self.candidate / "metrics.jsonl.drop-schema.json").write_text(json.dumps({"schema": 2}))
        self.assertIn("drop-schema marker", self.run_gate().stderr)
        (self.candidate / "metrics.jsonl.drop-schema.json").write_text(json.dumps({"schema": 0}))
        path = self.candidate / "metrics.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        for row in rows:
            row["drop_schema"] = 0
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        self.assertIn("legacy drop schema", self.run_gate().stderr)
        for directory in (self.baseline, self.candidate):
            self.write_samples(directory, drop_schema=1, drop_resets=0, **{field: 0 for field in fields})
        rows = [json.loads(line) for line in path.read_text().splitlines()]
        rows[0].pop("drop_resets")
        path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        self.assertIn("missing drop_resets", self.run_gate().stderr)

        for directory in (self.baseline, self.candidate):
            self.write_samples(directory, drop_schema=0)
        (self.candidate / "metrics.jsonl.drop-schema.json").unlink()
        self.assertIn("explicit run-level schema", self.run_gate().stderr)
        self.write_samples(self.baseline, drop_schema=1, drop_resets=0, **{field: 0 for field in fields})
        self.write_samples(self.candidate, drop_schema=1, drop_resets=0, **{field: 0 for field in fields})
        for bad in (True, 1.0, "1", None, 99):
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            rows[0]["drop_schema"] = bad
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            self.assertIn("invalid row drop_schema", self.run_gate().stderr)

    def test_stage_schema_requires_complete_conserved_evidence(self):
        for directory in (self.baseline, self.candidate):
            self.write_samples(directory, **stage_fields())
        self.assertEqual(self.run_gate().returncode, 0)
        report = json.loads(self.run_gate().stdout)
        self.assertEqual(report["candidate"]["stage_evidence"]["coverage"], "fields-present")
        self.assertEqual(report["candidate"]["stage_evidence"]["attribution"], "diagnostic-unreconciled")

        updates = stage_fields()
        updates.pop("write_errors")
        self.write_samples(self.candidate, **updates)
        self.assertIn("missing write_errors", self.run_gate().stderr)

        updates = stage_fields()
        updates["stage_schema"] = 0
        self.write_samples(self.candidate, **updates)
        self.assertIn("invalid run-level stage_schema", self.run_gate().stderr)

        updates = stage_fields()
        updates.pop("stage_schema")
        self.write_samples(self.candidate, **updates)
        self.assertIn("explicit run-level stage_schema", self.run_gate().stderr)

        for field, value in (("write_accepted", 999), ("unmatched_after_drain", 0),
                             ("write_errors", 1), ("read_errors", 1), ("write_canceled", 1),
                             ("read_canceled", 1), ("pending_cap_rejections", 1),
                             ("stage_resets", 1), ("queue_drops", 1), ("cap_hits", 1)):
            with self.subTest(field=field):
                updates = stage_fields()
                updates[field] = value
                self.write_samples(self.candidate, **updates)
                result = self.run_gate()
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Traceback", result.stderr)
                self.assertTrue(result.stderr or result.stdout)

        updates = stage_fields()
        updates["session_write_successes"] = 0
        updates["delivered_to_application"] = 0
        self.write_samples(self.candidate, **updates)
        self.assertIn("no logical forwarding or delivery", self.run_gate().stderr)

        for directory in (self.baseline, self.candidate):
            self.write_samples(directory, **stage_fields())
        rows = [json.loads(line) for line in (self.candidate / "metrics.jsonl").read_text().splitlines()]
        for row in rows:
            for key in ("stage_schema", "stage_resets", *STAGE_FIELDS):
                row.pop(key, None)
        (self.candidate / "metrics.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
        self.assertIn("missing row stage_schema", self.run_gate().stderr)

        self.write_samples(self.candidate, **stage_fields())
        rows = [json.loads(line) for line in (self.candidate / "metrics.jsonl").read_text().splitlines()]
        rows[0] = {key: value for key, value in rows[0].items()
                   if key not in ("stage_schema", "stage_resets", *STAGE_FIELDS)}
        (self.candidate / "metrics.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
        self.assertIn("missing row stage_schema", self.run_gate().stderr)

        self.write_samples(self.candidate, **stage_fields())
        marker = self.candidate / "metrics.jsonl.drop-schema.json"
        declaration = json.loads(marker.read_text())
        declaration.pop("stage_schema")
        marker.write_text(json.dumps(declaration))
        self.assertIn("explicit run-level stage_schema", self.run_gate().stderr)

        for bad in (True, 1.0, "1", None, 0, 2):
            self.write_samples(self.candidate, **stage_fields())
            declaration = json.loads(marker.read_text())
            declaration["stage_schema"] = bad
            marker.write_text(json.dumps(declaration))
            self.assertIn("invalid run-level stage_schema", self.run_gate().stderr)

        for bad in (True, 1.0, "1", None, 0):
            self.write_samples(self.candidate, **stage_fields())
            marker.write_text(json.dumps({"schema": 0, "stage_schema": 1}))
            rows = [json.loads(line) for line in (self.candidate / "metrics.jsonl").read_text().splitlines()]
            rows[0]["stage_schema"] = bad
            (self.candidate / "metrics.jsonl").write_text("".join(json.dumps(row) + "\n" for row in rows))
            self.assertIn("invalid row stage_schema", self.run_gate().stderr)

        for directory in (self.baseline, self.candidate):
            self.write_samples(directory)
        self.write_samples(self.candidate, cap_hits=1)
        self.assertIn("pending safety ceiling", self.run_gate().stderr)

    def test_historical_baseline_can_compare_common_metrics(self):
        fields = ("early_rekey_drops", "packet_drops", "invalid_payload_drops", "oversized_payload_drops",
                  "ipv6_policy_drops", "fragment_rejected_drops", "fragment_expired_drops",
                  "fragment_overflow_drops", "control_lane_overflow", "transport_short_buffer",
                  "transport_oversize", "transport_empty", "malformed_header", "unexpected_data_format")
        self.write_samples(self.baseline, drop_schema=0)
        self.write_samples(self.candidate, drop_schema=1, drop_resets=0, **{field: 0 for field in fields})
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["candidate"]["drop_evidence"]["coverage"], "full")
        self.assertEqual(json.loads(result.stdout)["baseline"]["drop_evidence"]["coverage"], "legacy-unavailable")

    def test_historical_samples_without_drop_schema_remain_compatible(self):
        self.assertEqual(self.run_gate().returncode, 0)
        for directory in (self.baseline, self.candidate):
            self.write_samples(directory, drop_schema=1, drop_resets=0,
                               **{field: 0 for field in (
                                   "early_rekey_drops", "packet_drops", "invalid_payload_drops",
                                   "oversized_payload_drops", "ipv6_policy_drops",
                                   "fragment_rejected_drops", "fragment_expired_drops",
                                   "fragment_overflow_drops", "control_lane_overflow", "transport_short_buffer", "transport_oversize", "transport_empty", "malformed_header", "unexpected_data_format")})
            path = directory / "metrics.jsonl"
            rows = [json.loads(line) for line in path.read_text().splitlines()]
            rows[0].pop("invalid_payload_drops")
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            self.assertIn("invalid_payload_drops", self.run_gate().stderr)
            rows[0]["invalid_payload_drops"] = 0
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))

    def test_window_loss_boundary_and_unequal_packet_counts(self):
        self.set_sent_counts(self.baseline, 999, 1000, 1000)
        self.set_sent_counts(self.candidate, 999, 999, 1000)
        exact = self.run_gate("--max-window-loss-ppm", "1000")
        self.assertEqual(exact.returncode, 0, exact.stderr)
        below = self.run_gate("--max-window-loss-ppm", "999")
        self.assertNotEqual(below.returncode, 0)
        self.assertIn("baseline window 2 loss 1000 ppm", below.stderr)
        self.assertIn("candidate window 3 loss 1000 ppm", below.stderr)
        for directory in (self.baseline, self.candidate):
            self.set_sent_counts(directory, 999, 999, 999)
        zero = self.run_gate("--max-window-loss-ppm", "0")
        self.assertEqual(zero.returncode, 0, zero.stderr)


if __name__ == "__main__":
    unittest.main()
