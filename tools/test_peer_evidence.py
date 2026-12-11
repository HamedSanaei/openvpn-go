import errno
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests" / "interop"))

import peer_evidence


def read_status(path):
    for _ in range(100):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            time.sleep(0.01)
    raise AssertionError("echo status was not readable")


class FakeSocket:
    def __init__(self, error=None):
        self.error = error
        self.sent = []

    def sendto(self, payload, source):
        if self.error is not None:
            raise OSError(self.error, "injected")
        self.sent.append((payload, source))


class PeerEvidenceTest(unittest.TestCase):
    def test_ss_parser_keeps_socket_identity_and_skmem(self):
        text = """State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
UNCONN 0 0 0.0.0.0:1194 0.0.0.0:* users:(("openvpn",pid=123,fd=6)) skmem:(r0,rb8388608,t0,tb212992,f4096,w0,o0,bl0,d4) ino:999
UNCONN 0 0 10.77.0.1:26619 0.0.0.0:* users:(("python3",pid=456,fd=3)) skmem:(r0,rb8388608,t0,tb212992,f4096,w0,o0,bl0,d7) ino:888
"""
        rows = peer_evidence.parse_ss(text)
        self.assertEqual(len(rows), 2)
        openvpn = peer_evidence.select_socket(rows, 1194, 123)
        self.assertEqual(openvpn["inode"], 999)
        self.assertEqual(openvpn["skmem"], {
            "r": 0, "rb": 8388608, "t": 0, "tb": 212992,
            "f": 4096, "w": 0, "o": 0, "bl": 0, "d": 4,
        })
        self.assertEqual(peer_evidence.local_port(rows[1]["local"]), 26619)
        self.assertIsNone(peer_evidence.select_socket(rows, 1194, 456))

    def test_ss_parser_handles_multiline_and_one_line_output(self):
        multiline = """State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
UNCONN 0 0 0.0.0.0:1194 0.0.0.0:* users:(("openvpn",pid=123,fd=6))
    skmem:(r0,rb8388608,t0,tb212992,f4096,w0,o0,bl0,d4) ino:999
ESTAB 0 0 10.77.0.1:26619 10.77.0.2:40000 users:(("python3",pid=456,fd=3))
    skmem:(r0,rb8388608,t0,tb212992,f4096,w0,o0,bl0,d7) ino:888
"""
        rows = peer_evidence.parse_ss(multiline)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["skmem"]["d"], 4)
        self.assertEqual(rows[1]["inode"], 888)
        one_line = """UNCONN 0 0 *:1194 *:* users:(("openvpn",pid=1,fd=2)) skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d0) ino:1
UNCONN 0 0 [::]:1194 [::]:* users:(("openvpn",pid=1,fd=3)) skmem:(r0,rb212992,t0,tb212992,f0,w0,o0,bl0,d0) ino:2
"""
        self.assertIsNone(peer_evidence.select_socket(peer_evidence.parse_ss(one_line), 1194, 1))
        selected = peer_evidence.select_socket(peer_evidence.parse_ss(one_line), 1194, 1, "*:1194")
        self.assertEqual(selected["inode"], 1)

    def test_proc_stat_parser_uses_the_last_comm_parenthesis(self):
        fields = ["S"] + ["0"] * 21
        fields[11] = "5"
        fields[12] = "7"
        fields[19] = "99"
        fields[21] = "3"
        parsed = peer_evidence.parse_proc_stat("123 (name with ) paren) " + " ".join(fields))
        self.assertEqual(parsed["cpu_ticks"], 12)
        self.assertEqual(parsed["start_ticks"], 99)
        self.assertEqual(parsed["rss_pages"], 3)

    def test_softnet_and_pressure_parsers(self):
        softnet = peer_evidence.parse_softnet("0000000a 00000002 00000003 0\n0000000b 00000000 00000001 0\n")
        self.assertEqual(softnet[0]["processed"], 10)
        self.assertEqual(softnet[0]["dropped"], 2)
        self.assertEqual(softnet[1]["time_squeeze"], 1)
        pressure = peer_evidence.parse_pressure(
            "some avg10=0.10 avg60=0.20 avg300=0.30 total=123\n"
            "full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"
        )
        self.assertEqual(pressure["some"]["total"], 123)
        self.assertEqual(pressure["full"]["avg10"], 0.0)

    def test_echo_counts_transient_and_rejected_datagrams(self):
        networks = [ipaddress.ip_network("10.77.0.0/24")]
        state = peer_evidence.EchoState("test", "10.77.0.1:26619", networks)
        fake = FakeSocket(error=errno.ENOBUFS)
        state.echo(fake, b"payload", ("10.77.0.2", 1234))
        self.assertEqual((state.received, state.sent, state.send_errors_total), (1, 0, 1))
        self.assertEqual(sum(state.send_errors.values()), 1)
        fake.error = None
        state.echo(fake, b"payload", ("10.77.0.2", 1234))
        state.echo(fake, b"payload", ("192.0.2.1", 1234))
        self.assertEqual((state.received, state.rejected, state.sent), (3, 1, 1))
        status = state.status()
        self.assertEqual(status["received"] - status["rejected"], status["sent"] + status["send_errors_total"])

    def test_echo_propagates_fatal_send_errors(self):
        state = peer_evidence.EchoState("test", "10.77.0.1:26619", [ipaddress.ip_network("10.77.0.0/24")])
        with self.assertRaises(OSError):
            state.echo(FakeSocket(error=errno.EBADF), b"payload", ("10.77.0.2", 1234))
        self.assertEqual((state.received, state.sent, state.send_errors_total), (1, 0, 1))
        state.note_receive_error(OSError(errno.ENOBUFS, "injected"))
        self.assertEqual(state.recv_errors_total, 1)

    def test_echo_bind_and_allowlist_validation(self):
        self.assertEqual(str(peer_evidence.validate_echo_bind("10.77.0.1")), "10.77.0.1")
        self.assertEqual(str(peer_evidence.validate_echo_bind("127.0.0.1")), "127.0.0.1")
        for value in ("0.0.0.0", "224.0.0.1", "8.8.8.8", "192.0.2.1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                peer_evidence.validate_echo_bind(value)
        self.assertEqual(len(peer_evidence.echo_networks(["10.77.0.0/24"])), 1)
        for value in ("0.0.0.0/0", "8.8.8.0/24", "10.0.0.0/7", "192.0.2.0/24"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                peer_evidence.echo_networks([value])

    def test_echo_subprocess_returns_payload_and_publishes_counters(self):
        with TemporaryDirectory() as directory:
            status_path = Path(directory) / "echo.json"
            process = subprocess.Popen([
                sys.executable, str(ROOT / "tests" / "interop" / "peer_evidence.py"),
                "echo", "--bind", "127.0.0.1", "--port", "0",
                "--allow-source", "127.0.0.0/8", "--status", str(status_path),
                "--run-id", "synthetic", "--status-interval", "0.1",
            ], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(2)
            try:
                deadline = time.monotonic() + 5
                status = None
                while time.monotonic() < deadline:
                    if status_path.exists():
                        try:
                            status = read_status(status_path)
                        except AssertionError:
                            status = None
                        if status and peer_evidence.local_port(status["bind"]):
                            break
                    if process.poll() is not None:
                        self.fail(f"echo exited early: {process.stderr.read().decode(errors='replace')}")
                    time.sleep(0.02)
                self.assertIsNotNone(status, "echo status was not published")
                port = peer_evidence.local_port(status["bind"])
                client.sendto(b"hello", ("127.0.0.1", port))
                payload, _source = client.recvfrom(64)
                self.assertEqual(payload, b"hello")
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    status = read_status(status_path)
                    if status["sent"] >= 1:
                        break
                    time.sleep(0.02)
                self.assertEqual((status["received"], status["sent"], status["send_errors_total"]), (1, 1, 0))
                self.assertGreater(status["rcvbuf"], 0)
            finally:
                client.close()
                process.terminate()
                try:
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
            if os.name != "nt":
                final = json.loads(status_path.read_text(encoding="utf-8"))
                self.assertTrue(final["exited"])
                self.assertIsNone(final["fatal"])


if __name__ == "__main__":
    unittest.main()
