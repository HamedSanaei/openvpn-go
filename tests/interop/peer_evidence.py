#!/usr/bin/env python3
"""Lab-only UDP echo and host evidence sampler for external load runs.

This helper is intentionally independent of production code and CI workloads.
It has two subcommands:

  echo     run a single-threaded UDP echo with bounded counters
  monitor  append one host/socket/CPU/softnet sample per interval

The monitor reads Linux procfs and ss. It records missing metrics instead of
fabricating zero values, so the qualification gate can reject incomplete
evidence.
"""

from __future__ import annotations

import argparse
import datetime as dt
import errno
import ipaddress
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

SCHEMA = 1
TRANSIENT_SEND_ERRNOS = frozenset(
    value
    for value in (
        errno.ENETUNREACH,
        errno.ENOBUFS,
        errno.EINTR,
        errno.EAGAIN,
        getattr(errno, "EWOULDBLOCK", None),
    )
    if value is not None
)
TRANSIENT_RECV_ERRNOS = frozenset(
    value
    for value in (
        errno.EINTR,
        errno.EAGAIN,
        getattr(errno, "EWOULDBLOCK", None),
    )
    if value is not None
)
SKMEM_RE = re.compile(r"skmem:\(([^)]*)\)")
USERS_RE = re.compile(r'users:\(\("([^"]+)",pid=(\d+),fd=(\d+)\)\)')
INODE_RE = re.compile(r"\bino:(\d+)")
SKMEM_FIELD_RE = re.compile(r"([a-z]+)(\d+)")


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_utc(value: str) -> dt.datetime:
    parsed = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp is missing a timezone")
    return parsed.astimezone(dt.timezone.utc)


def write_json(path: Path | str, value: object) -> None:
    path = Path(path)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8") as stream:
        json.dump(value, stream, sort_keys=True, separators=(",", ":"))
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def errno_name(error: OSError) -> str:
    return errno.errorcode.get(error.errno or 0, f"errno_{error.errno}") if error.errno else type(error).__name__


def parse_skmem(value: str) -> dict[str, int]:
    fields: dict[str, int] = {}
    for item in value.split(","):
        match = SKMEM_FIELD_RE.fullmatch(item.strip())
        if match:
            fields[match.group(1)] = int(match.group(2))
    return fields


def parse_ss(text: str) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("State "):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        try:
            row: dict[str, object] = {
                "state": parts[0],
                "recv_q": int(parts[1]),
                "send_q": int(parts[2]),
                "local": parts[3],
                "peer": parts[4],
            }
        except ValueError:
            continue
        rest = " ".join(parts[5:])
        users = USERS_RE.search(rest)
        if users:
            row["process"] = users.group(1)
            row["pid"] = int(users.group(2))
            row["fd"] = int(users.group(3))
        skmem = SKMEM_RE.search(rest)
        if skmem:
            row["skmem"] = parse_skmem(skmem.group(1))
        inode = INODE_RE.search(rest)
        if inode:
            row["inode"] = int(inode.group(1))
        rows.append(row)
    return rows


def local_port(local: object) -> int | None:
    if not isinstance(local, str):
        return None
    try:
        return int(local.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return None


def select_socket(rows: list[dict[str, object]], port: int, pid: int | None = None) -> dict[str, object] | None:
    matches = [row for row in rows if local_port(row.get("local")) == port]
    if pid is not None:
        matches = [row for row in matches if row.get("pid") == pid]
    if not matches:
        return None
    # Prefer an IPv4 wildcard/unicast socket when a dual-stack listener exists.
    matches.sort(key=lambda row: str(row.get("local", "")).startswith("["))
    return matches[0]


def parse_proc_stat(text: str) -> dict[str, int]:
    close = text.rfind(")")
    if close < 0:
        raise ValueError("invalid proc stat record")
    fields = text[close + 2 :].split()
    if len(fields) < 22:
        raise ValueError("short proc stat record")
    return {
        "state": fields[0],
        "cpu_ticks": int(fields[11]) + int(fields[12]),
        "start_ticks": int(fields[19]),
        "rss_pages": int(fields[21]),
    }


def read_process(pid: int) -> dict[str, int] | None:
    try:
        stat = parse_proc_stat(Path(f"/proc/{pid}/stat").read_text(encoding="ascii"))
        stat["pid"] = pid
        stat["rss_bytes"] = stat.pop("rss_pages") * os.sysconf("SC_PAGE_SIZE")
        stat.pop("state", None)
        return stat
    except (OSError, ValueError):
        return None


def read_socket_process(pid: int | None) -> dict[str, object] | None:
    if pid is None:
        return None
    process = read_process(pid)
    if process is None:
        return None
    try:
        process["namespace"] = os.readlink(f"/proc/{pid}/ns/net")
    except OSError:
        process["namespace"] = None
    return process


def read_udp() -> dict[str, int] | None:
    try:
        lines = Path("/proc/net/snmp").read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    fields: list[str] | None = None
    for line in lines:
        if not line.startswith("Udp:"):
            continue
        values = line.split()[1:]
        if fields is None:
            fields = values
            continue
        if len(values) != len(fields):
            return None
        try:
            row = {name: int(value) for name, value in zip(fields, values, strict=True)}
        except ValueError:
            return None
        return {name: row.get(name) for name in ("InDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts")}
    return None


def read_cpu() -> dict[str, dict[str, int]] | None:
    try:
        lines = Path("/proc/stat").read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    names = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
    cpus: dict[str, dict[str, int]] = {}
    for line in lines:
        parts = line.split()
        if not parts or not re.fullmatch(r"cpu\d+", parts[0]):
            continue
        try:
            values = [int(value) for value in parts[1 : 1 + len(names)]]
        except ValueError:
            return None
        if len(values) != len(names):
            return None
        cpus[parts[0]] = dict(zip(names, values, strict=True))
    return cpus or None


def parse_pressure(text: str) -> dict[str, dict[str, float | int]]:
    result: dict[str, dict[str, float | int]] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        values: dict[str, float | int] = {}
        for item in parts[1:]:
            key, separator, raw = item.partition("=")
            if not separator:
                continue
            values[key] = int(raw) if key == "total" else float(raw)
        result[parts[0]] = values
    return result


def read_pressure() -> dict[str, dict[str, float | int]] | None:
    try:
        return parse_pressure(Path("/proc/pressure/cpu").read_text(encoding="ascii")) or None
    except OSError:
        return None


def parse_softnet(text: str) -> list[dict[str, int]]:
    rows: list[dict[str, int]] = []
    for cpu, line in enumerate(text.splitlines()):
        parts = line.split()
        if len(parts) < 3:
            continue
        try:
            rows.append({
                "cpu": cpu,
                "processed": int(parts[0], 16),
                "dropped": int(parts[1], 16),
                "time_squeeze": int(parts[2], 16),
            })
        except ValueError:
            continue
    return rows


def read_softnet() -> list[dict[str, int]] | None:
    try:
        return parse_softnet(Path("/proc/net/softnet_stat").read_text(encoding="ascii")) or None
    except OSError:
        return None


def read_default_interface() -> str | None:
    try:
        lines = Path("/proc/net/route").read_text(encoding="ascii").splitlines()
    except OSError:
        return None
    for line in lines[1:]:
        fields = line.split()
        if len(fields) >= 8 and fields[1] == "00000000":
            return fields[0]
    return None


def read_interfaces() -> dict[str, dict[str, int | None]] | None:
    root = Path("/sys/class/net")
    try:
        names = sorted(path.name for path in root.iterdir())
    except OSError:
        return None
    interfaces: dict[str, dict[str, int | None]] = {}
    counters = (
        "rx_packets",
        "tx_packets",
        "rx_bytes",
        "tx_bytes",
        "rx_errors",
        "tx_errors",
        "rx_dropped",
        "tx_dropped",
    )
    for name in names:
        directory = root / name
        try:
            ifindex = int((directory / "ifindex").read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            continue
        row = {"ifindex": ifindex}
        for counter in counters:
            try:
                row[counter] = int((directory / "statistics" / counter).read_text(encoding="ascii").strip())
            except (OSError, ValueError):
                row[counter] = None
        interfaces[name] = row
    return interfaces or None


def socket_identity(snapshot: dict[str, object] | None) -> tuple[object, ...] | None:
    if snapshot is None:
        return None
    return (snapshot.get("pid"), snapshot.get("pid_start_ticks"), snapshot.get("inode"), snapshot.get("local"))


def socket_snapshot(row: dict[str, object] | None, pid: int | None, epoch: int) -> dict[str, object] | None:
    if row is None:
        return None
    skmem = row.get("skmem")
    if not isinstance(skmem, dict):
        skmem = {}
    row_pid = row.get("pid") if pid is None else pid
    process = read_socket_process(row_pid) if isinstance(row_pid, int) else None
    return {
        "local": row.get("local"),
        "pid": row_pid,
        "pid_start_ticks": process.get("start_ticks") if process else None,
        "inode": row.get("inode"),
        "namespace": process.get("namespace") if process else None,
        "rb": skmem.get("rb"),
        "r": skmem.get("r"),
        "d": skmem.get("d"),
        "epoch": epoch,
    }


class EchoState:
    def __init__(self, run_id: str, bind: str, networks: list[ipaddress.IPv4Network]):
        self.run_id = run_id
        self.bind = bind
        self.networks = networks
        self.started_at = utc_now()
        self.received = 0
        self.rejected = 0
        self.sent = 0
        self.send_errors_total = 0
        self.send_errors: dict[str, int] = {}
        self.recv_errors_total = 0
        self.recv_errors: dict[str, int] = {}
        self.last_error = None
        self.last_error_at = None
        self.fatal = None
        self.rcvbuf = 0
        self.sndbuf = 0

    def allows(self, source: str) -> bool:
        try:
            address = ipaddress.ip_address(source)
        except ValueError:
            return False
        return any(address in network for network in self.networks)

    def echo(self, sock: socket.socket, payload: bytes, source: tuple[str, int]) -> None:
        self.received += 1
        if not self.allows(source[0]):
            self.rejected += 1
            return
        try:
            sock.sendto(payload, source)
        except OSError as error:
            if error.errno not in TRANSIENT_SEND_ERRNOS:
                raise
            name = errno_name(error)
            self.send_errors_total += 1
            self.send_errors[name] = self.send_errors.get(name, 0) + 1
            self.last_error = f"sendto {name}"
            self.last_error_at = utc_now()
            return
        self.sent += 1

    def note_receive_error(self, error: OSError) -> None:
        name = errno_name(error)
        self.recv_errors_total += 1
        self.recv_errors[name] = self.recv_errors.get(name, 0) + 1
        self.last_error = f"recvfrom {name}"
        self.last_error_at = utc_now()

    def status(self) -> dict[str, object]:
        return {
            "schema": SCHEMA,
            "run_id": self.run_id,
            "pid": os.getpid(),
            "started_at": self.started_at,
            "updated_at": utc_now(),
            "bind": self.bind,
            "rcvbuf": self.rcvbuf,
            "sndbuf": self.sndbuf,
            "received": self.received,
            "rejected": self.rejected,
            "sent": self.sent,
            "send_errors_total": self.send_errors_total,
            "send_errors": dict(sorted(self.send_errors.items())),
            "recv_errors_total": self.recv_errors_total,
            "recv_errors": dict(sorted(self.recv_errors.items())),
            "last_error": self.last_error,
            "last_error_at": self.last_error_at,
            "fatal": self.fatal,
            "exited": self.fatal is not None,
        }


def echo_networks(values: list[str]) -> list[ipaddress.IPv4Network]:
    networks = []
    for value in values:
        network = ipaddress.ip_network(value, strict=False)
        if network.version != 4:
            raise ValueError("echo source allowlist must be IPv4")
        networks.append(network)
    if not networks:
        raise ValueError("an echo source allowlist is required")
    return networks


def validate_echo_bind(value: str) -> ipaddress.IPv4Address:
    address = ipaddress.ip_address(value)
    if address.version != 4 or address.is_unspecified or address.is_multicast or address.is_reserved:
        raise ValueError("echo bind address must be a usable IPv4 tunnel address")
    return address


def run_echo(args: argparse.Namespace) -> int:
    status_path = Path(args.status)
    bind_address = validate_echo_bind(args.bind)
    networks = echo_networks(args.allow_source)
    state = EchoState(args.run_id, f"{bind_address}:{args.port}", networks)
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if args.rcvbuf:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
        if args.sndbuf:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, args.sndbuf)
        sock.bind((str(bind_address), args.port))
        state.bind = f"{bind_address}:{sock.getsockname()[1]}"
        state.rcvbuf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        state.sndbuf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF)
        sock.settimeout(max(0.2, args.status_interval))
    except (OSError, ValueError) as error:
        state.fatal = f"{type(error).__name__}: {error}"
        write_json(status_path, state.status())
        print(f"peer echo unavailable: {state.fatal}", file=sys.stderr)
        return 1

    stop = False
    last_status = 0.0

    def request_stop(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, request_stop)

    try:
        assert sock is not None
        while not stop:
            try:
                payload, source = sock.recvfrom(65535)
            except socket.timeout:
                if time.monotonic() - last_status >= args.status_interval:
                    write_json(status_path, state.status())
                    last_status = time.monotonic()
                continue
            except OSError as error:
                if error.errno in TRANSIENT_RECV_ERRNOS:
                    continue
                state.note_receive_error(error)
                state.fatal = f"recvfrom {errno_name(error)}"
                write_json(status_path, state.status())
                print(f"peer echo failed: {state.fatal}", file=sys.stderr)
                return 1
            try:
                state.echo(sock, payload, source)
            except OSError as error:
                state.fatal = f"sendto {errno_name(error)}"
                write_json(status_path, state.status())
                print(f"peer echo failed: {state.fatal}", file=sys.stderr)
                return 1
            if time.monotonic() - last_status >= args.status_interval:
                write_json(status_path, state.status())
                last_status = time.monotonic()
    finally:
        if state.fatal is None:
            write_json(status_path, state.status())
        sock.close()
    return 0


def sample_monitor(args: argparse.Namespace, index: int, started: float, sockets: dict[str, dict[str, int | object]]) -> dict[str, object]:
    sampled_at = utc_now()
    errors: list[str] = []
    discontinuities: list[str] = []
    ss_rows: list[dict[str, object]] = []
    try:
        result = subprocess.run(
            ["ss", "-ulnpme"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        ss_rows = parse_ss(result.stdout)
    except (OSError, subprocess.SubprocessError) as error:
        errors.append(f"ss: {type(error).__name__}")

    snapshots: dict[str, dict[str, object] | None] = {}
    for name, port, pid in (
        ("openvpn", args.openvpn_port, args.openvpn_pid),
        ("echo", args.echo_port, args.echo_pid),
    ):
        previous = sockets.get(name)
        row = select_socket(ss_rows, port, pid)
        epoch = previous.get("epoch", 0) if previous else 0
        snapshot = socket_snapshot(row, pid, epoch)
        identity = socket_identity(snapshot)
        if snapshot is not None and previous is not None and identity != socket_identity(previous):
            epoch = int(previous.get("epoch", 0)) + 1
            snapshot["epoch"] = epoch
            discontinuities.append(f"{name}_socket_changed")
        if snapshot is None:
            errors.append(f"{name}_socket_missing")
        if snapshot is not None:
            sockets[name] = snapshot
        snapshots[name] = snapshot

    echo_stats = None
    if args.echo_stats:
        try:
            echo_stats = json.loads(Path(args.echo_stats).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            errors.append("echo_stats_unreadable")

    interfaces = read_interfaces()
    nic = args.interface or read_default_interface()
    if interfaces is None:
        errors.append("interfaces_unreadable")
    elif nic not in interfaces:
        errors.append("nic_missing")
    openvpn_pid = snapshots["openvpn"].get("pid") if snapshots["openvpn"] else args.openvpn_pid
    echo_pid = snapshots["echo"].get("pid") if snapshots["echo"] else args.echo_pid

    sample = {
        "schema": SCHEMA,
        "run_id": args.run_id,
        "sample": index,
        "utc": sampled_at,
        "elapsed_ns": time.monotonic_ns() - int(started * 1_000_000_000),
        "interval_seconds": args.interval,
        "sockets": snapshots,
        "udp": read_udp(),
        "cpu": read_cpu(),
        "pressure_cpu": read_pressure(),
        "softnet": read_softnet(),
        "interfaces": interfaces,
        "tun": args.tun,
        "tun_ifindex": interfaces.get(args.tun, {}).get("ifindex") if interfaces else None,
        "nic": nic or None,
        "process": {
            "openvpn": read_socket_process(openvpn_pid),
            "echo": read_socket_process(echo_pid),
        },
        "echo_stats": echo_stats,
        "discontinuities": discontinuities,
        "errors": errors,
    }
    for name, value in (("udp", sample["udp"]), ("cpu", sample["cpu"]), ("pressure_cpu", sample["pressure_cpu"]),
                        ("softnet", sample["softnet"]), ("interfaces", sample["interfaces"]), ("echo_stats", echo_stats)):
        if value is None:
            errors.append(f"{name}_unavailable")
    return sample


def run_monitor(args: argparse.Namespace) -> int:
    output = Path(args.output)
    try:
        stream = output.open("x", encoding="utf-8")
        os.chmod(output, 0o600)
    except OSError as error:
        print(f"monitor output unavailable: {error}", file=sys.stderr)
        return 1
    stop = False

    def request_stop(_signum: int, _frame: object) -> None:
        nonlocal stop
        stop = True

    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, request_stop)
    started = time.monotonic()
    sockets: dict[str, dict[str, int | object]] = {}
    index = 1
    try:
        while not stop and (args.samples <= 0 or index <= args.samples):
            loop_started = time.monotonic()
            sample = sample_monitor(args, index, started, sockets)
            stream.write(json.dumps(sample, sort_keys=True, separators=(",", ":")) + "\n")
            stream.flush()
            os.fsync(stream.fileno())
            index += 1
            if args.samples > 0 and index > args.samples:
                break
            remaining = args.interval - (time.monotonic() - loop_started)
            end = time.monotonic() + max(0.0, remaining)
            while not stop and time.monotonic() < end:
                time.sleep(min(0.2, max(0.0, end - time.monotonic())))
    finally:
        stream.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)

    echo = commands.add_parser("echo", help="run the lab UDP echo")
    echo.add_argument("--bind", required=True, help="private IPv4 tunnel address")
    echo.add_argument("--port", type=int, required=True, help="UDP port; zero selects an ephemeral port")
    echo.add_argument("--allow-source", action="append", required=True, help="IPv4 source CIDR; repeatable")
    echo.add_argument("--status", required=True, help="atomic JSON status path")
    echo.add_argument("--run-id", required=True)
    echo.add_argument("--rcvbuf", type=int, default=0, help="requested SO_RCVBUF; effective value is recorded")
    echo.add_argument("--sndbuf", type=int, default=0, help="requested SO_SNDBUF; effective value is recorded")
    echo.add_argument("--status-interval", type=float, default=1.0)

    monitor = commands.add_parser("monitor", help="sample peer host and socket evidence")
    monitor.add_argument("--output", required=True, help="new JSONL evidence path")
    monitor.add_argument("--run-id", required=True)
    monitor.add_argument("--interval", type=float, default=2.0)
    monitor.add_argument("--samples", type=int, default=0, help="zero runs until SIGINT/SIGTERM")
    monitor.add_argument("--openvpn-port", type=int, default=1194)
    monitor.add_argument("--openvpn-pid", type=int)
    monitor.add_argument("--echo-port", type=int, default=26619)
    monitor.add_argument("--echo-pid", type=int)
    monitor.add_argument("--tun", default="tun0")
    monitor.add_argument("--interface", help="default-route NIC; detected from /proc/net/route when omitted")
    monitor.add_argument("--echo-stats", help="echo status JSON produced by this helper")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if getattr(args, "interval", 1) <= 0 or getattr(args, "status_interval", 1) <= 0:
        parser.error("intervals must be positive")
    if getattr(args, "openvpn_port", 1) <= 0 or getattr(args, "echo_port", 1) <= 0:
        parser.error("ports must be positive")
    if args.command == "echo":
        return run_echo(args)
    return run_monitor(args)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
