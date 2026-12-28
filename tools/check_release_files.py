"""Verify the complete beta candidate before review and again before publishing."""

import argparse
import hashlib
from pathlib import Path
import sys


TARGETS = ("darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64")


def check_candidate(directory):
    names = [f"openvpn-go-v0.1.0-beta-{target}.tar.gz" for target in TARGETS]
    names.append("sbom.spdx.json")
    if {item.name for item in directory.iterdir()} != {*names, "SHA256SUMS"}:
        raise ValueError("expected exactly four beta archives, the SBOM and SHA256SUMS")
    lines = []
    for name in names:
        with (directory / name).open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        lines.append(f"{digest}  {name}\n")
    if (directory / "SHA256SUMS").read_bytes() != "".join(lines).encode("ascii"):
        raise ValueError("SHA256SUMS does not exactly describe the candidate")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    try:
        check_candidate(parser.parse_args().directory)
    except (OSError, ValueError) as exc:
        sys.exit(f"Release file check failed: {exc}")
