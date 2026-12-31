"""Authoritative release candidate inventory, archive validator and changelog extractor."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile
import zipfile


# Authoritative SemVer 2.0.0 release-tag subset: leading 'v', no '+build'
# metadata, and no leading zeros in numeric prerelease identifiers.
SEMVER_RE = re.compile(
    r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$"
)

# Historical v0.1.0-beta target tuple kept for backward compatibility with
# existing approval unit tests calling check_candidate(directory) with no version.
TARGETS = ("darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64")

# Authoritative release matrix for generalized SemVer releases.
RELEASE_TARGETS = (
    ("darwin-arm64", ".tar.gz"),
    ("linux-amd64", ".tar.gz"),
    ("linux-arm64", ".tar.gz"),
    ("windows-amd64", ".zip"),
)

STANDALONE_ASSETS = ("install.ps1", "install.sh", "sbom.spdx.json")


def validate_semver(version: str) -> str:
    if not isinstance(version, str) or SEMVER_RE.fullmatch(version) is None:
        raise ValueError(f"invalid SemVer release version {version!r}")
    return version


def is_prerelease(version: str) -> bool:
    validate_semver(version)
    return "-" in version


def expected_archive_names(version: str) -> list[str]:
    validate_semver(version)
    return [f"openvpn-go-{version}-{target}{ext}" for target, ext in RELEASE_TARGETS]


def expected_release_assets(version: str) -> list[str]:
    """Return the exact sorted canonical asset list covered by SHA256SUMS."""
    validate_semver(version)
    return sorted([*expected_archive_names(version), *STANDALONE_ASSETS])


def _required_archive_members(version: str, target: str) -> set[str]:
    root = f"openvpn-go-{version}-{target}"
    common = {
        f"{root}/VERSION",
        f"{root}/BUILD_METADATA.json",
        f"{root}/LICENSE",
        f"{root}/CHANGELOG.md",
        f"{root}/README.md",
        f"{root}/sbom.spdx.json",
        f"{root}/licenses/Go.LICENSE",
        f"{root}/licenses/Go.PATENTS",
        f"{root}/licenses/x-crypto.LICENSE",
        f"{root}/licenses/x-sys.LICENSE",
        f"{root}/examples/server.json",
        f"{root}/examples/client.ovpn.example",
    }
    if target.startswith("linux-"):
        return common | {
            f"{root}/openvpn-go",
            f"{root}/ovpn-inspect",
            f"{root}/ovpn-xray",
            f"{root}/install.sh",
            f"{root}/systemd/openvpn-go-client@.service",
            f"{root}/systemd/openvpn-go-server@.service",
        }
    if target.startswith("windows-"):
        return common | {
            f"{root}/openvpn-go.exe",
            f"{root}/ovpn-inspect.exe",
            f"{root}/install.ps1",
            f"{root}/windows/service.ps1",
        }
    return common | {
        f"{root}/openvpn-go",
        f"{root}/ovpn-inspect",
    }


def _check_safe_member_path(name: str, expected_root: str):
    norm = name.replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/") or ":" in norm:
        raise ValueError(f"unsafe archive entry path {name!r}")
    stripped = norm.rstrip("/")
    if stripped != expected_root and not stripped.startswith(expected_root + "/"):
        raise ValueError(f"archive entry {name!r} escapes root {expected_root!r}")


def _verify_archive_contents(archive_path: Path, version: str, target: str, sbom_bytes: bytes):
    root = f"openvpn-go-{version}-{target}"
    required = _required_archive_members(version, target)
    found_files: dict[str, bytes] = {}

    if archive_path.name.endswith(".zip"):
        with zipfile.ZipFile(archive_path, "r") as zf:
            seen = set()
            for info in zf.infolist():
                _check_safe_member_path(info.filename, root)
                if info.filename in seen:
                    raise ValueError(f"duplicate entry {info.filename!r} in {archive_path.name}")
                seen.add(info.filename)
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise ValueError(f"symlink entry {info.filename!r} forbidden in {archive_path.name}")
                if not info.is_dir():
                    if info.filename in (f"{root}/VERSION", f"{root}/sbom.spdx.json", f"{root}/BUILD_METADATA.json"):
                        found_files[info.filename] = zf.read(info)
                    else:
                        found_files[info.filename] = b""
    else:
        with tarfile.open(archive_path, "r:gz") as tf:
            seen = set()
            for member in tf.getmembers():
                _check_safe_member_path(member.name, root)
                if member.name in seen:
                    raise ValueError(f"duplicate entry {member.name!r} in {archive_path.name}")
                seen.add(member.name)
                if not (member.isfile() or member.isdir()):
                    raise ValueError(f"non-regular entry {member.name!r} forbidden in {archive_path.name}")
                if member.isfile():
                    if member.name in (f"{root}/VERSION", f"{root}/sbom.spdx.json", f"{root}/BUILD_METADATA.json"):
                        stream = tf.extractfile(member)
                        assert stream is not None
                        found_files[member.name] = stream.read()
                    else:
                        found_files[member.name] = b""

    missing = sorted(required - set(found_files))
    if missing:
        raise ValueError(f"{archive_path.name} missing required files: {', '.join(missing)}")

    embedded_version = found_files[f"{root}/VERSION"].decode("utf-8").strip()
    if embedded_version != version:
        raise ValueError(f"{archive_path.name} embedded VERSION {embedded_version!r} != {version!r}")

    if found_files[f"{root}/sbom.spdx.json"] != sbom_bytes:
        raise ValueError(f"{archive_path.name} embedded sbom.spdx.json differs from standalone copy")

    meta = json.loads(found_files[f"{root}/BUILD_METADATA.json"].decode("utf-8"))
    expected_target = target.replace("-", "/", 1)
    if meta.get("version") != version or meta.get("target") != expected_target:
        raise ValueError(f"{archive_path.name} BUILD_METADATA.json mismatch: {meta!r}")


def check_release_candidate(directory: Path, version: str, *, verify_archives: bool = True):
    """Verify the exact generalized SemVer candidate asset set, SHA256SUMS and archive contents."""
    validate_semver(version)
    names = expected_release_assets(version)
    actual_entries = {item.name for item in directory.iterdir()}
    expected_entries = {*names, "SHA256SUMS"}
    if actual_entries != expected_entries:
        missing = sorted(expected_entries - actual_entries)
        extra = sorted(actual_entries - expected_entries)
        raise ValueError(f"candidate asset mismatch (missing={missing}, extra={extra})")

    lines = []
    for name in names:
        with (directory / name).open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        lines.append(f"{digest}  {name}\n")
    manifest_bytes = (directory / "SHA256SUMS").read_bytes()
    if manifest_bytes != "".join(lines).encode("ascii"):
        raise ValueError("SHA256SUMS does not exactly describe the candidate")

    if verify_archives:
        sbom_bytes = (directory / "sbom.spdx.json").read_bytes()
        for target, ext in RELEASE_TARGETS:
            archive = directory / f"openvpn-go-{version}-{target}{ext}"
            _verify_archive_contents(archive, version, target, sbom_bytes)


def check_candidate(directory: Path, version: str | None = None, *, verify_archives: bool = False):
    """Verify candidate files; preserves legacy v0.1.0-beta signature when version is None."""
    if version is not None:
        check_release_candidate(directory, version, verify_archives=verify_archives)
        return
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


def extract_release_notes(changelog_path: Path, version: str, *, allow_unreleased: bool = False) -> str:
    """Extract the exact ## <version> section from CHANGELOG.md."""
    validate_semver(version)
    lines = changelog_path.read_text(encoding="utf-8").splitlines()
    target_heading = f"## {version}"
    sections: dict[str, list[str]] = {}
    current = None
    for line in lines:
        if line.startswith("## "):
            current = line.strip()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)

    selected = sections.get(target_heading)
    if selected is None and allow_unreleased:
        selected = sections.get("## Unreleased")
    if selected is None:
        raise ValueError(f"CHANGELOG.md does not contain a '{target_heading}' section")
    body = "\n".join(selected).strip()
    if not body:
        raise ValueError(f"CHANGELOG.md section for {version} is empty")
    return f"## {version}\n\n{body}\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path)
    parser.add_argument("--version", help="SemVer release tag (e.g. v0.3.0 or v0.3.0-rc.1)")
    parser.add_argument("--skip-archive-contents", action="store_true",
                        help="verify filenames and SHA256SUMS only")
    parser.add_argument("--print-assets", action="store_true",
                        help="print the exact canonical asset list for --version")
    parser.add_argument("--extract-notes", type=Path,
                        help="extract version-specific release notes from CHANGELOG.md")
    parser.add_argument("--allow-unreleased", action="store_true",
                        help="fall back to ## Unreleased for candidate-only runs")
    args = parser.parse_args()
    try:
        if args.print_assets:
            if not args.version:
                raise ValueError("--print-assets requires --version")
            for asset in expected_release_assets(args.version):
                print(asset)
            return
        if args.extract_notes is not None:
            if not args.version:
                raise ValueError("--extract-notes requires --version")
            sys.stdout.write(extract_release_notes(
                args.extract_notes, args.version, allow_unreleased=args.allow_unreleased
            ))
            return
        if args.directory is None:
            raise ValueError("directory argument is required")
        if args.version:
            check_release_candidate(
                args.directory, args.version, verify_archives=not args.skip_archive_contents
            )
        else:
            check_candidate(args.directory)
    except (OSError, ValueError, tarfile.TarError, zipfile.BadZipFile) as exc:
        sys.exit(f"Release file check failed: {exc}")


if __name__ == "__main__":
    main()
