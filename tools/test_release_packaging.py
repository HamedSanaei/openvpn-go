"""Tests for generalized SemVer release manifest, archive verification and changelog extraction."""

import hashlib
import io
import json
from pathlib import Path
import platform
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
import zipfile

from check_release_files import (
    check_candidate,
    check_release_candidate,
    expected_release_assets,
    extract_release_notes,
    is_prerelease,
    validate_semver,
)


SBOM = b'{"spdxVersion":"SPDX-2.3","name":"test"}\n'


def build_valid_candidate(root: Path, version: str, *, tamper_member=None, extra_tar_entry=None):
    (root / "sbom.spdx.json").write_bytes(SBOM)
    (root / "install.sh").write_bytes(b"#!/usr/bin/env bash\necho install\n")
    (root / "install.ps1").write_bytes(b"Write-Output 'install'\n")

    for target, ext in (
        ("darwin-arm64", ".tar.gz"),
        ("linux-amd64", ".tar.gz"),
        ("linux-arm64", ".tar.gz"),
        ("windows-amd64", ".zip"),
    ):
        base = f"openvpn-go-{version}-{target}"
        files = {
            f"{base}/VERSION": f"{version}\n".encode("utf-8"),
            f"{base}/BUILD_METADATA.json": json.dumps({
                "version": version,
                "commit": "a" * 40,
                "target": target.replace("-", "/", 1),
                "go_version": "go1.26.11",
                "build_date": "2026-12-30T00:00:00Z",
                "cgo_enabled": False,
            }).encode("utf-8"),
            f"{base}/LICENSE": b"MIT\n",
            f"{base}/CHANGELOG.md": b"# Changelog\n",
            f"{base}/README.md": b"# OpenVPN-Go\n",
            f"{base}/sbom.spdx.json": SBOM,
            f"{base}/licenses/Go.LICENSE": b"BSD\n",
            f"{base}/licenses/Go.PATENTS": b"PATENTS\n",
            f"{base}/licenses/x-crypto.LICENSE": b"BSD\n",
            f"{base}/licenses/x-sys.LICENSE": b"BSD\n",
            f"{base}/examples/server.json": b"{}\n",
            f"{base}/examples/client.ovpn.example": b"client\n",
        }
        if target.startswith("linux-"):
            files[f"{base}/openvpn-go"] = b"ELF"
            files[f"{base}/ovpn-inspect"] = b"ELF"
            files[f"{base}/ovpn-xray"] = b"ELF"
            files[f"{base}/install.sh"] = b"#!/usr/bin/env bash\n"
            files[f"{base}/systemd/openvpn-go-client@.service"] = b"[Unit]\n"
            files[f"{base}/systemd/openvpn-go-server@.service"] = b"[Unit]\n"
        elif target.startswith("windows-"):
            files[f"{base}/openvpn-go.exe"] = b"MZ"
            files[f"{base}/ovpn-inspect.exe"] = b"MZ"
            files[f"{base}/install.ps1"] = b"# ps1\n"
            files[f"{base}/windows/service.ps1"] = b"# svc\n"
        else:
            files[f"{base}/openvpn-go"] = b"MACHO"
            files[f"{base}/ovpn-inspect"] = b"MACHO"

        if tamper_member and tamper_member[0] == target:
            key, val = tamper_member[1], tamper_member[2]
            if val is None:
                files.pop(f"{base}/{key}", None)
            else:
                files[f"{base}/{key}"] = val

        archive_path = root / f"{base}{ext}"
        if ext == ".zip":
            with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for rel in sorted(files):
                    info = zipfile.ZipInfo(rel, date_time=(2026, 12, 30, 0, 0, 0))
                    info.external_attr = (stat.S_IFREG | 0o644) << 16
                    zf.writestr(info, files[rel])
                if extra_tar_entry and extra_tar_entry[0] == target:
                    zf.writestr(extra_tar_entry[1], extra_tar_entry[2])
        else:
            with tarfile.open(archive_path, "w:gz") as tf:
                for rel in sorted(files):
                    data = files[rel]
                    info = tarfile.TarInfo(rel)
                    info.size = len(data)
                    info.mode = 0o644
                    tf.addfile(info, io.BytesIO(data))
                if extra_tar_entry and extra_tar_entry[0] == target:
                    tf.addfile(extra_tar_entry[1], extra_tar_entry[2])

    lines = []
    for name in expected_release_assets(version):
        digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}\n")
    (root / "SHA256SUMS").write_bytes("".join(lines).encode("ascii"))


class ReleasePackagingTest(unittest.TestCase):
    def test_semver_validation_and_prerelease_detection(self):
        valid_cases = (
            ("v0.1.0-beta", True),
            ("v0.3.0", False),
            ("v0.3.0-rc.1", True),
            ("v1.2.3-0", True),
            ("v1.2.3-0a", True),
            ("v1.2.3-alpha.0", True),
            ("v1.2.3-beta.2", True),
            ("v10.0.1", False),
        )
        for valid, pre in valid_cases:
            self.assertEqual(validate_semver(valid), valid)
            self.assertEqual(is_prerelease(valid), pre)

        invalid_cases = (
            "0.3.0",
            "v01.0.0",
            "v1.0",
            "v1.2.3-",
            "v1.2.3-01",
            "v1.2.3-alpha.01",
            "v1.2.3-alpha..1",
            "v1.2.3+build.1",
            "v1.0.0;id",
            "v1.0.0/../x",
            "v1.0.0 ",
            "",
        )
        for bad in invalid_cases:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_semver(bad)

        # Confirm tools/build-release.sh enforces the exact same SemVer grammar.
        if platform.system() == "Linux":
            build_sh = Path(__file__).resolve().parent / "build-release.sh"
            for bad in ("v1.2.3-01", "v1.2.3-alpha.01", "v1.2.3+build.1", "v01.0.0"):
                res = subprocess.run(
                    ["bash", str(build_sh), bad, "linux", "amd64", "/tmp"],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(res.returncode, 2, f"build-release.sh should reject {bad}: {res.stderr}")
                self.assertIn("Invalid SemVer", res.stderr)

    def test_multiple_semver_candidates_pass_deep_verification(self):
        for version in ("v0.3.0-rc.1", "v0.3.0", "v1.0.0"):
            with self.subTest(version=version), TemporaryDirectory() as tmp:
                root = Path(tmp)
                build_valid_candidate(root, version)
                check_release_candidate(root, version, verify_archives=True)

    def test_rejects_missing_extra_wrong_version_and_tampered_manifest(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_valid_candidate(root, "v0.3.0")
            # Wrong version requested
            with self.assertRaises(ValueError):
                check_release_candidate(root, "v0.3.1", verify_archives=True)
            # Extra unexpected file
            extra = root / "openvpn-go-v0.3.0-windows-amd64.tar.gz"
            extra.write_bytes(b"legacy-extra")
            with self.assertRaises(ValueError):
                check_release_candidate(root, "v0.3.0", verify_archives=True)
            extra.unlink()
            # Modified standalone installer
            orig = (root / "install.sh").read_bytes()
            (root / "install.sh").write_bytes(orig + b"# tampered\n")
            with self.assertRaises(ValueError):
                check_release_candidate(root, "v0.3.0", verify_archives=True)
            (root / "install.sh").write_bytes(orig)
            # Missing Windows zip
            (root / "openvpn-go-v0.3.0-windows-amd64.zip").unlink()
            with self.assertRaises(ValueError):
                check_release_candidate(root, "v0.3.0", verify_archives=True)

    def test_rejects_invalid_internal_archive_contents(self):
        cases = [
            ("wrong embedded VERSION", ("linux-amd64", "VERSION", b"v9.9.9\n")),
            ("mismatched embedded SBOM", ("windows-amd64", "sbom.spdx.json", b'{"tampered":true}\n')),
            ("missing openvpn-go binary", ("linux-arm64", "openvpn-go", None)),
            ("missing windows service script", ("windows-amd64", "windows/service.ps1", None)),
            ("missing systemd unit", ("linux-amd64", "systemd/openvpn-go-server@.service", None)),
        ]
        for label, tamper in cases:
            with self.subTest(label=label), TemporaryDirectory() as tmp:
                root = Path(tmp)
                build_valid_candidate(root, "v0.3.0", tamper_member=tamper)
                with self.assertRaises(ValueError):
                    check_release_candidate(root, "v0.3.0", verify_archives=True)

        # Path traversal in Windows zip rejected
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            build_valid_candidate(root, "v0.3.0", extra_tar_entry=("windows-amd64", "../evil.txt", b"x"))
            with self.assertRaises(ValueError):
                check_release_candidate(root, "v0.3.0", verify_archives=True)

        # Symlink in Linux tar rejected
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            sym = tarfile.TarInfo("openvpn-go-v0.3.0-linux-amd64/link")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            build_valid_candidate(root, "v0.3.0", extra_tar_entry=("linux-amd64", sym, None))
            with self.assertRaises(ValueError):
                check_release_candidate(root, "v0.3.0", verify_archives=True)

    def test_extract_release_notes(self):
        with TemporaryDirectory() as tmp:
            cl = Path(tmp) / "CHANGELOG.md"
            cl.write_text(
                "# Changelog\n\n## Unreleased\n\n- Draft change\n\n## v0.3.0\n\n- Standalone CLI\n- Windows Wintun\n\n## v0.1.0-beta\n\n- Beta\n",
                encoding="utf-8",
            )
            notes = extract_release_notes(cl, "v0.3.0")
            self.assertIn("Standalone CLI", notes)
            self.assertNotIn("Draft change", notes)
            self.assertNotIn("- Beta", notes)
            with self.assertRaises(ValueError):
                extract_release_notes(cl, "v0.4.0")
            cand_notes = extract_release_notes(cl, "v0.4.0-rc.1", allow_unreleased=True)
            self.assertIn("Draft change", cand_notes)


    def test_exact_reviewed_files_legacy_candidate(self):
        with TemporaryDirectory() as name:
            root = Path(name)
            assets = [f"openvpn-go-v0.1.0-beta-{target}.tar.gz" for target in
                      ("darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64")]
            assets.append("sbom.spdx.json")
            for item in assets:
                (root / item).write_bytes(item.encode())
            lines = [f"{hashlib.sha256(item.encode()).hexdigest()}  {item}\n" for item in assets]
            manifest = root / "SHA256SUMS"
            manifest.write_bytes("".join(lines).encode())
            check_candidate(root)
            extra = root / "unexpected.tar.gz"
            extra.touch()
            with self.assertRaises(ValueError):
                check_candidate(root)
            extra.unlink()
            for bad in (lines[:-1], lines[1:], lines + lines[:1], lines[::-1]):
                manifest.write_bytes("".join(bad).encode())
                with self.assertRaises(ValueError):
                    check_candidate(root)
            candidate = root / assets[0]
            manifest.write_bytes("".join(lines).encode())
            candidate.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                check_candidate(root)
            candidate.unlink()
            with self.assertRaises(ValueError):
                check_candidate(root)


if __name__ == "__main__":
    unittest.main()
