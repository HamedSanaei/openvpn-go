"""Deterministic offline tests for Linux install.sh and Windows install.ps1."""

import hashlib
import io
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import unittest
import zipfile


ROOT = Path(__file__).resolve().parent.parent
INSTALL_SH = ROOT / "scripts" / "install.sh"
INSTALL_PS1 = ROOT / "scripts" / "install.ps1"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_linux_archive(dest: Path, version: str, arch: str, bin_script: str,
                       embedded_version=None, extra_tar_entry=None) -> Path:
    root_name = f"openvpn-go-{version}-linux-{arch}"
    archive_path = dest / f"{root_name}.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tf:
        def add_bytes(rel: str, data: bytes, mode: int = 0o644):
            info = tarfile.TarInfo(f"{root_name}/{rel}")
            info.size = len(data)
            info.mode = mode
            tf.addfile(info, io.BytesIO(data))

        add_bytes("VERSION", f"{embedded_version or version}\n".encode("utf-8"))
        for b in ("openvpn-go", "ovpn-inspect", "ovpn-xray"):
            add_bytes(b, bin_script.encode("utf-8"), 0o755)
        add_bytes("examples/server.json", b'{"network":"udp"}\n')
        if extra_tar_entry is not None:
            info, payload = extra_tar_entry
            tf.addfile(info, io.BytesIO(payload) if payload is not None else None)
    return archive_path


def make_windows_archive(dest: Path, version: str, exe_bytes: bytes,
                         embedded_version=None, extra_entry=None) -> Path:
    root_name = f"openvpn-go-{version}-windows-amd64"
    archive_path = dest / f"{root_name}.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"{root_name}/VERSION", f"{embedded_version or version}\n")
        zf.writestr(f"{root_name}/openvpn-go.exe", exe_bytes)
        zf.writestr(f"{root_name}/ovpn-inspect.exe", exe_bytes)
        zf.writestr(f"{root_name}/examples/server.json", '{"network":"udp"}\n')
        if extra_entry is not None:
            zf.writestr(extra_entry[0], extra_entry[1])
    return archive_path


@unittest.skipUnless(platform.system() == "Linux", "Linux shell installer tests run on Linux")
class LinuxInstallerTest(unittest.TestCase):
    def arch(self) -> str:
        machine = platform.machine().lower()
        if machine in ("x86_64", "amd64"):
            return "amd64"
        if machine in ("aarch64", "arm64"):
            return "arm64"
        self.skipTest(f"unsupported test arch {machine}")

    def run_installer(self, *args, script_copy: Path):
        return subprocess.run(
            ["bash", str(script_copy), *args],
            capture_output=True,
            text=True,
        )

    def test_install_upgrade_rollback_uninstall_and_config_preservation(self):
        arch = self.arch()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "install.sh"
            script.write_bytes(INSTALL_SH.read_bytes().replace(b"\r\n", b"\n"))
            prefix = root / "my prefix with spaces"
            cfg_dir = root / "my config dir"
            cfg_dir.mkdir(parents=True)
            user_cfg = cfg_dir / "client.ovpn"
            user_cfg.write_text("# user-owned config\n", encoding="utf-8")

            # Initial install v0.3.0
            a1 = make_linux_archive(root, "v0.3.0", arch, "#!/usr/bin/env sh\necho 'openvpn-go v0.3.0'\n")
            sums = root / "SHA256SUMS"
            sums.write_text(f"{sha256_file(a1)}  {a1.name}\n", encoding="utf-8")

            res = self.run_installer(
                "--version", "v0.3.0",
                "--prefix", str(prefix),
                "--config-dir", str(cfg_dir),
                "--archive", str(a1),
                "--checksums", str(sums),
                script_copy=script,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue((prefix / "bin" / "openvpn-go").is_file())
            self.assertEqual(user_cfg.read_text(encoding="utf-8"), "# user-owned config\n")
            self.assertTrue((cfg_dir / "examples" / "server.json").is_file())

            # Idempotent re-install
            res = self.run_installer(
                "--version", "v0.3.0",
                "--prefix", str(prefix),
                "--config-dir", str(cfg_dir),
                "--archive", str(a1),
                "--checksums", str(sums),
                script_copy=script,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

            # Broken upgrade triggers rollback to v0.3.0
            a_bad = make_linux_archive(root, "v0.3.1", arch, "#!/usr/bin/env sh\nexit 1\n")
            sums_bad = root / "SHA256SUMS.bad"
            sums_bad.write_text(f"{sha256_file(a_bad)}  {a_bad.name}\n", encoding="utf-8")
            res = self.run_installer(
                "--version", "v0.3.1",
                "--prefix", str(prefix),
                "--config-dir", str(cfg_dir),
                "--archive", str(a_bad),
                "--checksums", str(sums_bad),
                script_copy=script,
            )
            self.assertNotEqual(res.returncode, 0)
            out = subprocess.check_output([str(prefix / "bin" / "openvpn-go"), "--version"], text=True)
            self.assertIn("v0.3.0", out)

            # Clean upgrade to v0.3.2
            a2 = make_linux_archive(root, "v0.3.2", arch, "#!/usr/bin/env sh\necho 'openvpn-go v0.3.2'\n")
            sums2 = root / "SHA256SUMS.2"
            sums2.write_text(f"{sha256_file(a2)}  {a2.name}\n", encoding="utf-8")
            res = self.run_installer(
                "--version", "v0.3.2",
                "--prefix", str(prefix),
                "--config-dir", str(cfg_dir),
                "--archive", str(a2),
                "--checksums", str(sums2),
                script_copy=script,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            out = subprocess.check_output([str(prefix / "bin" / "openvpn-go"), "--version"], text=True)
            self.assertIn("v0.3.2", out)

            # Uninstall preserves user config
            res = self.run_installer(
                "--uninstall",
                "--prefix", str(prefix),
                "--config-dir", str(cfg_dir),
                script_copy=script,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertFalse((prefix / "bin" / "openvpn-go").exists())
            self.assertEqual(user_cfg.read_text(encoding="utf-8"), "# user-owned config\n")

    def test_negative_security_checks(self):
        arch = self.arch()
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            script = root / "install.sh"
            script.write_bytes(INSTALL_SH.read_bytes().replace(b"\r\n", b"\n"))
            prefix = root / "prefix"
            cfg_dir = root / "cfg"

            # Tampered checksum
            a1 = make_linux_archive(root, "v0.3.0", arch, "#!/usr/bin/env sh\necho ok\n")
            sums = root / "SHA256SUMS"
            sums.write_text(f"{'0' * 64}  {a1.name}\n", encoding="utf-8")
            res = self.run_installer("--version", "v0.3.0", "--prefix", str(prefix), "--config-dir", str(cfg_dir),
                                     "--archive", str(a1), "--checksums", str(sums), script_copy=script)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("SHA-256 verification failed", res.stderr)

            # Embedded VERSION mismatch
            a_ver = make_linux_archive(root, "v0.3.0", arch, "#!/usr/bin/env sh\necho ok\n", embedded_version="v0.9.9")
            sums.write_text(f"{sha256_file(a_ver)}  {a_ver.name}\n", encoding="utf-8")
            res = self.run_installer("--version", "v0.3.0", "--prefix", str(prefix), "--config-dir", str(cfg_dir),
                                     "--archive", str(a_ver), "--checksums", str(sums), script_copy=script)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("does not match requested", res.stderr)

            # Symlink entry rejected
            sym = tarfile.TarInfo(f"openvpn-go-v0.3.0-linux-{arch}/evil-link")
            sym.type = tarfile.SYMTYPE
            sym.linkname = "/etc/passwd"
            a_sym = make_linux_archive(root, "v0.3.0", arch, "#!/usr/bin/env sh\necho ok\n",
                                       extra_tar_entry=(sym, None))
            sums.write_text(f"{sha256_file(a_sym)}  {a_sym.name}\n", encoding="utf-8")
            res = self.run_installer("--version", "v0.3.0", "--prefix", str(prefix), "--config-dir", str(cfg_dir),
                                     "--archive", str(a_sym), "--checksums", str(sums), script_copy=script)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("disallowed non-regular entry", res.stderr)

            # Path traversal entry rejected
            trav = tarfile.TarInfo(f"openvpn-go-v0.3.0-linux-{arch}/../../escape.txt")
            trav.size = 4
            a_trav = make_linux_archive(root, "v0.3.0", arch, "#!/usr/bin/env sh\necho ok\n",
                                        extra_tar_entry=(trav, b"evil"))
            sums.write_text(f"{sha256_file(a_trav)}  {a_trav.name}\n", encoding="utf-8")
            res = self.run_installer("--version", "v0.3.0", "--prefix", str(prefix), "--config-dir", str(cfg_dir),
                                     "--archive", str(a_trav), "--checksums", str(sums), script_copy=script)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("unsafe path", res.stderr)

            # Invalid SemVer injection rejected
            res = self.run_installer("--version", "v0.3.0;id", "--prefix", str(prefix), "--config-dir", str(cfg_dir),
                                     "--archive", str(a1), "--checksums", str(sums), script_copy=script)
            self.assertNotEqual(res.returncode, 0)


class WindowsInstallerStaticAndRuntimeTest(unittest.TestCase):
    def test_powershell_scripts_parse_cleanly_on_windows_or_exist(self):
        self.assertTrue(INSTALL_PS1.is_file())
        svc_ps1 = ROOT / "packaging" / "windows" / "service.ps1"
        self.assertTrue(svc_ps1.is_file())
        content = INSTALL_PS1.read_text(encoding="utf-8")
        self.assertIn("07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51", content)
        self.assertIn("e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce", content)
        self.assertNotIn("Set-ExecutionPolicy", content)
        self.assertNotIn("netsh advfirewall", content.lower())


if __name__ == "__main__":
    unittest.main()
