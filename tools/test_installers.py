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

            # Failed --install-systemd as non-root must not partially upgrade existing binaries
            if os.geteuid() != 0:
                a_good = make_linux_archive(root, "v0.3.0", arch, "#!/usr/bin/env sh\necho 'openvpn-go v0.3.0'\n")
                sums_good = root / "SHA256SUMS.good"
                sums_good.write_text(f"{sha256_file(a_good)}  {a_good.name}\n", encoding="utf-8")
                res = self.run_installer("--version", "v0.3.0", "--prefix", str(prefix), "--config-dir", str(cfg_dir),
                                         "--archive", str(a_good), "--checksums", str(sums_good), script_copy=script)
                self.assertEqual(res.returncode, 0, res.stderr)

                a_next = make_linux_archive(root, "v0.3.1", arch, "#!/usr/bin/env sh\necho 'openvpn-go v0.3.1'\n")
                sums_next = root / "SHA256SUMS.next"
                sums_next.write_text(f"{sha256_file(a_next)}  {a_next.name}\n", encoding="utf-8")
                res = self.run_installer("--version", "v0.3.1", "--prefix", str(prefix), "--config-dir", str(cfg_dir),
                                         "--archive", str(a_next), "--checksums", str(sums_next),
                                         "--install-systemd", script_copy=script)
                self.assertNotEqual(res.returncode, 0)
                out = subprocess.check_output([str(prefix / "bin" / "openvpn-go"), "--version"], text=True)
                self.assertIn("v0.3.0", out)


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
        svc_content = svc_ps1.read_text(encoding="utf-8")
        self.assertIn("$LASTEXITCODE -ne 0", svc_content)
        self.assertIn("Assert-ProtectedAcl", svc_content)
        self.assertIn("Restore-SavedAcls", svc_content)
        self.assertIn("CredentialsFile", svc_content)
        self.assertIn("ProfileRoot", svc_content)

    @unittest.skipUnless(platform.system() == "Windows", "Windows PowerShell runtime tests run on Windows")
    def test_windows_service_acl_hardening_and_rollback(self):
        svc_ps1 = ROOT / "packaging" / "windows" / "service.ps1"
        with TemporaryDirectory() as tmp:
            ps_script = Path(tmp) / "test_service_acl.ps1"
            ps_script.write_text(
                f"""
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
. "{svc_ps1}"

$tmp = "{tmp}"
$protectedRoot = Join-Path $tmp "protected-services"
$svcDir = Join-Path $protectedRoot "openvpn-go-server"
$pkiDir = Join-Path $svcDir "pki"
New-Item -ItemType Directory -Force -Path $pkiDir | Out-Null

$fakeBin = Join-Path $tmp "openvpn-go.exe"
Set-Content -LiteralPath $fakeBin -Value "placeholder"
$cert = Join-Path $pkiDir "server.crt"
$key = Join-Path $pkiDir "server.key"
$ca = Join-Path $pkiDir "ca.crt"
$tlsKey = Join-Path $pkiDir "ta.key"
Set-Content -LiteralPath $cert -Value "cert"
Set-Content -LiteralPath $key -Value "key"
Set-Content -LiteralPath $ca -Value "ca"
Set-Content -LiteralPath $tlsKey -Value "ta"

$serverJson = Join-Path $svcDir "server.json"
@{{
    network = "udp"
    listen = "127.0.0.1:1194"
    certificate_file = "pki/server.crt"
    key_file = "pki/server.key"
    client_ca_file = "pki/ca.crt"
    control_protection = @{{ mode = "tls-crypt"; key_file = "pki/ta.key" }}
}} | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $serverJson -Encoding UTF8

$currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$testAllowedSids = @("S-1-5-18", "S-1-5-32-544", $currentSid) | Select-Object -Unique
$testOwnerSids = @("S-1-5-18", "S-1-5-32-544", $currentSid) | Select-Object -Unique
$noopElev = {{ }}
$noSvc = {{ param($n) $false }}
$okVal = {{ param($b, $a) $global:LASTEXITCODE = 0 }}

# 1. Unsafe configuration directory (outside ProtectedRoot) must fail before touching ACL or registering service.
$unsafeDir = Join-Path $tmp "user-desktop"
New-Item -ItemType Directory -Force -Path $unsafeDir | Out-Null
$unsafeCfg = Join-Path $unsafeDir "server.json"
Copy-Item -LiteralPath $serverJson -Destination $unsafeCfg
$regCalled = $false
$threw = $false
try {{
    Install-OpenVpnService -Role server -ServiceName "test-unsafe" -BinaryPath $fakeBin `
        -ConfigPath $unsafeCfg -ProtectedRoot $protectedRoot -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids `
        -ElevationCheck $noopElev -ServiceExistsCheck $noSvc -ValidateRunner $okVal `
        -ServiceRegistrar {{ param($n,$b,$r) $script:regCalled = $true }}
}} catch {{
    if ($_.Exception.Message -match "Unsafe configuration directory") {{ $threw = $true }}
}}
if (-not $threw -or $regCalled) {{ throw "Test 1 failed: unsafe config dir was not rejected cleanly" }}

# 2. Private key outside protected directory must be rejected before touching ACLs.
$outsideKey = Join-Path $tmp "outside.key"
Set-Content -LiteralPath $outsideKey -Value "secret"
$badKeyJson = Join-Path $svcDir "bad-key-server.json"
@{{
    network = "udp"
    listen = "127.0.0.1:1194"
    certificate_file = "pki/server.crt"
    key_file = $outsideKey
    client_ca_file = "pki/ca.crt"
}} | ConvertTo-Json | Set-Content -LiteralPath $badKeyJson -Encoding UTF8
$threw = $false
try {{
    Install-OpenVpnService -Role server -ServiceName "test-badkey" -BinaryPath $fakeBin `
        -ConfigPath $badKeyJson -ProtectedRoot $protectedRoot -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids `
        -ElevationCheck $noopElev -ServiceExistsCheck $noSvc -ValidateRunner $okVal `
        -ServiceRegistrar {{ param($n,$b,$r) $script:regCalled = $true }}
}} catch {{
    if ($_.Exception.Message -match "outside protected service directory") {{ $threw = $true }}
}}
if (-not $threw -or $regCalled) {{ throw "Test 2 failed: outside private key was not rejected" }}

# 3. icacls failure (non-zero exit code) must fail and roll back prior SDDL, never calling New-Service.
$failIcacls = Join-Path $tmp "fail-icacls.cmd"
Set-Content -LiteralPath $failIcacls -Value "@echo off`r`nexit /b 5"
$origSddl = (Get-Acl -LiteralPath $svcDir).Sddl
$threw = $false
try {{
    Install-OpenVpnService -Role server -ServiceName "test-icacls-fail" -BinaryPath $fakeBin `
        -ConfigPath $serverJson -ProtectedRoot $protectedRoot -IcaclsPath $failIcacls `
        -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids -ElevationCheck $noopElev -ServiceExistsCheck $noSvc `
        -ValidateRunner $okVal -ServiceRegistrar {{ param($n,$b,$r) $script:regCalled = $true }}
}} catch {{
    if ($_.Exception.Message -match "icacls.exe failed") {{ $threw = $true }}
}}
if (-not $threw -or $regCalled) {{ throw "Test 3 failed: icacls non-zero exit did not abort" }}
if ((Get-Acl -LiteralPath $svcDir).Sddl -ne $origSddl) {{ throw "Test 3 failed: SDDL not preserved" }}

# 4. ACL verification failure (icacls exits 0 without actually protecting ACL) must fail and never call New-Service.
$noopIcacls = Join-Path $tmp "noop-icacls.cmd"
Set-Content -LiteralPath $noopIcacls -Value "@echo off`r`nexit /b 0"
$threw = $false
try {{
    Install-OpenVpnService -Role server -ServiceName "test-acl-verify-fail" -BinaryPath $fakeBin `
        -ConfigPath $serverJson -ProtectedRoot $protectedRoot -IcaclsPath $noopIcacls `
        -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids -ElevationCheck $noopElev -ServiceExistsCheck $noSvc `
        -ValidateRunner $okVal -ServiceRegistrar {{ param($n,$b,$r) $script:regCalled = $true }}
}} catch {{
    if ($_.Exception.Message -match "ACL verification failed") {{ $threw = $true }}
}}
if (-not $threw -or $regCalled) {{ throw "Test 4 failed: ACL verification did not reject unprotected ACL" }}

# 4b. Untrusted owner SID MUST be rejected even when DACL ACEs match allowed principals.
$threw = $false
try {{
    Install-OpenVpnService -Role server -ServiceName "test-owner-fail" -BinaryPath $fakeBin `
        -ConfigPath $serverJson -ProtectedRoot $protectedRoot -IcaclsPath $noopIcacls `
        -AllowedSids $testAllowedSids -AllowedOwnerSids @("S-1-5-18", "S-1-5-32-544") `
        -ElevationCheck $noopElev -ServiceExistsCheck $noSvc -ValidateRunner $okVal `
        -ServiceRegistrar {{ param($n,$b,$r) $script:regCalled = $true }}
}} catch {{
    if ($_.Exception.Message -match "untrusted owner SID") {{ $threw = $true }}
}}
if (-not $threw -or $regCalled) {{ throw "Test 4b failed: untrusted owner SID was not rejected" }}

# 5. Service registration failure must roll back ACLs applied by real icacls.exe.
$origDirProtected = (Get-Acl -LiteralPath $svcDir).AreAccessRulesProtected
$origKeyProtected = (Get-Acl -LiteralPath $key).AreAccessRulesProtected
$threw = $false
try {{
    Install-OpenVpnService -Role server -ServiceName "test-reg-fail" -BinaryPath $fakeBin `
        -ConfigPath $serverJson -ProtectedRoot $protectedRoot -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids `
        -ElevationCheck $noopElev -ServiceExistsCheck $noSvc -ValidateRunner $okVal `
        -ServiceRegistrar {{ param($n,$b,$r) throw "simulated SCM registration failure" }}
}} catch {{
    if ($_.Exception.Message -match "simulated SCM registration failure") {{ $threw = $true }}
}}
if (-not $threw) {{ throw "Test 5 failed: registration failure did not propagate" }}
if ((Get-Acl -LiteralPath $svcDir).AreAccessRulesProtected -ne $origDirProtected) {{
    throw "Test 5 failed: svcDir ACL was not rolled back after registration failure"
}}
if ((Get-Acl -LiteralPath $key).AreAccessRulesProtected -ne $origKeyProtected) {{
    throw "Test 5 failed: private key ACL was not rolled back after registration failure"
}}

# 6. Client role with -CredentialsFile and -ProfileRoot recursively protects child files
# (even ones with a pre-existing protected permissive Everyone DACL!), rejects reparse points
# inside ProfileRoot, and rolls back child ACLs on registration failure.
$cliSvcDir = Join-Path $protectedRoot "openvpn-go-client"
$cliRoot = Join-Path $cliSvcDir "pki"
New-Item -ItemType Directory -Force -Path $cliRoot | Out-Null
$cliOvpn = Join-Path $cliSvcDir "client.ovpn"
$cliCreds = Join-Path $cliSvcDir "auth.txt"
$cliChildKey = Join-Path $cliRoot "client.key"
Set-Content -LiteralPath $cliOvpn -Value "client"
Set-Content -LiteralPath $cliCreds -Value "user`npass"
Set-Content -LiteralPath $cliChildKey -Value "private-key-material"
# Give child key a protected permissive Everyone ACL that parent inheritance would NOT fix!
& "$env:SystemRoot\\System32\\icacls.exe" $cliChildKey /inheritance:r /grant:r "*S-1-5-18:F" /grant:r "*S-1-5-32-544:F" /grant:r "*${{currentSid}}:F" /grant:r "*S-1-1-0:RX" | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw "failed to set permissive child key ACL" }}

# 6a. Reparse point (junction) inside ProfileRoot must be rejected before modifying any ACL.
$outsideDir = Join-Path $tmp "outside-pki"
New-Item -ItemType Directory -Force -Path $outsideDir | Out-Null
$badJunction = Join-Path $cliRoot "evil-link"
& "$env:SystemRoot\\System32\\cmd.exe" /c mklink /J "$badJunction" "$outsideDir" | Out-Null
$threw = $false
try {{
    Install-OpenVpnService -Role client -ServiceName "test-client-junction" -BinaryPath $fakeBin `
        -ConfigPath $cliOvpn -ProtectedRoot $protectedRoot -CredentialsFile $cliCreds -ProfileRoot $cliRoot `
        -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids -ElevationCheck $noopElev -ServiceExistsCheck $noSvc `
        -ValidateRunner $okVal -ServiceRegistrar {{ param($n,$b,$r) $script:regCalled = $true }}
}} catch {{
    if ($_.Exception.Message -match "reparse point") {{ $threw = $true }}
}}
Remove-Item -LiteralPath $badJunction -Force
if (-not $threw -or $regCalled) {{ throw "Test 6a failed: junction inside ProfileRoot was not rejected" }}

# 6b. Registration failure rolls back child key ACL cleanly.
$origChildSddl = (Get-Acl -LiteralPath $cliChildKey).Sddl
$threw = $false
try {{
    Install-OpenVpnService -Role client -ServiceName "test-client-rb" -BinaryPath $fakeBin `
        -ConfigPath $cliOvpn -ProtectedRoot $protectedRoot -CredentialsFile $cliCreds -ProfileRoot $cliRoot `
        -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids -ElevationCheck $noopElev -ServiceExistsCheck $noSvc `
        -ValidateRunner $okVal -ServiceRegistrar {{ param($n,$b,$r) throw "simulated client reg fail" }}
}} catch {{
    if ($_.Exception.Message -match "simulated client reg fail") {{ $threw = $true }}
}}
if (-not $threw) {{ throw "Test 6b failed: client reg error did not propagate" }}
$restoredEveryone = (Get-Acl -LiteralPath $cliChildKey).Access | Where-Object {{ $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq "S-1-1-0" }}
if (-not $restoredEveryone) {{ throw "Test 6b failed: child key ACL was not rolled back after failure" }}

# 6c. Successful install hardens and verifies child key (removing Everyone), forwards identical options.
$seenValArgs = @()
$seenBinPath = ""
Install-OpenVpnService -Role client -ServiceName "test-client-ok" -BinaryPath $fakeBin `
    -ConfigPath $cliOvpn -ProtectedRoot $protectedRoot -CredentialsFile $cliCreds -ProfileRoot $cliRoot `
    -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids -ElevationCheck $noopElev -ServiceExistsCheck $noSvc `
    -ValidateRunner {{ param($b, $a) $script:seenValArgs = $a; $global:LASTEXITCODE = 0 }} `
    -ServiceRegistrar {{ param($n, $bp, $r) $script:seenBinPath = $bp }}
if (-not ($seenValArgs -contains "--credentials-file") -or -not ($seenValArgs -contains $cliCreds)) {{
    throw "Test 6c failed: validate args missing --credentials-file"
}}
if (-not ($seenValArgs -contains "--root") -or -not ($seenValArgs -contains $cliRoot)) {{
    throw "Test 6c failed: validate args missing --root"
}}
if (-not ($seenValArgs -contains "--service")) {{
    throw "Test 6c failed: validate args missing --service"
}}
if ($seenBinPath -notlike "*--credentials-file `"$cliCreds`"*" -or $seenBinPath -notlike "*--root `"$cliRoot`"*") {{
    throw "Test 6c failed: registered service BinaryPathName missing credentials/root options: $seenBinPath"
}}
Assert-ProtectedAcl -Path $cliSvcDir -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids
Assert-ProtectedAcl -Path $cliCreds -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids
Assert-ProtectedAcl -Path $cliChildKey -AllowedSids $testAllowedSids -AllowedOwnerSids $testOwnerSids
Write-Output "ALL_SERVICE_ACL_TESTS_OK"
""",
                encoding="utf-8",
            )
            res = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ps_script)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
            self.assertIn("ALL_SERVICE_ACL_TESTS_OK", res.stdout)

    @unittest.skipUnless(platform.system() == "Windows", "Windows install.ps1 rollback test runs on Windows")
    def test_windows_installer_wintun_failure_rolls_back_upgrade(self):
        # Build a real minimal executable (or reuse cmd.exe? Better: compile tiny dummy go binary
        # or test with a real compiled openvpn-go.exe? We can copy cmd / or compile tiny .exe with go!).
        # Actually, let's check if go.exe is on PATH or locate a valid PE binary, or build a tiny stub!
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            install_dir = root / "install"
            cfg_dir = root / "config"
            cfg_dir.mkdir(parents=True)
            user_cfg = cfg_dir / "client.ovpn"
            user_cfg.write_text("# user-owned windows config\n", encoding="utf-8")

            # Use real Windows where.exe as a harmless PE binary that exits 0 on `--version`?
            # No, `where.exe --version` exits 1! Instead, create a tiny real PE via `csc.exe`
            # (always present in .NET Framework on Windows) that prints the version string!
            csc = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "Microsoft.NET" / "Framework64" / "v4.0.30319" / "csc.exe"
            if not csc.is_file():
                self.skipTest("csc.exe unavailable to compile stub executable")

            def make_exe(version: str) -> bytes:
                src = root / f"stub_{version}.cs"
                out = root / f"stub_{version}.exe"
                src.write_text(
                    f'using System; class P {{ static int Main() {{ Console.WriteLine("openvpn-go {version}"); return 0; }} }}\n',
                    encoding="utf-8",
                )
                r = subprocess.run([str(csc), "/nologo", f"/out:{out}", str(src)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                return out.read_bytes()

            exe_v1 = make_exe("v0.3.0")
            exe_v2 = make_exe("v0.3.1")
            a1 = make_windows_archive(root, "v0.3.0", exe_v1, extra_entry=("openvpn-go-v0.3.0-windows-amd64/windows/service.ps1", "# v0.3.0\n"))
            s1 = root / "SHA256SUMS.1"
            s1.write_text(f"{sha256_file(a1)}  {a1.name}\n", encoding="utf-8")

            r1 = subprocess.run(
                [
                    "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(INSTALL_PS1),
                    "-Version", "v0.3.0", "-InstallDir", str(install_dir), "-ConfigDir", str(cfg_dir),
                    "-ArchivePath", str(a1), "-ChecksumsPath", str(s1),
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
            out1 = subprocess.check_output([str(install_dir / "openvpn-go.exe"), "--version"], text=True)
            self.assertIn("v0.3.0", out1)
            self.assertIn("# v0.3.0", (install_dir / "service.ps1").read_text(encoding="utf-8"))

            # Attempt upgrade to v0.3.1 with a corrupted Wintun ZIP -> must fail AND roll back binaries & service.ps1!
            a2 = make_windows_archive(root, "v0.3.1", exe_v2, extra_entry=("openvpn-go-v0.3.1-windows-amd64/windows/service.ps1", "# v0.3.1\n"))
            s2 = root / "SHA256SUMS.2"
            s2.write_text(f"{sha256_file(a2)}  {a2.name}\n", encoding="utf-8")
            bad_wintun = root / "bad-wintun.zip"
            bad_wintun.write_bytes(b"corrupted-not-wintun")

            r2 = subprocess.run(
                [
                    "powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(INSTALL_PS1),
                    "-Version", "v0.3.1", "-InstallDir", str(install_dir), "-ConfigDir", str(cfg_dir),
                    "-ArchivePath", str(a2), "-ChecksumsPath", str(s2),
                    "-InstallWintun", "-WintunArchivePath", str(bad_wintun),
                ],
                capture_output=True, text=True,
            )
            self.assertNotEqual(r2.returncode, 0, "expected corrupted Wintun upgrade to fail")
            # Previous v0.3.0 executable and service.ps1 MUST be restored cleanly!
            out_after = subprocess.check_output([str(install_dir / "openvpn-go.exe"), "--version"], text=True)
            self.assertIn("v0.3.0", out_after)
            self.assertIn("# v0.3.0", (install_dir / "service.ps1").read_text(encoding="utf-8"))
            self.assertFalse((install_dir / "wintun.dll").exists())
            self.assertEqual(user_cfg.read_text(encoding="utf-8"), "# user-owned windows config\n")


if __name__ == "__main__":
    unittest.main()
