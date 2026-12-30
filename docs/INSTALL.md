# Installing and Managing OpenVPN-Go

Release builds provide standalone `openvpn-go` executables, `ovpn-inspect`,
Linux `ovpn-xray`, service templates, sample configurations, license notices,
an SPDX SBOM, `SHA256SUMS` and GitHub build provenance attestations.

> **Historical releases note:** `v0.1.1` and `v0.2.0` were Go-module tags
> without uploaded standalone binary assets, and `v0.1.0-beta` shipped only
> `ovpn-inspect` and Linux `ovpn-xray`. The standalone `openvpn-go` CLI and
> installers ship starting with releases built from this generalized pipeline.

## Trust model and verification

Every release workflow run produces:

1. Platform archives (`linux-amd64.tar.gz`, `linux-arm64.tar.gz`,
   `windows-amd64.zip`, `darwin-arm64.tar.gz`).
2. Standalone `install.sh` and `install.ps1` scripts.
3. Canonical `SHA256SUMS`, `sbom.spdx.json` and GitHub SLSA build provenance
   attestations bound to the exact release commit and workflow.

`SHA256SUMS` downloaded from the same origin is integrity checking only; for
independent publisher authentication, pass `--verify-attestation` (Linux) or
`-VerifyAttestation` (Windows) with the GitHub CLI (`gh`) or verify the
bootstrap script digest printed in the release summary before execution.

## Linux installation (amd64 and arm64)

### Verified single-line install (pinned version)

Replace `VERSION` and `INSTALL_SH_SHA256` with the exact values from the
GitHub Release summary:

```sh
VERSION="vX.Y.Z"
INSTALL_SH_SHA256="<exact-sha256-from-release-summary>"
curl -fsSL --proto '=https' --tlsv1.2 -o install.sh \
  "https://github.com/HamedSanaei/openvpn-go/releases/download/${VERSION}/install.sh" \
  && printf '%s  install.sh\n' "$INSTALL_SH_SHA256" | sha256sum -c - \
  && sudo bash install.sh --version "$VERSION" --verify-attestation --install-systemd
```

### Two-step download and inspect (non-root user install)

```sh
curl -fsSL --proto '=https' --tlsv1.2 -o install.sh \
  "https://github.com/HamedSanaei/openvpn-go/releases/download/${VERSION}/install.sh"
less install.sh
bash install.sh --version "$VERSION"
```

- Root install paths: `/usr/local/bin` and `/etc/openvpn-go`.
- Non-root user install paths: `~/.local/bin` and `~/.config/openvpn-go`.
- Pass `--prerelease` only when intentionally opting into a prerelease tag.
- Offline/manual installation from verified local files:

```sh
bash install.sh --version "$VERSION" \
  --archive "./openvpn-go-${VERSION}-linux-amd64.tar.gz" \
  --checksums ./SHA256SUMS
```

### Linux systemd service lifecycle

Systemd unit templates (`openvpn-go-client@.service`,
`openvpn-go-server@.service`) validate configuration in `ExecStartPre`, run in
foreground (`Type=simple`), grant only `CAP_NET_ADMIN`, and never auto-start
after installation.

```sh
# Client service using /etc/openvpn-go/client-office.ovpn
sudo systemctl daemon-reload
sudo systemctl enable --now openvpn-go-client@office
sudo systemctl status openvpn-go-client@office
sudo journalctl -u openvpn-go-client@office -f
sudo systemctl restart openvpn-go-client@office
sudo systemctl stop openvpn-go-client@office

# Server service using /etc/openvpn-go/server-main.json
sudo systemctl enable --now openvpn-go-server@main
sudo systemctl status openvpn-go-server@main
sudo journalctl -u openvpn-go-server@main -f
```

Without systemd, run `openvpn-go client run` or `openvpn-go server run`
directly in the foreground under your chosen supervisor.

### Linux upgrade, rollback and uninstall

Re-running `install.sh --version vNEW` stages new binaries, backs up existing
binaries, verifies `openvpn-go --version`, and automatically restores the
previous binaries if verification fails. Existing configs under
`/etc/openvpn-go` (or `~/.config/openvpn-go`) are never overwritten.

```sh
sudo bash install.sh --uninstall
```

Uninstall removes binaries and unit templates while preserving user configs.

## Windows installation (amd64)

### Verified single-line PowerShell install (pinned version)

Replace `VERSION` and `INSTALL_PS1_SHA256` with the exact values from the
GitHub Release summary. The command does not change the system PowerShell
execution policy or Windows Firewall:

```powershell
$Version = "vX.Y.Z"
$ExpectedSha = "<exact-sha256-from-release-summary>"
Invoke-WebRequest -Uri "https://github.com/HamedSanaei/openvpn-go/releases/download/$Version/install.ps1" -OutFile install.ps1 -UseBasicParsing
if ((Get-FileHash install.ps1 -Algorithm SHA256).Hash.ToLowerInvariant() -ne $ExpectedSha) { throw "installer hash mismatch" }
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version $Version -VerifyAttestation -InstallWintun -AddToPath
```

- Elevated Administrator install paths: `C:\Program Files\openvpn-go` and `C:\ProgramData\openvpn-go`.
- Non-elevated user install paths: `%LOCALAPPDATA%\openvpn-go\bin` and `%LOCALAPPDATA%\openvpn-go\config`.
- Offline installation:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 `
  -Version $Version `
  -ArchivePath ".\openvpn-go-$Version-windows-amd64.zip" `
  -ChecksumsPath .\SHA256SUMS
```

### Windows Wintun 0.14.1 driver provenance and opt-in setup

Native Windows Layer-3 TUN support uses the official signed prebuilt
[Wintun 0.14.1](https://www.wintun.net/) DLL via its Permitted API. Because
the prebuilt Wintun binary is distributed under WireGuard LLC's Prebuilt
Binaries License (not MIT), `wintun.dll` is **not** committed to this
repository or bundled inside the MIT release ZIP.

Passing `-InstallWintun` to `install.ps1` downloads
`https://www.wintun.net/builds/wintun-0.14.1.zip`, verifies:

- Archive SHA-256: `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
- `bin/amd64/wintun.dll` SHA-256: `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`
- Windows Authenticode signature (`Status == Valid`, `CN=WireGuard LLC`)

and installs `wintun.dll` plus `Wintun.LICENSE.txt` alongside
`openvpn-go.exe`. At runtime, `openvpn-go.exe` re-verifies absolute path
confinement, SHA-256 and `WinVerifyTrust` before calling `LoadLibraryEx` and
never loads a DLL from the current directory or `PATH`.

### Windows native SCM service lifecycle

`openvpn-go.exe` implements native Windows Service Control Manager (`svc.Run`)
handling directly via `golang.org/x/sys/windows/svc`. From an elevated
Administrator PowerShell session:

```powershell
# Register client or server service (validates config and restricts config ACLs first; Manual start)
& "$env:ProgramFiles\openvpn-go\service.ps1" -Action install -Role client `
  -ConfigPath "$env:ProgramData\openvpn-go\client.ovpn" -TunName ovpn0

# Native PowerShell service management
Start-Service -Name openvpn-go-client
Get-Service -Name openvpn-go-client
Restart-Service -Name openvpn-go-client
Stop-Service -Name openvpn-go-client

# Inspect service events in Windows Event Viewer / PowerShell
Get-WinEvent -LogName Application -MaxEvents 20 | Where-Object { $_.Message -like '*openvpn-go*' }

# Remove service (preserves configuration files)
& "$env:ProgramFiles\openvpn-go\service.ps1" -Action remove -Role client
```

### Windows upgrade, rollback and uninstall

Re-running `install.ps1 -Version vNEW` backs up existing executables, verifies
`openvpn-go.exe --version`, and rolls back automatically on failure without
overwriting user configuration files.

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

## macOS (`darwin/arm64`)

The `darwin-arm64` archive provides `openvpn-go` (for `version`, `doctor`,
`inspect`, `client validate`, `server init`, `server validate`) and
`ovpn-inspect`. Native macOS TUN runtime (`client run` / `server run`) is
currently unsupported and returns `ErrUnsupported`.
