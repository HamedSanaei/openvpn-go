[CmdletBinding()]
param(
    [string]$Version = "",
    [switch]$Prerelease,
    [string]$InstallDir = "",
    [string]$ConfigDir = "",
    [string]$ArchivePath = "",
    [string]$ChecksumsPath = "",
    [switch]$VerifyAttestation,
    [switch]$InstallWintun,
    [string]$WintunArchivePath = "",
    [switch]$AddToPath,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Enforce TLS 1.2+ without altering global execution policy or firewall rules.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$Repo = if ($env:OPENVPN_GO_REPO) { $env:OPENVPN_GO_REPO } else { "HamedSanaei/openvpn-go" }
$ApiBase = if ($env:OPENVPN_GO_API_BASE) { $env:OPENVPN_GO_API_BASE } else { "https://api.github.com/repos/$Repo" }
$DownloadBase = if ($env:OPENVPN_GO_DOWNLOAD_BASE) { $env:OPENVPN_GO_DOWNLOAD_BASE } else { "https://github.com/$Repo/releases/download" }

# Pinned official Wintun 0.14.1 metadata (https://www.wintun.net/).
$WintunVersion = "0.14.1"
$WintunUrl = "https://www.wintun.net/builds/wintun-0.14.1.zip"
$WintunZipSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
$WintunDllSha256ByArch = @{
    "amd64" = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
    "arm64" = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80"
}

function Fail([string]$Message) {
    throw "openvpn-go install error: $Message"
}

function Test-SemVer([string]$Value) {
    return $Value -match '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?$'
}

function Test-IsElevated {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-TargetArch {
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) {
        $arch = $env:PROCESSOR_ARCHITEW6432
    }
    switch ($arch.ToUpperInvariant()) {
        "AMD64" { return "amd64" }
        default { Fail "unsupported Windows architecture '$arch' (release artifacts currently target windows-amd64)" }
    }
}

function Invoke-HttpsDownload([string]$Url, [string]$OutFile) {
    if (-not $Url.StartsWith("https://", [StringComparison]::OrdinalIgnoreCase)) {
        Fail "refusing non-HTTPS download URL '$Url'"
    }
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
}

function Resolve-LatestVersion([bool]$AllowPrerelease) {
    $headers = @{ "User-Agent" = "openvpn-go-installer" }
    if ($AllowPrerelease) {
        $releases = Invoke-RestMethod -Uri "$ApiBase/releases?per_page=20" -Headers $headers -UseBasicParsing
        foreach ($rel in $releases) {
            if ($rel.draft) { continue }
            if (Test-SemVer $rel.tag_name) { return [string]$rel.tag_name }
        }
        Fail "no matching GitHub release found"
    }
    $latest = Invoke-RestMethod -Uri "$ApiBase/releases/latest" -Headers $headers -UseBasicParsing
    if ($latest.draft -or $latest.prerelease -or -not (Test-SemVer $latest.tag_name)) {
        Fail "could not resolve a valid latest stable SemVer release"
    }
    return [string]$latest.tag_name
}

function Assert-ManifestSha256([string]$FilePath, [string]$ManifestPath, [string]$ExpectedName) {
    $expected = $null
    foreach ($line in Get-Content -Path $ManifestPath) {
        if ($line -match '^([0-9a-fA-F]{64})  (.+)$') {
            if ($Matches[2] -eq $ExpectedName) {
                $expected = $Matches[1].ToLowerInvariant()
                break
            }
        }
    }
    if (-not $expected) {
        Fail "archive '$ExpectedName' not listed in SHA256SUMS"
    }
    $actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
        Fail "SHA-256 mismatch for '$ExpectedName' (got $actual, want $expected)"
    }
}

function Expand-ZipSafely([string]$ZipPath, [string]$DestDir, [string]$RequiredRootPrefix) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $destFull = [IO.Path]::GetFullPath($DestDir)
    if (-not $destFull.EndsWith([IO.Path]::DirectorySeparatorChar)) {
        $destFull += [IO.Path]::DirectorySeparatorChar
    }
    $zip = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        if ($zip.Entries.Count -eq 0) {
            Fail "ZIP archive is empty"
        }
        foreach ($entry in $zip.Entries) {
            $norm = $entry.FullName.Replace('\', '/')
            if ($norm.StartsWith('/') -or $norm.Contains('..') -or $norm.Contains(':')) {
                Fail "ZIP entry has unsafe path '$($entry.FullName)'"
            }
            if ($RequiredRootPrefix -and -not ($norm -eq $RequiredRootPrefix -or $norm.StartsWith("$RequiredRootPrefix/"))) {
                Fail "ZIP entry '$norm' escapes expected root '$RequiredRootPrefix'"
            }
            $targetPath = [IO.Path]::GetFullPath((Join-Path $destFull $entry.FullName))
            if (-not $targetPath.StartsWith($destFull, [StringComparison]::OrdinalIgnoreCase)) {
                Fail "ZIP entry '$($entry.FullName)' resolves outside staging directory"
            }
            if ($norm.EndsWith('/')) {
                New-Item -ItemType Directory -Force -Path $targetPath | Out-Null
            } else {
                $parent = Split-Path -Parent $targetPath
                if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
                [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $targetPath, $true)
            }
        }
    } finally {
        $zip.Dispose()
    }
}

function Install-VerifiedWintun([string]$TargetDir, [string]$Arch, [string]$LocalZip) {
    $expectedDllHash = $WintunDllSha256ByArch[$Arch]
    if (-not $expectedDllHash) {
        Fail "no pinned Wintun $WintunVersion digest for architecture '$Arch'"
    }
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("openvpn-go-wintun-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmp | Out-Null
    try {
        $zipFile = Join-Path $tmp "wintun-$WintunVersion.zip"
        if ($LocalZip) {
            if (-not (Test-Path -LiteralPath $LocalZip -PathType Leaf)) {
                Fail "Wintun archive not found: $LocalZip"
            }
            Copy-Item -LiteralPath $LocalZip -Destination $zipFile
        } else {
            Invoke-HttpsDownload -Url $WintunUrl -OutFile $zipFile
        }
        $actualZipHash = (Get-FileHash -Path $zipFile -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualZipHash -ne $WintunZipSha256) {
            Fail "Wintun archive SHA-256 mismatch (got $actualZipHash, want $WintunZipSha256)"
        }
        $extract = Join-Path $tmp "extract"
        New-Item -ItemType Directory -Force -Path $extract | Out-Null
        Expand-ZipSafely -ZipPath $zipFile -DestDir $extract -RequiredRootPrefix "wintun"

        $dllSrc = Join-Path $extract "wintun\bin\$Arch\wintun.dll"
        $licSrc = Join-Path $extract "wintun\LICENSE.txt"
        if (-not (Test-Path -LiteralPath $dllSrc -PathType Leaf)) {
            Fail "Wintun archive missing bin/$Arch/wintun.dll"
        }
        $actualDllHash = (Get-FileHash -Path $dllSrc -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualDllHash -ne $expectedDllHash) {
            Fail "wintun.dll SHA-256 mismatch (got $actualDllHash, want $expectedDllHash)"
        }
        $sig = Get-AuthenticodeSignature -LiteralPath $dllSrc
        if ($sig.Status -ne "Valid") {
            Fail "wintun.dll Authenticode signature check failed: $($sig.Status) ($($sig.StatusMessage))"
        }
        New-Item -ItemType Directory -Force -Path $TargetDir | Out-Null
        Copy-Item -LiteralPath $dllSrc -Destination (Join-Path $TargetDir "wintun.dll") -Force
        if (Test-Path -LiteralPath $licSrc -PathType Leaf) {
            Copy-Item -LiteralPath $licSrc -Destination (Join-Path $TargetDir "Wintun.LICENSE.txt") -Force
        }
        Write-Output "Installed verified official Wintun $WintunVersion ($Arch) into $TargetDir"
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$elevated = Test-IsElevated
if (-not $InstallDir) {
    $InstallDir = if ($elevated) { Join-Path $env:ProgramFiles "openvpn-go" } else { Join-Path $env:LOCALAPPDATA "openvpn-go\bin" }
}
if (-not $ConfigDir) {
    $ConfigDir = if ($elevated) { Join-Path $env:ProgramData "openvpn-go" } else { Join-Path $env:LOCALAPPDATA "openvpn-go\config" }
}

if ($Uninstall) {
    foreach ($file in @("openvpn-go.exe", "ovpn-inspect.exe", "service.ps1", "wintun.dll", "Wintun.LICENSE.txt")) {
        $p = Join-Path $InstallDir $file
        if (Test-Path -LiteralPath $p) {
            Remove-Item -LiteralPath $p -Force
            Write-Output "Removed $p"
        }
    }
    Write-Output "Uninstall complete. User configuration directory preserved at $ConfigDir"
    exit 0
}

$arch = Get-TargetArch
$target = "windows-$arch"

$work = Join-Path ([IO.Path]::GetTempPath()) ("openvpn-go-install-" + [Guid]::NewGuid().ToString("N"))
$backup = Join-Path $work "backup"
$extract = Join-Path $work "extract"
New-Item -ItemType Directory -Force -Path $backup, $extract | Out-Null

try {
    if ($ArchivePath -or $ChecksumsPath) {
        if (-not ($ArchivePath -and $ChecksumsPath)) {
            Fail "-ArchivePath and -ChecksumsPath must be provided together"
        }
        if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) { Fail "archive not found: $ArchivePath" }
        if (-not (Test-Path -LiteralPath $ChecksumsPath -PathType Leaf)) { Fail "checksums manifest not found: $ChecksumsPath" }
        $archiveName = Split-Path -Leaf $ArchivePath
        if (-not $Version) {
            if ($archiveName -match "^openvpn-go-(v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?)-$target\.zip$") {
                $Version = $Matches[1]
            }
        }
        if (-not (Test-SemVer $Version)) { Fail "could not determine valid SemVer version (pass -Version)" }
        $expectedArchive = "openvpn-go-$Version-$target.zip"
        if ($archiveName -ne $expectedArchive) {
            Fail "archive name '$archiveName' does not match expected '$expectedArchive'"
        }
        $localArchive = Join-Path $work $expectedArchive
        $localChecksums = Join-Path $work "SHA256SUMS"
        Copy-Item -LiteralPath $ArchivePath -Destination $localArchive
        Copy-Item -LiteralPath $ChecksumsPath -Destination $localChecksums
    } else {
        if (-not $Version) {
            $Version = Resolve-LatestVersion -AllowPrerelease:$Prerelease
        } elseif (-not (Test-SemVer $Version)) {
            Fail "invalid SemVer version '$Version'"
        }
        $expectedArchive = "openvpn-go-$Version-$target.zip"
        $localArchive = Join-Path $work $expectedArchive
        $localChecksums = Join-Path $work "SHA256SUMS"
        Invoke-HttpsDownload -Url "$DownloadBase/$Version/$expectedArchive" -OutFile $localArchive
        Invoke-HttpsDownload -Url "$DownloadBase/$Version/SHA256SUMS" -OutFile $localChecksums
    }

    Assert-ManifestSha256 -FilePath $localArchive -ManifestPath $localChecksums -ExpectedName $expectedArchive

    if ($VerifyAttestation) {
        if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
            Fail "-VerifyAttestation requires GitHub CLI (gh)"
        }
        & gh attestation verify $localArchive `
            --repo $Repo `
            --signer-workflow "$Repo/.github/workflows/release.yml" `
            --deny-self-hosted-runners `
            --predicate-type "https://slsa.dev/provenance/v1"
        if ($LASTEXITCODE -ne 0) {
            Fail "GitHub build provenance attestation verification failed"
        }
    }

    $rootName = "openvpn-go-$Version-$target"
    Expand-ZipSafely -ZipPath $localArchive -DestDir $extract -RequiredRootPrefix $rootName
    $stage = Join-Path $extract $rootName

    $versionFile = Join-Path $stage "VERSION"
    if (-not (Test-Path -LiteralPath $versionFile -PathType Leaf)) { Fail "release archive missing VERSION file" }
    $embeddedVersion = (Get-Content -LiteralPath $versionFile -Raw).Trim()
    if ($embeddedVersion -ne $Version) {
        Fail "archive VERSION '$embeddedVersion' does not match requested '$Version'"
    }

    $bins = @("openvpn-go.exe", "ovpn-inspect.exe")
    foreach ($bin in $bins) {
        if (-not (Test-Path -LiteralPath (Join-Path $stage $bin) -PathType Leaf)) {
            Fail "release archive missing '$bin'"
        }
    }

    New-Item -ItemType Directory -Force -Path $InstallDir, $ConfigDir | Out-Null

    # Back up all managed installation files for full transactional rollback on
    # any failure, including optional Wintun installation or post-copy steps.
    $managedFiles = @("openvpn-go.exe", "ovpn-inspect.exe", "service.ps1", "wintun.dll", "Wintun.LICENSE.txt")
    foreach ($file in $managedFiles) {
        $existing = Join-Path $InstallDir $file
        if (Test-Path -LiteralPath $existing -PathType Leaf) {
            Copy-Item -LiteralPath $existing -Destination (Join-Path $backup $file) -Force
        }
    }

    $createdExamples = New-Object System.Collections.Generic.List[string]
    $pathModified = $false
    $pathScope = if ($elevated) { "Machine" } else { "User" }
    $previousPath = $null

    try {
        foreach ($bin in $bins) {
            $tmpDst = Join-Path $InstallDir ".$bin.new"
            Copy-Item -LiteralPath (Join-Path $stage $bin) -Destination $tmpDst -Force
            Move-Item -LiteralPath $tmpDst -Destination (Join-Path $InstallDir $bin) -Force
        }
        $svcSrc = Join-Path $stage "windows\service.ps1"
        if (Test-Path -LiteralPath $svcSrc -PathType Leaf) {
            $tmpSvc = Join-Path $InstallDir ".service.ps1.new"
            Copy-Item -LiteralPath $svcSrc -Destination $tmpSvc -Force
            Move-Item -LiteralPath $tmpSvc -Destination (Join-Path $InstallDir "service.ps1") -Force
        }
        $exePath = Join-Path $InstallDir "openvpn-go.exe"
        & $exePath --version | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Fail "installed openvpn-go.exe --version exited with $LASTEXITCODE"
        }

        # Copy examples only if absent; never overwrite user configuration.
        $exDir = Join-Path $stage "examples"
        if (Test-Path -LiteralPath $exDir -PathType Container) {
            $dstExDir = Join-Path $ConfigDir "examples"
            New-Item -ItemType Directory -Force -Path $dstExDir | Out-Null
            Get-ChildItem -LiteralPath $exDir -File | ForEach-Object {
                $dstFile = Join-Path $dstExDir $_.Name
                if (-not (Test-Path -LiteralPath $dstFile)) {
                    Copy-Item -LiteralPath $_.FullName -Destination $dstFile
                    $createdExamples.Add($dstFile)
                }
            }
        }

        if ($InstallWintun) {
            Install-VerifiedWintun -TargetDir $InstallDir -Arch $arch -LocalZip $WintunArchivePath
        }

        if ($AddToPath) {
            $previousPath = [Environment]::GetEnvironmentVariable("Path", $pathScope)
            $entries = @()
            if ($previousPath) { $entries = $previousPath.Split(';') | Where-Object { $_ -ne "" } }
            if (-not ($entries | Where-Object { $_.TrimEnd('\').Equals($InstallDir.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase) })) {
                $newPath = ($entries + $InstallDir) -join ';'
                [Environment]::SetEnvironmentVariable("Path", $newPath, $pathScope)
                $pathModified = $true
                Write-Output "Added $InstallDir to $pathScope PATH"
            }
        }
    } catch {
        foreach ($file in $managedFiles) {
            $bak = Join-Path $backup $file
            $dst = Join-Path $InstallDir $file
            $tmpNew = Join-Path $InstallDir ".$file.new"
            Remove-Item -LiteralPath $tmpNew -Force -ErrorAction SilentlyContinue
            if (Test-Path -LiteralPath $bak -PathType Leaf) {
                Copy-Item -LiteralPath $bak -Destination $dst -Force -ErrorAction SilentlyContinue
            } else {
                Remove-Item -LiteralPath $dst -Force -ErrorAction SilentlyContinue
            }
        }
        foreach ($exFile in $createdExamples) {
            Remove-Item -LiteralPath $exFile -Force -ErrorAction SilentlyContinue
        }
        if ($pathModified) {
            [Environment]::SetEnvironmentVariable("Path", $previousPath, $pathScope)
        }
        throw
    }

    Write-Output "Installed openvpn-go $Version ($target) into $InstallDir"
    Write-Output "Config directory: $ConfigDir (existing configs preserved)"
    Write-Output "Next steps: run `"$InstallDir\openvpn-go.exe`" doctor before starting a tunnel."
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
