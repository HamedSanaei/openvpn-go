[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("install", "remove", "status")]
    [string]$Action,

    [ValidateSet("client", "server")]
    [string]$Role = "client",

    [string]$ServiceName = "",
    [string]$BinaryPath = "$env:ProgramFiles\openvpn-go\openvpn-go.exe",
    [string]$ConfigPath = "",
    [string]$TunName = "ovpn0",
    [string]$WintunDllPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Assert-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Windows service installation/removal requires an elevated Administrator PowerShell session."
    }
}

if (-not $ServiceName) {
    $ServiceName = "openvpn-go-$Role"
}
if ($ServiceName -notmatch '^[A-Za-z0-9_-]{1,64}$') {
    throw "Invalid ServiceName '$ServiceName'."
}

switch ($Action) {
    "status" {
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $svc) {
            Write-Output "Service '$ServiceName' is not installed."
            exit 1
        }
        $svc | Format-Table Name, Status, StartType -AutoSize
        exit 0
    }
    "remove" {
        Assert-Elevated
        $svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
        if (-not $svc) {
            Write-Output "Service '$ServiceName' is not installed."
            exit 0
        }
        if ($svc.Status -ne "Stopped") {
            Stop-Service -Name $ServiceName -Force
        }
        & "$env:SystemRoot\System32\sc.exe" delete $ServiceName | Out-Null
        if ($LASTEXITCODE -ne 0) {
            throw "sc.exe delete failed with exit code $LASTEXITCODE"
        }
        Write-Output "Removed Windows service '$ServiceName'. Configuration files were preserved."
        exit 0
    }
    "install" {
        Assert-Elevated
        if (-not [IO.Path]::IsPathRooted($BinaryPath) -or -not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
            throw "BinaryPath must be an existing absolute path to openvpn-go.exe."
        }
        if (-not $ConfigPath -or -not [IO.Path]::IsPathRooted($ConfigPath) -or -not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
            throw "ConfigPath must be an existing absolute path to the configuration file."
        }
        if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
            throw "Service '$ServiceName' already exists. Remove it first before reinstalling."
        }

        # Validate configuration strictly before registering the Windows service.
        & $BinaryPath $Role validate --config $ConfigPath
        if ($LASTEXITCODE -ne 0) {
            throw "Configuration validation failed (exit $LASTEXITCODE); service was not registered."
        }

        # Restrict ACL on configuration parent directory to SYSTEM and Administrators only.
        $cfgDir = Split-Path -Parent $ConfigPath
        & "$env:SystemRoot\System32\icacls.exe" $cfgDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null

        $binArgs = "`"$BinaryPath`" $Role run --config `"$ConfigPath`" --service --service-name $ServiceName"
        if ($Role -eq "client") {
            if ($TunName -notmatch '^[a-z][a-z0-9_-]{0,14}$') {
                throw "Invalid TunName '$TunName'."
            }
            $journalDir = Join-Path $env:ProgramData "openvpn-go\journal-$ServiceName"
            $binArgs += " --tun $TunName --journal-dir `"$journalDir`""
        }
        if ($WintunDllPath) {
            if (-not [IO.Path]::IsPathRooted($WintunDllPath)) {
                throw "WintunDllPath must be an absolute path."
            }
            $binArgs += " --wintun-dll `"$WintunDllPath`""
        }

        New-Service -Name $ServiceName `
            -BinaryPathName $binArgs `
            -DisplayName "OpenVPN-Go ($Role)" `
            -Description "Standalone OpenVPN-Go $Role service using native Windows SCM lifecycle." `
            -StartupType Manual | Out-Null

        Write-Output "Registered Windows service '$ServiceName' (StartupType=Manual; not started automatically)."
        Write-Output "Start with: Start-Service -Name $ServiceName"
    }
}
