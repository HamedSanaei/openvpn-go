[CmdletBinding()]
param(
    [ValidateSet("install", "remove", "status")]
    [string]$Action = "",

    [ValidateSet("client", "server")]
    [string]$Role = "client",

    [string]$ServiceName = "",
    [string]$BinaryPath = "$env:ProgramFiles\openvpn-go\openvpn-go.exe",
    [string]$ConfigPath = "",
    [string]$ProtectedRoot = "",
    [string]$CredentialsFile = "",
    [string]$ProfileRoot = "",
    [string]$TunName = "ovpn0",
    [string]$WintunDllPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$DefaultAllowedServiceSids = @("S-1-5-18", "S-1-5-32-544")
$DefaultTargetOwnerSid = "S-1-5-32-544"

function Assert-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "Windows service installation/removal requires an elevated Administrator PowerShell session."
    }
}

function Assert-NoReparsePoints([string]$Path) {
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    if (-not $root) {
        throw "Path '$Path' must be rooted."
    }
    $rel = $full.Substring($root.Length).TrimStart('\', '/')
    $cur = $root
    foreach ($part in ($rel -split '[\\/]+')) {
        if (-not $part) { continue }
        $cur = Join-Path $cur $part
        if (-not (Test-Path -LiteralPath $cur)) {
            break
        }
        $item = Get-Item -LiteralPath $cur -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing reparse point/symlink/junction in path '$cur'."
        }
    }
}

function Test-PathStrictlyInside([string]$ParentDir, [string]$ChildPath) {
    $parentFull = [IO.Path]::GetFullPath($ParentDir).TrimEnd('\', '/') + '\'
    $childFull = [IO.Path]::GetFullPath($ChildPath).TrimEnd('\', '/')
    if ($childFull.Equals($parentFull.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }
    return $childFull.StartsWith($parentFull, [StringComparison]::OrdinalIgnoreCase)
}

function Assert-ProtectedServiceConfigDir([string]$ConfigPath, [string]$ProtectedRoot) {
    if (-not $ConfigPath -or -not [IO.Path]::IsPathRooted($ConfigPath)) {
        throw "ConfigPath must be an absolute path inside the dedicated protected service directory."
    }
    if (-not $ProtectedRoot -or -not [IO.Path]::IsPathRooted($ProtectedRoot)) {
        throw "ProtectedRoot must be an absolute path."
    }
    Assert-NoReparsePoints $ProtectedRoot
    Assert-NoReparsePoints $ConfigPath
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "ConfigPath '$ConfigPath' must be an existing file."
    }
    $cfgFull = [IO.Path]::GetFullPath($ConfigPath)
    $cfgDir = Split-Path -Parent $cfgFull
    # Require a dedicated per-service subdirectory strictly below ProtectedRoot
    # so ACL and owner changes never touch arbitrary user directories or shared roots.
    if (-not (Test-PathStrictlyInside -ParentDir $ProtectedRoot -ChildPath $cfgDir)) {
        throw "Unsafe configuration directory '$cfgDir': service config must reside inside a dedicated subdirectory of '$ProtectedRoot'."
    }
    return $cfgDir
}

function Collect-ProtectedTreeTargets([string]$RootDir, [string]$ServiceDir) {
    $rootFull = [IO.Path]::GetFullPath($RootDir)
    if (-not (Test-PathStrictlyInside -ParentDir $ServiceDir -ChildPath $rootFull)) {
        throw "ProfileRoot '$rootFull' must reside inside protected service directory '$ServiceDir'."
    }
    Assert-NoReparsePoints $rootFull
    if (-not (Test-Path -LiteralPath $rootFull -PathType Container)) {
        throw "ProfileRoot '$rootFull' must be an existing directory."
    }
    $targets = New-Object System.Collections.Generic.List[string]
    $queue = New-Object System.Collections.Generic.Queue[string]
    $queue.Enqueue($rootFull)
    $targets.Add($rootFull)

    while ($queue.Count -gt 0) {
        $dir = $queue.Dequeue()
        foreach ($entry in (Get-ChildItem -LiteralPath $dir -Force)) {
            if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Refusing reparse point/symlink/junction inside ProfileRoot: '$($entry.FullName)'."
            }
            $entryFull = [IO.Path]::GetFullPath($entry.FullName)
            if (-not (Test-PathStrictlyInside -ParentDir $ServiceDir -ChildPath $entryFull)) {
                throw "ProfileRoot entry '$entryFull' resolves outside protected service directory '$ServiceDir'."
            }
            $targets.Add($entryFull)
            if ($entry.PSIsContainer) {
                $queue.Enqueue($entryFull)
            }
        }
    }
    return $targets.ToArray()
}

function Resolve-ServerProtectedFiles([string]$ConfigPath, [string]$ServiceDir) {
    $raw = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
    try {
        $cfg = $raw | ConvertFrom-Json
    } catch {
        throw "Failed to parse server config JSON '$ConfigPath': $($_.Exception.Message)"
    }
    $referenced = New-Object System.Collections.Generic.List[string]
    $props = $cfg.PSObject.Properties
    foreach ($field in @("certificate_file", "key_file", "client_ca_file", "client_crl_file")) {
        if ($props[$field] -and $props[$field].Value) {
            $val = [string]$props[$field].Value
            if ($val.Trim() -ne "") {
                $referenced.Add($val.Trim())
            }
        }
    }
    if ($props["control_protection"] -and $props["control_protection"].Value) {
        $cp = $props["control_protection"].Value
        $cpProps = $cp.PSObject.Properties
        $mode = if ($cpProps["mode"] -and $cpProps["mode"].Value) { ([string]$cpProps["mode"].Value).Trim().ToLowerInvariant() } else { "" }
        if ($mode -in @("tls-auth", "tls-crypt", "tls-crypt-v2")) {
            $kf = if ($cpProps["key_file"] -and $cpProps["key_file"].Value) { ([string]$cpProps["key_file"].Value).Trim() } else { "" }
            if (-not $kf) {
                throw "control_protection.key_file is required for mode '$mode'."
            }
            $referenced.Add($kf)
        }
    }

    $resolved = New-Object System.Collections.Generic.List[string]
    foreach ($entry in $referenced) {
        $candidate = if ([IO.Path]::IsPathRooted($entry)) {
            [IO.Path]::GetFullPath($entry)
        } else {
            [IO.Path]::GetFullPath((Join-Path $ServiceDir $entry))
        }
        if (-not (Test-PathStrictlyInside -ParentDir $ServiceDir -ChildPath $candidate)) {
            throw "Referenced server file '$entry' resolves to '$candidate', outside protected service directory '$ServiceDir'."
        }
        Assert-NoReparsePoints $candidate
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
            throw "Referenced server file '$candidate' does not exist."
        }
        if (-not $resolved.Contains($candidate)) {
            $resolved.Add($candidate)
        }
    }
    return $resolved.ToArray()
}

function Assert-ProtectedAcl(
    [string]$Path,
    [string[]]$AllowedSids = $DefaultAllowedServiceSids,
    [string[]]$AllowedOwnerSids = $DefaultAllowedServiceSids
) {
    Assert-NoReparsePoints $Path
    $acl = Get-Acl -LiteralPath $Path

    # Verify object owner SID is strictly trusted (SYSTEM or BUILTIN\Administrators
    # in production); an untrusted owner could modify the DACL even when absent
    # from the allow ACE list.
    try {
        $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    } catch {
        throw "ACL verification failed for '$Path': could not resolve object owner SID."
    }
    if ($AllowedOwnerSids -notcontains $ownerSid) {
        throw "ACL verification failed for '$Path': untrusted owner SID '$ownerSid' (allowed: $($AllowedOwnerSids -join ', '))."
    }

    if (-not $acl.AreAccessRulesProtected) {
        throw "ACL verification failed for '$Path': permission inheritance is still enabled."
    }
    $denyRules = @($acl.Access | Where-Object { $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny })
    if ($denyRules.Count -gt 0) {
        throw "ACL verification failed for '$Path': unexpected deny rule present."
    }
    $allowRules = @($acl.Access | Where-Object { $_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow })
    if ($allowRules.Count -eq 0) {
        throw "ACL verification failed for '$Path': no allow rules present."
    }
    $fullMask = [Security.AccessControl.FileSystemRights]::FullControl
    $fullSids = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
    foreach ($rule in $allowRules) {
        if ($rule.IsInherited) {
            throw "ACL verification failed for '$Path': unexpected inherited allow rule present."
        }
        try {
            $sid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        } catch {
            throw "ACL verification failed for '$Path': could not translate identity '$($rule.IdentityReference)'."
        }
        if ($AllowedSids -notcontains $sid) {
            throw "ACL verification failed for '$Path': unexpected principal '$($rule.IdentityReference)' ($sid) has access."
        }
        if (($rule.FileSystemRights -band $fullMask) -eq $fullMask) {
            [void]$fullSids.Add($sid)
        }
    }
    foreach ($req in $AllowedSids) {
        if (-not $fullSids.Contains($req)) {
            throw "ACL verification failed for '$Path': required principal SID '$req' lacks FullControl."
        }
    }
}

function Snapshot-PathAcl([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $ownerSid = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    $explicit = @($acl.Access | Where-Object { -not $_.IsInherited } | ForEach-Object {
        New-Object System.Security.AccessControl.FileSystemAccessRule(
            $_.IdentityReference,
            $_.FileSystemRights,
            $_.InheritanceFlags,
            $_.PropagationFlags,
            $_.AccessControlType
        )
    })
    return @{
        Path          = $Path
        Sddl          = $acl.Sddl
        OwnerSid      = $ownerSid
        OwnerChanged  = $false
        Protected     = $acl.AreAccessRulesProtected
        ExplicitRules = $explicit
    }
}

function Restore-SavedAcls([array]$SavedAcls, [string]$IcaclsPath = "$env:SystemRoot\System32\icacls.exe") {
    if (-not $SavedAcls) { return }
    for ($i = $SavedAcls.Count - 1; $i -ge 0; $i--) {
        $entry = $SavedAcls[$i]
        try {
            $item = Get-Item -LiteralPath $entry.Path -Force
            if ((Get-Acl -LiteralPath $entry.Path).Sddl -ne $entry.Sddl) {
                $sd = $item.GetAccessControl([Security.AccessControl.AccessControlSections]::Access)
                $sd.SetAccessRuleProtection($entry.Protected, $false)
                foreach ($rule in @($sd.Access | Where-Object { -not $_.IsInherited })) {
                    [void]$sd.RemoveAccessRuleSpecific($rule)
                }
                foreach ($origRule in $entry.ExplicitRules) {
                    $sd.AddAccessRule($origRule)
                }
                $item.SetAccessControl($sd)
            }
            if ($entry.OwnerChanged -and $entry.OwnerSid) {
                & $IcaclsPath $entry.Path /setowner "*$($entry.OwnerSid)" | Out-Null
            }
        } catch {
            Write-Warning "Failed to restore ACL on '$($entry.Path)': $($_.Exception.Message)"
        }
    }
}

function Install-OpenVpnService {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][ValidateSet("client", "server")][string]$Role,
        [Parameter(Mandatory = $true)][string]$ServiceName,
        [Parameter(Mandatory = $true)][string]$BinaryPath,
        [Parameter(Mandatory = $true)][string]$ConfigPath,
        [string]$ProtectedRoot = "",
        [string]$CredentialsFile = "",
        [string]$ProfileRoot = "",
        [string]$TunName = "ovpn0",
        [string]$WintunDllPath = "",
        [string]$IcaclsPath = "$env:SystemRoot\System32\icacls.exe",
        [string[]]$AllowedSids = $DefaultAllowedServiceSids,
        [string[]]$AllowedOwnerSids = $DefaultAllowedServiceSids,
        [string]$TargetOwnerSid = $DefaultTargetOwnerSid,
        [scriptblock]$ElevationCheck = { Assert-Elevated },
        [scriptblock]$ServiceExistsCheck = { param($name) [bool](Get-Service -Name $name -ErrorAction SilentlyContinue) },
        [scriptblock]$ValidateRunner = { param($bin, $valArgs) & $bin @valArgs },
        [scriptblock]$ServiceRegistrar = {
            param($name, $binPathName, $roleName)
            New-Service -Name $name `
                -BinaryPathName $binPathName `
                -DisplayName "OpenVPN-Go ($roleName)" `
                -Description "Standalone OpenVPN-Go $roleName service using native Windows SCM lifecycle." `
                -StartupType Manual | Out-Null
        }
    )

    & $ElevationCheck

    if ($ServiceName -notmatch '^[A-Za-z0-9_-]{1,64}$') {
        throw "Invalid ServiceName '$ServiceName'."
    }
    if (-not [IO.Path]::IsPathRooted($BinaryPath) -or -not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
        throw "BinaryPath must be an existing absolute path to openvpn-go.exe."
    }
    Assert-NoReparsePoints $BinaryPath

    if (-not $ProtectedRoot) {
        $ProtectedRoot = Join-Path $env:ProgramData "openvpn-go\services"
    }
    $cfgDir = Assert-ProtectedServiceConfigDir -ConfigPath $ConfigPath -ProtectedRoot $ProtectedRoot
    $cfgFull = [IO.Path]::GetFullPath($ConfigPath)

    if (& $ServiceExistsCheck $ServiceName) {
        throw "Service '$ServiceName' already exists. Remove it first before reinstalling."
    }

    $targetsToProtect = New-Object System.Collections.Generic.List[string]
    $targetsToProtect.Add($cfgDir)
    $targetsToProtect.Add($cfgFull)

    $validateArgs = New-Object System.Collections.Generic.List[string]
    $validateArgs.Add($Role)
    $validateArgs.Add("validate")
    $validateArgs.Add("--config")
    $validateArgs.Add($cfgFull)

    $binArgs = "`"$BinaryPath`" $Role run --config `"$cfgFull`" --service --service-name $ServiceName"

    if ($Role -eq "server") {
        if ($CredentialsFile -or $ProfileRoot) {
            throw "CredentialsFile and ProfileRoot are supported only for the client role."
        }
        $serverFiles = Resolve-ServerProtectedFiles -ConfigPath $cfgFull -ServiceDir $cfgDir
        foreach ($sf in $serverFiles) {
            if (-not $targetsToProtect.Contains($sf)) {
                $targetsToProtect.Add($sf)
            }
        }
    } else {
        if ($TunName -notmatch '^[a-z][a-z0-9_-]{0,14}$') {
            throw "Invalid TunName '$TunName'."
        }
        $validateArgs.Add("--service")
        if ($CredentialsFile) {
            if (-not [IO.Path]::IsPathRooted($CredentialsFile)) {
                throw "CredentialsFile must be an absolute path inside '$cfgDir'."
            }
            $credFull = [IO.Path]::GetFullPath($CredentialsFile)
            if (-not (Test-PathStrictlyInside -ParentDir $cfgDir -ChildPath $credFull)) {
                throw "CredentialsFile '$credFull' must reside inside protected service directory '$cfgDir'."
            }
            Assert-NoReparsePoints $credFull
            if (-not (Test-Path -LiteralPath $credFull -PathType Leaf)) {
                throw "CredentialsFile '$credFull' does not exist."
            }
            if (-not $targetsToProtect.Contains($credFull)) {
                $targetsToProtect.Add($credFull)
            }
            $validateArgs.Add("--credentials-file")
            $validateArgs.Add($credFull)
            $binArgs += " --credentials-file `"$credFull`""
        }
        if ($ProfileRoot) {
            if (-not [IO.Path]::IsPathRooted($ProfileRoot)) {
                throw "ProfileRoot must be an absolute path inside '$cfgDir'."
            }
            $rootFull = [IO.Path]::GetFullPath($ProfileRoot)
            # Enumerate and verify/protect the ProfileRoot directory AND every
            # existing child file/subdirectory without following reparse points,
            # so child files with custom protected DACLs cannot stay permissive.
            $treeTargets = Collect-ProtectedTreeTargets -RootDir $rootFull -ServiceDir $cfgDir
            foreach ($entry in $treeTargets) {
                if (-not $targetsToProtect.Contains($entry)) {
                    $targetsToProtect.Add($entry)
                }
            }
            $validateArgs.Add("--root")
            $validateArgs.Add($rootFull)
            $binArgs += " --root `"$rootFull`""
        }
        $journalDir = Join-Path $env:ProgramData "openvpn-go\state\journal-$ServiceName"
        $binArgs += " --tun $TunName --journal-dir `"$journalDir`""
    }

    if ($WintunDllPath) {
        if (-not [IO.Path]::IsPathRooted($WintunDllPath)) {
            throw "WintunDllPath must be an absolute path."
        }
        Assert-NoReparsePoints $WintunDllPath
        $binArgs += " --wintun-dll `"$WintunDllPath`""
    }

    # Validate configuration strictly with the exact same paths before touching ACLs or SCM.
    $global:LASTEXITCODE = 0
    & $ValidateRunner $BinaryPath $validateArgs.ToArray()
    if ($LASTEXITCODE -ne 0) {
        throw "Configuration validation failed (exit $LASTEXITCODE); ACLs were not modified and service was not registered."
    }

    # Snapshot prior ACLs and owners before touching each path so any icacls,
    # owner/ACL verification, or service registration failure rolls back cleanly.
    $modifiedAcls = New-Object System.Collections.Generic.List[hashtable]

    try {
        foreach ($target in $targetsToProtect) {
            $snapshot = Snapshot-PathAcl -Path $target
            $modifiedAcls.Add($snapshot)
            if ($AllowedOwnerSids -notcontains $snapshot.OwnerSid) {
                if (-not $TargetOwnerSid -or ($AllowedOwnerSids -notcontains $TargetOwnerSid)) {
                    throw "Untrusted owner SID '$($snapshot.OwnerSid)' on '$target' and no valid TargetOwnerSid configured."
                }
                $global:LASTEXITCODE = 0
                & $IcaclsPath $target /setowner "*$TargetOwnerSid" | Out-Null
                if ($LASTEXITCODE -ne 0) {
                    throw "icacls.exe /setowner failed on '$target' with exit code $LASTEXITCODE."
                }
                $snapshot.OwnerChanged = $true
            }

            $isDir = Test-Path -LiteralPath $target -PathType Container
            $extraSids = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
            foreach ($rule in $snapshot.ExplicitRules) {
                try {
                    $ruleSid = $rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
                } catch {
                    $ruleSid = ""
                }
                if ($ruleSid -and ($AllowedSids -notcontains $ruleSid)) {
                    [void]$extraSids.Add($ruleSid)
                }
            }
            $icaclsArgs = New-Object System.Collections.Generic.List[string]
            $icaclsArgs.Add($target)
            $icaclsArgs.Add("/inheritance:r")
            foreach ($sid in $extraSids) {
                $icaclsArgs.Add("/remove")
                $icaclsArgs.Add("*$sid")
            }
            foreach ($sid in $AllowedSids) {
                $icaclsArgs.Add("/grant:r")
                if ($isDir) {
                    $icaclsArgs.Add("*${sid}:(OI)(CI)F")
                } else {
                    $icaclsArgs.Add("*${sid}:F")
                }
            }
            $global:LASTEXITCODE = 0
            & $IcaclsPath @($icaclsArgs.ToArray()) | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "icacls.exe failed on '$target' with exit code $LASTEXITCODE."
            }
            Assert-ProtectedAcl -Path $target -AllowedSids $AllowedSids -AllowedOwnerSids $AllowedOwnerSids
        }

        & $ServiceRegistrar $ServiceName $binArgs $Role
    } catch {
        Restore-SavedAcls -SavedAcls $modifiedAcls.ToArray() -IcaclsPath $IcaclsPath
        throw
    }

    Write-Output "Registered Windows service '$ServiceName' (StartupType=Manual; not started automatically)."
    Write-Output "Start with: Start-Service -Name $ServiceName"
}

if ($MyInvocation.InvocationName -ne '.') {
    if (-not $Action) {
        throw "Action is required (install, remove, or status)."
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
            Install-OpenVpnService `
                -Role $Role `
                -ServiceName $ServiceName `
                -BinaryPath $BinaryPath `
                -ConfigPath $ConfigPath `
                -ProtectedRoot $ProtectedRoot `
                -CredentialsFile $CredentialsFile `
                -ProfileRoot $ProfileRoot `
                -TunName $TunName `
                -WintunDllPath $WintunDllPath
        }
    }
}
