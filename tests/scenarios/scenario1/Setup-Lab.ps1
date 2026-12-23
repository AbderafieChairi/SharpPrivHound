<#
.SYNOPSIS
    Scenario 1 - Weak service permissions (full ServiceCollector coverage).
    Builds the lab state.

.DESCRIPTION
    Creates three low-privilege local users:
      * PHUser1 - the "attacker" who runs SharpPrivHound. Has NO access to the
                  DACL-weak service.
      * PHUser2 - holds start/stop/change-config (RPWPDC) over PHVulnSvc.
      * PHUser3 - can write the PHVulnSvc binary (not the service account).

    And FOUR LocalSystem services, one per ServiceCollector capability:
      * PHVulnSvc    - weak service DACL (PHUser2) + binary writable by PHUser3
                       (cross-user attribution).
      * PHRegSvc     - service REGISTRY KEY writable by Users (repoint ImagePath
                       with no SERVICE_CHANGE_CONFIG).            -> SvcRegKey
      * PHDirSvc     - binary sits in a Users-writable DIRECTORY (DLL planting /
                       binary replacement via the parent dir).    -> SvcDirHijack
      * PHSvcDllSvc  - svchost shared service (Type 32) whose Parameters\ServiceDll
                       points at a Users-writable DLL.            -> ServiceDll

    Clean service stubs live in C:\PHLab\bin, locked so the runner/Users cannot
    write them - otherwise every service would also look binary-writable.

    Must be run elevated. Idempotent: re-running resets the state.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$PrivUser       = 'PHUser2',
    [string]$PrivPassword   = 'PHl@b-7h2M-2025!',
    [string]$BinUser        = 'PHUser3',
    [string]$BinPassword    = 'PHl@b-5k8Q-2025!',
    [string]$ServiceName    = 'PHVulnSvc',
    [string]$RegServiceName = 'PHRegSvc',
    [string]$DirServiceName = 'PHDirSvc',
    [string]$DllServiceName = 'PHSvcDllSvc',
    [string]$LabDir         = 'C:\PHLab'
)
$ErrorActionPreference = 'Stop'
function Info($m) { Write-Host "[setup] $m" -ForegroundColor Cyan }

$SID_SYSTEM = '*S-1-5-18'
$SID_ADMINS = '*S-1-5-32-544'
$SID_USERS  = '*S-1-5-32-545'

# Create (or reset) a standard, non-admin local user; returns its SID.
function New-LowPrivUser([string]$Name, [string]$Password) {
    $sec = ConvertTo-SecureString $Password -AsPlainText -Force
    if (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue) {
        Set-LocalUser -Name $Name -Password $sec
    } else {
        New-LocalUser -Name $Name -Password $sec -FullName "PrivHound Lab $Name" `
            -Description 'Low-priv scenario account' -PasswordNeverExpires | Out-Null
    }
    Remove-LocalGroupMember -Group 'Administrators' -Member $Name -ErrorAction SilentlyContinue
    Add-LocalGroupMember    -Group 'Users'          -Member $Name -ErrorAction SilentlyContinue
    return (Get-LocalUser -Name $Name).SID.Value
}

# Grant "Log on as a batch job" (SeBatchLogonRight) to a SID, preserving the
# existing holders. Required so we can run the scan as the low-priv user via a
# scheduled task. Uses secedit (export -> append our SID -> re-import).
function Grant-SeBatchLogonRight([string]$Sid) {
    $cfg = Join-Path $env:TEMP 'ph_secpol.inf'
    $db  = Join-Path $env:TEMP 'ph_secpol.sdb'
    secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null
    $lines = Get-Content $cfg
    $line  = $lines | Where-Object { $_ -match '^SeBatchLogonRight' } | Select-Object -First 1
    if ($line) {
        if ($line -notmatch [regex]::Escape($Sid)) {
            $updated = $line.TrimEnd() + ",*$Sid"
            $lines   = $lines -replace [regex]::Escape($line), $updated
        } else { return }   # already granted
    } else {
        $lines = $lines -replace '(\[Privilege Rights\])', ("`$1`r`nSeBatchLogonRight = *$Sid")
    }
    Set-Content -Path $cfg -Value $lines -Encoding Unicode
    secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null
    Remove-Item $cfg, $db -Force -ErrorAction SilentlyContinue
}

# Copy cmd.exe to $Dest and lock it: SYSTEM/Admins full, Users read+exec, no
# inheritance. A locked stub so the service binary is NOT writable by default.
function New-LockedStub([string]$Dest) {
    Copy-Item "$env:WINDIR\System32\cmd.exe" $Dest -Force
    icacls $Dest /inheritance:r /grant "${SID_SYSTEM}:(F)" "${SID_ADMINS}:(F)" "${SID_USERS}:(RX)" | Out-Null
}

# Fully delete a service and wait for it to disappear (avoids "marked for
# deletion" ACE accumulation across re-runs).
function Remove-ServiceHard([string]$Name) {
    sc.exe stop   $Name 2>$null | Out-Null
    sc.exe delete $Name 2>$null | Out-Null
    for ($i = 0; $i -lt 20; $i++) {
        cmd /c "sc query $Name >nul 2>&1"
        if ($LASTEXITCODE -ne 0) { break }   # 1060 = service does not exist
        Start-Sleep -Milliseconds 500
    }
}

# 1. Lab directories
if (-not (Test-Path $LabDir)) { New-Item -ItemType Directory -Path $LabDir -Force | Out-Null }
$binDir    = Join-Path $LabDir 'bin'
$dirSvcDir = Join-Path $LabDir 'dirsvc'
$dllSvcDir = Join-Path $LabDir 'svcdll'
foreach ($d in @($binDir, $dirSvcDir, $dllSvcDir)) {
    if (-not (Test-Path $d)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
}
Info "Lab dir: $LabDir"

# 2. Three low-priv users
$runnerSid = New-LowPrivUser -Name $RunnerUser -Password $RunnerPassword
Info "Runner  $RunnerUser SID: $runnerSid (no service access)"
$privSid   = New-LowPrivUser -Name $PrivUser   -Password $PrivPassword
Info "PrivOwner $PrivUser SID: $privSid (will own the weak DACL)"
$binSid    = New-LowPrivUser -Name $BinUser    -Password $BinPassword
Info "BinWriter $BinUser SID: $binSid (will own the writable service binary)"

# 3. Runner needs batch-logon (launched by the scheduled task) + write to the
#    lab ROOT (for JSON/log output). Users get read+exec on the root.
Grant-SeBatchLogonRight -Sid $runnerSid
Info "Granted SeBatchLogonRight to $RunnerUser"
icacls $LabDir /grant:r "${RunnerUser}:(OI)(CI)M"  | Out-Null
icacls $LabDir /grant:r "${SID_USERS}:(OI)(CI)RX"  | Out-Null

# 3b. The bin dir holds CLEAN stubs: lock it so it does NOT inherit the runner's
#     write from the root (otherwise every service there looks dir-hijackable).
icacls $binDir /inheritance:r `
    /grant "${SID_SYSTEM}:(OI)(CI)(F)" "${SID_ADMINS}:(OI)(CI)(F)" "${SID_USERS}:(OI)(CI)(RX)" | Out-Null

# ── PHVulnSvc: weak DACL (PHUser2) + binary writable by PHUser3 ───────────────
$vulnStub = Join-Path $binDir 'vulnsvc.exe'
New-LockedStub $vulnStub
# PHUser3 (BinUser) gets Modify so the binary is writable by a non-admin user
# that is NOT the service account and NOT the runner (cross-user attribution).
icacls $vulnStub /grant "${BinUser}:(M)" | Out-Null
Info "PHVulnSvc binary writable by $BinUser (not the runner, not the service)"

Remove-ServiceHard $ServiceName
sc.exe create $ServiceName binPath= "`"$vulnStub`"" start= demand obj= LocalSystem `
        DisplayName= "PrivHound Vulnerable Service" | Out-Null
Info "Service $ServiceName created (LocalSystem)"

# Weaken the DACL: PHUser2 gets RP (start) WP (stop) DC (change config). AU gets
# read-only so the runner can still enumerate the SD (read-only is not scored).
$sddl = ((sc.exe sdshow $ServiceName) | Where-Object { $_ -match 'D:' }) -join ''
$sddl = $sddl.Trim()
Info "Original SDDL: $sddl"
$ace = "(A;;RPWPDC;;;$privSid)(A;;CCLCSWLOCRRC;;;AU)"
$new = [regex]::Replace($sddl, '(D:(?:[A-Z]*))', ('$1' + $ace), 1)
Info "New SDDL:      $new"
sc.exe sdset $ServiceName $new | Out-Null
Info "Granted $PrivUser (RPWPDC) over $ServiceName"

# ── PHRegSvc: service registry key writable by Users ─────────────────────────
$regStub = Join-Path $binDir 'regsvc.exe'
New-LockedStub $regStub
Remove-ServiceHard $RegServiceName
sc.exe create $RegServiceName binPath= "`"$regStub`"" start= demand obj= LocalSystem `
        DisplayName= "PrivHound RegKey Service" | Out-Null
# Grant the Users group KEY_SET_VALUE on the service's registry key.
$regKeyPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$RegServiceName"
$acl  = Get-Acl $regKeyPath
$rule = New-Object System.Security.AccessControl.RegistryAccessRule(
    (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')),
    [System.Security.AccessControl.RegistryRights]::SetValue,
    [System.Security.AccessControl.InheritanceFlags]::None,
    [System.Security.AccessControl.PropagationFlags]::None,
    [System.Security.AccessControl.AccessControlType]::Allow)
$acl.AddAccessRule($rule)
Set-Acl -Path $regKeyPath -AclObject $acl
Info "Service $RegServiceName created; registry key writable by Users (SetValue)"

# ── PHDirSvc: binary directory writable by Users ─────────────────────────────
$dirStub = Join-Path $dirSvcDir 'dirsvc.exe'
New-LockedStub $dirStub   # the exe itself is locked read-only...
# ...but the containing dir lets Users create files (plant a DLL / drop a new exe).
icacls $dirSvcDir /inheritance:r `
    /grant "${SID_SYSTEM}:(OI)(CI)(F)" "${SID_ADMINS}:(OI)(CI)(F)" `
           "${SID_USERS}:(OI)(CI)(M)" | Out-Null
# Re-lock the exe (it just inherited nothing due to /inheritance:r on itself).
icacls $dirStub /inheritance:r /grant "${SID_SYSTEM}:(F)" "${SID_ADMINS}:(F)" "${SID_USERS}:(RX)" | Out-Null
Remove-ServiceHard $DirServiceName
sc.exe create $DirServiceName binPath= "`"$dirStub`"" start= demand obj= LocalSystem `
        DisplayName= "PrivHound DirHijack Service" | Out-Null
Info "Service $DirServiceName created; binary dir $dirSvcDir writable by Users"

# ── PHSvcDllSvc: svchost shared service with writable ServiceDll ──────────────
# Place a real DLL (copy of a system DLL) that Users can overwrite.
$svcDll = Join-Path $dllSvcDir 'phsvc.dll'
Copy-Item "$env:WINDIR\System32\version.dll" $svcDll -Force
icacls $dllSvcDir /inheritance:r `
    /grant "${SID_SYSTEM}:(OI)(CI)(F)" "${SID_ADMINS}:(OI)(CI)(F)" `
           "${SID_USERS}:(OI)(CI)(M)" | Out-Null
Remove-ServiceHard $DllServiceName
# Type 32 = Win32ShareProcess (svchost-hosted); real code is Parameters\ServiceDll.
sc.exe create $DllServiceName binPath= "C:\Windows\System32\svchost.exe -k PHLabGroup" `
        type= share start= demand obj= LocalSystem `
        DisplayName= "PrivHound svchost ServiceDll" | Out-Null
reg add "HKLM\SYSTEM\CurrentControlSet\Services\$DllServiceName\Parameters" `
    /v ServiceDll /t REG_EXPAND_SZ /d $svcDll /f | Out-Null
Info "Service $DllServiceName created; ServiceDll $svcDll writable by Users"

Write-Host ("SETUP_OK runner={0}({1}) priv={2}({3}) bin={4}({5}) services={6},{7},{8},{9}" -f `
    $RunnerUser, $runnerSid, $PrivUser, $privSid, $BinUser, $binSid, `
    $ServiceName, $RegServiceName, $DirServiceName, $DllServiceName) -ForegroundColor Green
