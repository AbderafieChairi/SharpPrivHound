<#
.SYNOPSIS
    Scenario 2 - Weak scheduled-task permissions (cross-user). Builds the lab.

.DESCRIPTION
    Creates FOUR low-privilege local users and a SYSTEM scheduled task, each with
    a DISTINCT task right (to exercise the explicit edge kinds):
      * PHUser1 - WRITE_OWNER on the task file  => PHCanTakeTaskOwnership
      * PHUser2 - write-content on the task file => PHCanChangeTaskRunAs/Actions/Settings
      * PHUser3 - write on the task BINARY       => PHCanWriteTaskBinary
      * PHUser4 - WRITE_DAC on the task file     => PHCanChangeTaskACL
    PHVulnTask runs as SYSTEM, so each path reaches SYSTEM.

    Validates cross-user attribution for scheduled tasks: running as PHUser1, the
    tool must report each user's distinct task right (RunAs/Actions/Settings, ACL,
    ownership, binary) via the explicit PHCanChangeTask*/PHCanTakeTaskOwnership edges.

    Must be run elevated. Idempotent.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$ConfUser       = 'PHUser2',
    [string]$ConfPassword   = 'PHl@b-7h2M-2025!',
    [string]$BinUser        = 'PHUser3',
    [string]$BinPassword    = 'PHl@b-5k8Q-2025!',
    [string]$AclUser        = 'PHUser4',
    [string]$AclPassword    = 'PHl@b-3w6N-2025!',
    [string]$TaskName       = 'PHVulnTask',
    [string]$LabDir         = 'C:\PHLab2'
)
$ErrorActionPreference = 'Stop'
function Info($m) { Write-Host "[setup] $m" -ForegroundColor Cyan }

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
        } else { return }
    } else {
        $lines = $lines -replace '(\[Privilege Rights\])', ("`$1`r`nSeBatchLogonRight = *$Sid")
    }
    Set-Content -Path $cfg -Value $lines -Encoding Unicode
    secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null
    Remove-Item $cfg, $db -Force -ErrorAction SilentlyContinue
}

# 1. Lab directory
if (-not (Test-Path $LabDir)) { New-Item -ItemType Directory -Path $LabDir -Force | Out-Null }
Info "Lab dir: $LabDir"

# 2. Three low-priv users
$runnerSid = New-LowPrivUser -Name $RunnerUser -Password $RunnerPassword
Info "Runner   $RunnerUser SID: $runnerSid (COM read + WRITE_OWNER on task)"
$confSid   = New-LowPrivUser -Name $ConfUser   -Password $ConfPassword
Info "ConfOwner $ConfUser SID: $confSid (will own writable task definition)"
$binSid    = New-LowPrivUser -Name $BinUser    -Password $BinPassword
Info "BinWriter $BinUser SID: $binSid (will own writable task binary)"
$aclSid    = New-LowPrivUser -Name $AclUser    -Password $AclPassword
Info "AclOwner  $AclUser SID: $aclSid (will get WRITE_DAC on the task)"

# 3. Runner: batch logon + write to lab dir (output). Users read+exec.
Grant-SeBatchLogonRight -Sid $runnerSid
Info "Granted SeBatchLogonRight to $RunnerUser"
icacls $LabDir /grant:r "${RunnerUser}:(OI)(CI)M"   | Out-Null
icacls $LabDir /grant:r "*S-1-5-32-545:(OI)(CI)RX"  | Out-Null

# 4. Task binary stub; writable by PHUser3 only (not runner, not the task account).
$stub = Join-Path $LabDir 'vulntask.exe'
Copy-Item "$env:WINDIR\System32\cmd.exe" $stub -Force
icacls $stub /inheritance:r `
    /grant "*S-1-5-18:(F)" `
    /grant "*S-1-5-32-544:(F)" `
    /grant "*S-1-5-32-545:(RX)" `
    /grant "${BinUser}:(M)" | Out-Null
Info "Task binary writable by $BinUser"

# 5. Create the scheduled task as SYSTEM (triggers once, far in the day; we never run it).
# Swallow stderr inside cmd: schtasks writes "cannot find" to stderr, which would
# otherwise terminate the script under $ErrorActionPreference='Stop'.
cmd /c "schtasks /end    /tn `"$TaskName`" >nul 2>&1"
cmd /c "schtasks /delete /tn `"$TaskName`" /f >nul 2>&1"
schtasks /create /tn $TaskName /tr "`"$stub`"" /sc ONCE /st 23:59 /ru SYSTEM /rl HIGHEST /f | Out-Null
Info "Scheduled task $TaskName created (runs as SYSTEM)"

# 6. Grant PHUser1 read access on the task's COM security descriptor so the
#    Task Scheduler API returns it during enumeration (non-admin users only
#    see tasks they have explicit COM-level read access to).
Start-Sleep -Milliseconds 500   # let the Task Scheduler flush the task
try {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $taskObj = $scheduler.GetFolder("\").GetTask($TaskName)
    # DACL_SECURITY_INFORMATION = 4
    $sddl = $taskObj.GetSecurityDescriptor(4)
    # Append a read ACE for PHUser1 using FR (0x1200A9 = File Read).
    # Generic rights (GRGX) don't map to task-specific enumerate/read rights;
    # FR is what the Task Scheduler itself uses for readable tasks.
    $readAce = "(A;;FR;;;$runnerSid)"
    $taskObj.SetSecurityDescriptor($sddl + $readAce, 4)
    Info "Granted COM read access on task to $RunnerUser ($runnerSid)"
} catch {
    Write-Host "[setup] WARNING: could not set task SDDL for $RunnerUser`: $_" -ForegroundColor Yellow
}

# 7. Make the task DEFINITION file writable by PHUser2; ensure Users can read it
#    (so the scan, running as PHUser1 via batch logon, can read its ACL).
$taskFile = Join-Path "$env:WINDIR\System32\Tasks" $TaskName
if (-not (Test-Path $taskFile)) {
    Write-Host "[setup] WARNING: task file not found at $taskFile" -ForegroundColor Yellow
} else {
    # The Task Scheduler task store directory must be traversable/readable;
    # granting only the leaf file Users RX may not grant path traversal.
    icacls "$env:WINDIR\System32\Tasks" /grant "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    # Make the task-file ACL deterministic: take ownership, reset to inherited
    # (the Tasks folder grants Users Read&Execute), then add the test rights.
    cmd /c "takeown /f `"$taskFile`" /a >nul 2>&1"
    cmd /c "icacls `"$taskFile`" /reset >nul 2>&1"
    # Users: read, so the scanner (PHUser1, batch) can read the file + its ACL.
    icacls "$taskFile" /grant "*S-1-5-32-545:(RX)" | Out-Null
    # PHUser1 (runner): READ (to enumerate) + WRITE_OWNER (the capability tested).
    icacls "$taskFile" /grant "${RunnerUser}:(RX)" | Out-Null
    icacls "$taskFile" /grant "${RunnerUser}:(WO)" | Out-Null
    # PHUser2: content write -> change RunAs/Actions/Settings.
    icacls "$taskFile" /grant "${ConfUser}:(M)"    | Out-Null
    # PHUser4: WRITE_DAC -> change the task ACL.
    icacls "$taskFile" /grant "${AclUser}:(WDAC)"  | Out-Null
    Info "Task ACL: Users=RX; $RunnerUser=RX+WO; $ConfUser=content; $AclUser=WDAC"
    Write-Host "[setup] Effective task-file ACL:" -ForegroundColor DarkGray
    icacls "$taskFile"
}

Write-Host "SETUP_OK runner=$RunnerUser($runnerSid) conf=$ConfUser($confSid) bin=$BinUser($binSid) acl=$AclUser($aclSid) task=$TaskName" -ForegroundColor Green
