<#
.SYNOPSIS
    Scenario 1 - Weak service permissions (cross-user). Builds the lab state.

.DESCRIPTION
    Creates TWO low-privilege local users:
      * PHUser1 - the "attacker" who runs SharpPrivHound. Has NO access to the
                  vulnerable service.
      * PHUser2 - holds start/stop/change-config (RPWPDC) over the vulnerable
                  service PHVulnSvc, which runs as LocalSystem.

    This validates SharpPrivHound's cross-user attribution: running as PHUser1,
    the tool must still report that PHUser2 can take the service to SYSTEM.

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
    [string]$LabDir         = 'C:\PHLab'
)
$ErrorActionPreference = 'Stop'
function Info($m) { Write-Host "[setup] $m" -ForegroundColor Cyan }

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

# 1. Lab directory
if (-not (Test-Path $LabDir)) { New-Item -ItemType Directory -Path $LabDir -Force | Out-Null }
Info "Lab dir: $LabDir"

# 2. Two low-priv users
$runnerSid = New-LowPrivUser -Name $RunnerUser -Password $RunnerPassword
Info "Runner  $RunnerUser SID: $runnerSid (no service access)"
$privSid   = New-LowPrivUser -Name $PrivUser   -Password $PrivPassword
Info "PrivOwner $PrivUser SID: $privSid (will own the weak DACL)"
$binSid    = New-LowPrivUser -Name $BinUser    -Password $BinPassword
Info "BinWriter $BinUser SID: $binSid (will own the writable service binary)"

# 3. Runner needs batch-logon (to be launched by the scheduled task) + write to
#    the lab dir (for JSON/log output). Users get read+exec.
Grant-SeBatchLogonRight -Sid $runnerSid
Info "Granted SeBatchLogonRight to $RunnerUser"
icacls $LabDir /grant:r "${RunnerUser}:(OI)(CI)M"   | Out-Null
icacls $LabDir /grant:r "*S-1-5-32-545:(OI)(CI)RX"  | Out-Null

# 4. Stub service binary (cmd.exe clone - never actually started by the scan).
#    The lab dir is writable by the runner (for JSON/log output), so lock the
#    stub's ACL down to SYSTEM/Admins (read+exec for Users) - otherwise the
#    runner would inherit write on the service binary and get a *real* second
#    privesc (PHCanWriteServiceBinary), which is not what this scenario tests.
$stub = Join-Path $LabDir 'vulnsvc.exe'
Copy-Item "$env:WINDIR\System32\cmd.exe" $stub -Force
# SYSTEM/Admins full; Users read+exec; and PHUser3 (BinUser) gets Modify so the
# service binary is writable by a non-admin user that is NOT the service account.
icacls $stub /inheritance:r `
    /grant "*S-1-5-18:(F)" `
    /grant "*S-1-5-32-544:(F)" `
    /grant "*S-1-5-32-545:(RX)" `
    /grant "${BinUser}:(M)" | Out-Null
Info "Service binary writable by $BinUser (not the runner, not the service)"

# 5. Create the service as LocalSystem (so a config hijack => SYSTEM).
#    Wait for any prior instance to be FULLY deleted first - otherwise a
#    "marked for deletion" service survives and old DACL ACEs accumulate.
sc.exe stop   $ServiceName 2>$null | Out-Null
sc.exe delete $ServiceName 2>$null | Out-Null
for ($i = 0; $i -lt 20; $i++) {
    cmd /c "sc query $ServiceName >nul 2>&1"
    if ($LASTEXITCODE -ne 0) { break }   # 1060 = service does not exist
    Start-Sleep -Milliseconds 500
}
sc.exe create $ServiceName binPath= "`"$stub`"" start= demand obj= LocalSystem `
        DisplayName= "PrivHound Vulnerable Service" | Out-Null
Info "Service $ServiceName created (LocalSystem)"

# 6. Weaken the DACL: grant PHUser2 RP (start) WP (stop) DC (change config)
$sddl = ((sc.exe sdshow $ServiceName) | Where-Object { $_ -match 'D:' }) -join ''
$sddl = $sddl.Trim()
Info "Original SDDL: $sddl"
# PHUser2 gets start/stop/change-config (the vuln). Authenticated Users get
# read-only (CCLCSWLOCRRC) so a non-priv runner (PHUser1, batch logon) can still
# enumerate the security descriptor - read-only is NOT scored as a privilege.
$ace = "(A;;RPWPDC;;;$privSid)(A;;CCLCSWLOCRRC;;;AU)"
$new = [regex]::Replace($sddl, '(D:(?:[A-Z]*))', ('$1' + $ace), 1)
Info "New SDDL:      $new"
sc.exe sdset $ServiceName $new | Out-Null
Info "Granted $PrivUser (RPWPDC) over $ServiceName"

Write-Host "SETUP_OK runner=$RunnerUser($runnerSid) privowner=$PrivUser($privSid) service=$ServiceName" -ForegroundColor Green
