<#
.SYNOPSIS
    Scenario 2 - Weak scheduled-task permissions. Removes all lab state.

.DESCRIPTION
    Deletes the run task, the vulnerable SYSTEM task, all three low-priv users
    (and profiles) and the lab directory. Best-effort; run elevated.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser  = 'PHUser1',
    [string]$ConfUser    = 'PHUser2',
    [string]$BinUser     = 'PHUser3',
    [string]$AclUser     = 'PHUser4',
    [string]$AdminUser   = 'PHAdmin',
    [string]$TaskName    = 'PHVulnTask',
    [string]$AdminTaskName = 'PHVulnTaskAdmin',
    [string]$ComTaskName   = 'PHVulnTaskCom',
    [string]$ComClsid      = 'b7a9f3e1-5c42-4d8a-9e21-7f3c6a1d2b40',
    [string]$LabDir      = 'C:\PHLab2',
    [string]$RunTaskName = 'PHLabRun2'
)
$ErrorActionPreference = 'SilentlyContinue'
function Info($m) { Write-Host "[teardown] $m" -ForegroundColor Yellow }

Unregister-ScheduledTask -TaskName $RunTaskName -Confirm:$false -ErrorAction SilentlyContinue
foreach ($t in @($TaskName, $AdminTaskName, $ComTaskName)) {
    schtasks /end    /tn $t 2>$null | Out-Null
    schtasks /delete /tn $t /f 2>$null | Out-Null
}
Info "Removed tasks $RunTaskName, $TaskName, $AdminTaskName, $ComTaskName"

# Remove the ComHandler CLSID registration.
$clsidReg = "HKLM:\SOFTWARE\Classes\CLSID\{$ComClsid}"
if (Test-Path $clsidReg) { Remove-Item $clsidReg -Recurse -Force -ErrorAction SilentlyContinue }
Info "Removed CLSID {$ComClsid}"

foreach ($u in @($RunnerUser, $ConfUser, $BinUser, $AclUser, $AdminUser)) {
    Remove-LocalGroupMember -Group 'Administrators' -Member $u -ErrorAction SilentlyContinue
    Remove-LocalUser -Name $u -ErrorAction SilentlyContinue

    # Delete the user's profile(s) via Win32_UserProfile so BOTH the folder and the
    # HKLM\...\ProfileList\<SID> registry entry are removed. Without this, the SID->
    # path mapping lingers and the next run gets PHUserN.COMPUTER1 / .000 / .001 ...
    # The wildcard also cleans up any suffixed folders left by earlier runs.
    Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPath -and ($_.LocalPath -like "C:\Users\$u" -or $_.LocalPath -like "C:\Users\$u.*") } |
        ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue }

    # Best-effort sweep of any folder the profile delete could not remove.
    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $u -or $_.Name -like "$u.*" } |
        ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

    Info "Removed user $u + profile(s)"
}

if (Test-Path $LabDir) { Remove-Item $LabDir -Recurse -Force -ErrorAction SilentlyContinue }
Info "Removed lab dir $LabDir"

Write-Host "TEARDOWN_OK" -ForegroundColor Green
