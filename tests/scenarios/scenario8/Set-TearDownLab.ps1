<#
.SYNOPSIS
    Scenario 8 - Cached credential harvesting. Removes all lab state.

.DESCRIPTION
    Removes scheduled tasks PHLabRun8 and PHLabInit8, removes PHUser1 (and its
    profile — which deletes every seeded HKCU key and %APPDATA% file), and
    deletes C:\PHLab8. The lab makes no HKLM/system changes, so there is nothing
    else to revert. Best-effort; run elevated.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser   = 'PHUser1',
    [string]$LabDir       = 'C:\PHLab8',
    [string]$RunTaskName  = 'PHLabRun8',
    [string]$InitTaskName = 'PHLabInit8'
)
$ErrorActionPreference = 'SilentlyContinue'
function Info($m) { Write-Host "[teardown] $m" -ForegroundColor Yellow }

foreach ($t in @($RunTaskName, $InitTaskName)) {
    Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
    cmd /c "schtasks /end    /tn `"$t`" >nul 2>&1"
    cmd /c "schtasks /delete /tn `"$t`" /f >nul 2>&1"
    Info "Removed task $t"
}

Get-Process -Name 'SharpPriv' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and $_.Path -like "$LabDir\*" } |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

Remove-LocalUser -Name $RunnerUser -ErrorAction SilentlyContinue

Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPath -and ($_.LocalPath -like "C:\Users\$RunnerUser" -or $_.LocalPath -like "C:\Users\$RunnerUser.*") } |
    ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue }

Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq $RunnerUser -or $_.Name -like "$RunnerUser.*" } |
    ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

Info "Removed user $RunnerUser + profile(s)"

if (Test-Path $LabDir) { Remove-Item $LabDir -Recurse -Force -ErrorAction SilentlyContinue }
Info "Removed lab dir $LabDir"

Write-Host "TEARDOWN_OK" -ForegroundColor Green
