<#
.SYNOPSIS
    Scenario 5 - Process DLL sideloading. Removes all lab state.

.DESCRIPTION
    Stops the test processes and scheduled tasks, removes PHUser1, and deletes
    C:\PHLab5. Best-effort; run elevated.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser   = 'PHUser1',
    [string]$LabDir       = 'C:\PHLab5',
    [string]$VulnProcName = 'ph_vulnproc',
    [string]$SafeProcName = 'ph_safeproc',
    [string]$RunTaskName  = 'PHLabRun5',
    [string]$VulnTaskName = 'PHProcVuln5',
    [string]$SafeTaskName = 'PHProcSafe5'
)
$ErrorActionPreference = 'SilentlyContinue'
function Info($m) { Write-Host "[teardown] $m" -ForegroundColor Yellow }

foreach ($t in @($RunTaskName, $VulnTaskName, $SafeTaskName)) {
    Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
    cmd /c "schtasks /end    /tn `"$t`" >nul 2>&1"
    cmd /c "schtasks /delete /tn `"$t`" /f >nul 2>&1"
    Info "Removed task $t"
}

Get-Process -Name $VulnProcName, $SafeProcName -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
Info "Stopped test processes ($VulnProcName, $SafeProcName)"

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
