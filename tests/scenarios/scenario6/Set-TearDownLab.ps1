<#
.SYNOPSIS
    Scenario 6 - PEASS File Analysis. Removes all lab state.

.DESCRIPTION
    Removes scheduled task PHLabRun6, removes PHUser1 (and profile), and
    deletes C:\PHLab6 and C:\ProgramData\PHLab6. Best-effort; run elevated.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser  = 'PHUser1',
    [string]$LabDir      = 'C:\PHLab6',
    [string]$ScanDir     = 'C:\ProgramData\PHLab6',
    [string]$RunTaskName = 'PHLabRun6'
)
$ErrorActionPreference = 'SilentlyContinue'
function Info($m) { Write-Host "[teardown] $m" -ForegroundColor Yellow }

Unregister-ScheduledTask -TaskName $RunTaskName -Confirm:$false -ErrorAction SilentlyContinue
cmd /c "schtasks /end    /tn `"$RunTaskName`" >nul 2>&1"
cmd /c "schtasks /delete /tn `"$RunTaskName`" /f >nul 2>&1"
Info "Removed task $RunTaskName"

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

foreach ($dir in @($LabDir, $ScanDir)) {
    if (Test-Path $dir) { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    Info "Removed dir $dir"
}

Write-Host "TEARDOWN_OK" -ForegroundColor Green
