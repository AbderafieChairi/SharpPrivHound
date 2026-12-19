<#
.SYNOPSIS
    Scenario 4 - Named pipe permissions. Removes all lab state.

.DESCRIPTION
    Stops the pipe server task, removes both users, and deletes the lab directory.
    Best-effort; run elevated.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser  = 'PHUser1',
    [string]$PipeUser    = 'PHUser2',
    [string]$PipeName    = 'CustomVulnPipe',
    [string]$LabDir      = 'C:\PHLab4',
    [string]$RunTaskName = 'PHLabRun4',
    [string]$PipeTaskName = 'PHPipeServer4'
)
$ErrorActionPreference = 'SilentlyContinue'
function Info($m) { Write-Host "[teardown] $m" -ForegroundColor Yellow }

# Stop and remove scheduled tasks
Unregister-ScheduledTask -TaskName $RunTaskName -Confirm:$false -ErrorAction SilentlyContinue
Info "Removed run task $RunTaskName"

schtasks /end    /tn $PipeTaskName 2>$null | Out-Null
schtasks /delete /tn $PipeTaskName /f 2>$null | Out-Null
Info "Removed pipe server task $PipeTaskName"

# Kill any lingering powershell.exe running the pipe server script
Get-Process powershell -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match 'Start-PipeServer' } |
    ForEach-Object { Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue }

# Remove users
foreach ($u in @($RunnerUser, $PipeUser)) {
    Remove-LocalUser -Name $u -ErrorAction SilentlyContinue

    Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPath -and ($_.LocalPath -like "C:\Users\$u" -or $_.LocalPath -like "C:\Users\$u.*") } |
        ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue }

    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $u -or $_.Name -like "$u.*" } |
        ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

    Info "Removed user $u + profile(s)"
}

# Remove lab directory
if (Test-Path $LabDir) { Remove-Item $LabDir -Recurse -Force -ErrorAction SilentlyContinue }
Info "Removed lab dir $LabDir"

Write-Host "TEARDOWN_OK" -ForegroundColor Green
