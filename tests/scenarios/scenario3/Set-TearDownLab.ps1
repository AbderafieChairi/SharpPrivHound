<#
.SYNOPSIS
    Scenario 3 - Interesting files. Removes all lab state.

.DESCRIPTION
    Removes the planted GPP XML, unattend.xml (if we created it), SAM backup
    stub (if we created it), the runner user, and the lab directory.
    Best-effort; run elevated.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser  = 'PHUser1',
    [string]$LabDir      = 'C:\PHLab3',
    [string]$RunTaskName = 'PHLabRun3'
)
$ErrorActionPreference = 'SilentlyContinue'
function Info($m) { Write-Host "[teardown] $m" -ForegroundColor Yellow }

# Remove the run task if it lingered
Unregister-ScheduledTask -TaskName $RunTaskName -Confirm:$false -ErrorAction SilentlyContinue
Info "Removed task $RunTaskName"

# Load lab state if available
$stateFile = Join-Path $LabDir 'lab_state.json'
$state = $null
if (Test-Path $stateFile) {
    $state = Get-Content $stateFile -Raw | ConvertFrom-Json
}

# ── GPP cleanup ──
$gppDir = if ($state) { $state.GPPDir } else {
    Join-Path $env:ALLUSERSPROFILE 'Microsoft\Group Policy\History\PHLabGPO\Machine\Preferences\Groups'
}
$gppRoot = if ($state) {
    Join-Path $env:ALLUSERSPROFILE 'Microsoft\Group Policy\History\PHLabGPO'
} else {
    Join-Path $env:ALLUSERSPROFILE 'Microsoft\Group Policy\History\PHLabGPO'
}
if (Test-Path $gppRoot) {
    Remove-Item $gppRoot -Recurse -Force -ErrorAction SilentlyContinue
    Info "Removed GPP dir $gppRoot"
}

# ── Unattend cleanup (only if we created it) ──
if ($state -and $state.CreatedUnattend) {
    $unattendXml = $state.UnattendXml
    if (Test-Path $unattendXml) {
        Remove-Item $unattendXml -Force -ErrorAction SilentlyContinue
        Info "Removed planted unattend.xml at $unattendXml"
    }
} else {
    Info "Skipping unattend.xml removal (not created by this lab or no state file)"
}

# ── Sysprep.inf cleanup (only if we created it) ──
if ($state -and $state.CreatedSysprepInf) {
    $sysprepInf = $state.SysprepInf
    if (Test-Path $sysprepInf) {
        Remove-Item $sysprepInf -Force -ErrorAction SilentlyContinue
        Info "Removed planted sysprep.inf at $sysprepInf"
    }
} else {
    Info "Skipping sysprep.inf removal (not created by this lab or no state file)"
}

# ── SAM backup cleanup (only if we created it) ──
if ($state -and $state.CreatedSAM) {
    $samBackup = $state.SAMBackup
    if (Test-Path $samBackup) {
        Remove-Item $samBackup -Force -ErrorAction SilentlyContinue
        Info "Removed planted SAM backup at $samBackup"
    }
} else {
    Info "Skipping SAM backup removal (not created by this lab or no state file)"
}

# ── User cleanup ──
Remove-LocalUser -Name $RunnerUser -ErrorAction SilentlyContinue
Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPath -and ($_.LocalPath -like "C:\Users\$RunnerUser" -or $_.LocalPath -like "C:\Users\$RunnerUser.*") } |
    ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue }
Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -eq $RunnerUser -or $_.Name -like "$RunnerUser.*" } |
    ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
Info "Removed user $RunnerUser + profile(s)"

# ── Lab dir ──
if (Test-Path $LabDir) { Remove-Item $LabDir -Recurse -Force -ErrorAction SilentlyContinue }
Info "Removed lab dir $LabDir"

Write-Host "TEARDOWN_OK" -ForegroundColor Green
