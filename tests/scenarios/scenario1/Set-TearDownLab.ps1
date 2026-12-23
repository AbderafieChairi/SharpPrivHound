<#
.SYNOPSIS
    Scenario 1 - Weak service permissions (cross-user). Removes all lab state.

.DESCRIPTION
    Deletes the scheduled task, the vulnerable service, both low-priv users
    (and their profiles) and the lab directory. Best-effort: missing items are
    ignored even when a caller set $ErrorActionPreference='Stop'. Run elevated.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser  = 'PHUser1',
    [string]$PrivUser    = 'PHUser2',
    [string]$BinUser     = 'PHUser3',
    [string]$ServiceName = 'PHVulnSvc',
    [string[]]$ExtraServices = @('PHRegSvc', 'PHDirSvc', 'PHSvcDllSvc'),
    [string]$LabDir      = 'C:\PHLab',
    [string]$TaskName    = 'PHLabRun'
)
$ErrorActionPreference = 'SilentlyContinue'
function Info($m) { Write-Host "[teardown] $m" -ForegroundColor Yellow }

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Info "Removed scheduled task $TaskName"

foreach ($svc in @($ServiceName) + $ExtraServices) {
    sc.exe stop   $svc 2>$null | Out-Null
    sc.exe delete $svc 2>$null | Out-Null
    Info "Removed service $svc"
}

foreach ($u in @($RunnerUser, $PrivUser, $BinUser)) {
    Remove-LocalUser -Name $u -ErrorAction SilentlyContinue

    # Delete profile(s) via Win32_UserProfile so the folder AND the
    # HKLM\...\ProfileList\<SID> entry are removed; otherwise the next run gets
    # PHUserN.COMPUTER1 / .000 / .001 ... The wildcard also cleans older suffixes.
    Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPath -and ($_.LocalPath -like "C:\Users\$u" -or $_.LocalPath -like "C:\Users\$u.*") } |
        ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue }

    Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -eq $u -or $_.Name -like "$u.*" } |
        ForEach-Object { Remove-Item $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

    Info "Removed user $u + profile(s)"
}

if (Test-Path $LabDir) { Remove-Item $LabDir -Recurse -Force -ErrorAction SilentlyContinue }
Info "Removed lab dir $LabDir"

Write-Host "TEARDOWN_OK" -ForegroundColor Green
