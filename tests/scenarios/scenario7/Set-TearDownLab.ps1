<#
.SYNOPSIS
    Scenario 7 - COM Object Hijacking. Removes all lab state.

.DESCRIPTION
    Removes scheduled tasks PHLabRun7 and PHLabInit7, removes any HKLM CLSID
    keys seeded by Setup-Lab.ps1, removes PHUser1 (and profile), and deletes
    C:\PHLab7. Best-effort; run elevated.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser   = 'PHUser1',
    [string]$LabDir       = 'C:\PHLab7',
    [string]$RunTaskName  = 'PHLabRun7',
    [string]$InitTaskName = 'PHLabInit7'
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

cmd /c "reg unload `"HKU\PHLab7Hive`" >nul 2>&1"

$stateFile = Join-Path $LabDir 'lab_state.json'
if (Test-Path $stateFile) {
    $state = Get-Content $stateFile -Raw | ConvertFrom-Json
    if ($state.CreatedHklmPos -and $state.PosClsid) {
        Remove-Item "HKLM:\SOFTWARE\Classes\CLSID\$($state.PosClsid)" -Recurse -Force -ErrorAction SilentlyContinue
        Info "Removed seeded HKLM CLSID $($state.PosClsid)"
    }
    if ($state.CreatedHklmNeg -and $state.NegClsid) {
        Remove-Item "HKLM:\SOFTWARE\Classes\CLSID\$($state.NegClsid)" -Recurse -Force -ErrorAction SilentlyContinue
        Info "Removed seeded HKLM CLSID $($state.NegClsid)"
    }
    # Vector B controls are always seeded by Setup, so always removed here.
    foreach ($cv in @($state.PhantomClsid, $state.WritableClsid)) {
        if ($cv) {
            Remove-Item "HKLM:\SOFTWARE\Classes\CLSID\$cv" -Recurse -Force -ErrorAction SilentlyContinue
            Info "Removed seeded HKLM CLSID $cv"
        }
    }
}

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
