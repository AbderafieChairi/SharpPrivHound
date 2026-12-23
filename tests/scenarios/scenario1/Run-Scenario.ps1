<#
.SYNOPSIS
    Scenario 1 - Weak service permissions (cross-user). End-to-end driver.

.DESCRIPTION
    1. Sets up the lab: PHUser1 (runner, no access) + PHUser2 (owns the weak
       service DACL) + PHVulnSvc (LocalSystem).
    2. Stages SharpPriv.exe into the lab dir.
    3. Runs SharpPrivHound AS PHUser1 via a scheduled task.
    4. Collects the JSON graph + console log into $ResultsDir.
    5. Verifies the tool attributed the service takeover to PHUser2 (NOT the
       running user) and that the service runs as SYSTEM.
    6. Tears the lab back down.

    Must be run elevated. Artifacts are left in $ResultsDir for the host to pull.
#>
[CmdletBinding()]
param(
    [switch]$SkipTeardown,
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$PrivUser       = 'PHUser2',
    [string]$PrivPassword   = 'PHl@b-7h2M-2025!',
    [string]$BinUser        = 'PHUser3',
    [string]$BinPassword    = 'PHl@b-5k8Q-2025!',
    [string]$ServiceName    = 'PHVulnSvc',
    [string]$RegServiceName = 'PHRegSvc',
    [string]$DirServiceName = 'PHDirSvc',
    [string]$DllServiceName = 'PHSvcDllSvc',
    [string]$LabDir         = 'C:\PHLab',
    [string]$TaskName       = 'PHLabRun',
    [string]$ResultsDir     = "$env:TEMP\ph_scenario1"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null

try {
# 1. Setup
& "$here\Setup-Lab.ps1" -RunnerUser $RunnerUser -RunnerPassword $RunnerPassword `
    -PrivUser $PrivUser -PrivPassword $PrivPassword `
    -BinUser $BinUser -BinPassword $BinPassword `
    -ServiceName $ServiceName -LabDir $LabDir

# 2. Stage the exe where the Users group can read+execute it
if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

$json = Join-Path $LabDir 'privhound.json'
$log  = Join-Path $LabDir 'privhound.log'
Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

# 3. Run SharpPrivHound as the RUNNER user (PHUser1) via a scheduled task with
#    no time trigger (clock-skew proof). cwd = lab dir so side-car json writes.
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -OutputPath privhound.json -M Services > privhound.log 2>&1"
$action  = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmdArgs
Register-ScheduledTask -TaskName $TaskName -Action $action `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Write-Host "[run] launching SharpPrivHound as $RunnerUser ..." -ForegroundColor Cyan
Start-ScheduledTask -TaskName $TaskName

# 4. Wait for completion (json produced, or the task finished/failed)
$deadline = (Get-Date).AddSeconds(240)
$idleNotRunning = 0
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    if (Test-Path $json) { Start-Sleep -Seconds 1; break }
    $state = (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue).State
    if ($state -eq 'Running') { $idleNotRunning = 0 }
    else {
        $idleNotRunning++
        if ($idleNotRunning -ge 3) {
            $last = (Get-ScheduledTaskInfo -TaskName $TaskName -ErrorAction SilentlyContinue).LastTaskResult
            Write-Host ("[run] task not running, no JSON. LastTaskResult=0x{0:X}" -f $last) -ForegroundColor Red
            break
        }
    }
}
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

# 5. Collect artifacts
Copy-Item $json $ResultsDir -Force -ErrorAction SilentlyContinue
Copy-Item $log  $ResultsDir -Force -ErrorAction SilentlyContinue

# 6. Verify every ServiceCollector capability from the JSON graph
$verdict = [ordered]@{}
if (Test-Path $json) {
    $g     = Get-Content $json -Raw | ConvertFrom-Json
    $nodes = $g.graph.nodes
    $edges = $g.graph.edges

    # A PHService node has binary_path; a PHWritableServiceDir node has directory.
    function SvcNode($name)  { $nodes | Where-Object { $_.properties.service_name -eq $name -and $_.properties.binary_path } | Select-Object -First 1 }
    function DirNode($name)  { $nodes | Where-Object { $_.properties.service_name -eq $name -and $_.properties.directory }   | Select-Object -First 1 }
    function UserNode($name) { $nodes | Where-Object { $_.properties.username     -eq $name } | Select-Object -First 1 }
    function HasEdge($kind, $startId, $endId) { [bool]($edges | Where-Object { $_.kind -eq $kind -and $_.start.value -eq $startId -and $_.end.value -eq $endId }) }
    function RunsAsSystem($n) { [bool]($n -and ($edges | Where-Object { $_.kind -eq 'PHRunsAs' -and $_.start.value -eq $n.id })) }

    $runnerNode = UserNode $RunnerUser

    # --- PHVulnSvc: cross-user DACL (PHUser2) + binary (PHUser3) ---
    $svcNode  = SvcNode $ServiceName
    $privNode = UserNode $PrivUser
    $binNode  = UserNode $BinUser
    $verdict['VulnSvc_Present']           = [bool]$svcNode
    $verdict['PHUser2_ChangeServiceConf'] = ($privNode -and $svcNode -and (HasEdge 'PHCanChangeServiceConf' $privNode.id $svcNode.id))
    $verdict['PHUser2_StartService']      = ($privNode -and $svcNode -and (HasEdge 'PHCanStartService' $privNode.id $svcNode.id))
    $verdict['PHUser2_StopService']       = ($privNode -and $svcNode -and (HasEdge 'PHCanStopService' $privNode.id $svcNode.id))
    $verdict['PHUser3_CanWriteBinary']    = ($binNode  -and $svcNode -and (HasEdge 'PHCanWriteServiceBinary' $binNode.id $svcNode.id))
    $verdict['Runner_No_VulnSvc_Access']  = -not ($runnerNode -and $svcNode -and [bool]($edges | Where-Object { $_.start.value -eq $runnerNode.id -and $_.end.value -eq $svcNode.id }))
    $verdict['VulnSvc_RunsAsSystem']      = RunsAsSystem $svcNode

    # --- PHRegSvc: writable service registry key (runner, via Users) ---
    $regNode = SvcNode $RegServiceName
    $verdict['RegSvc_Present']        = [bool]$regNode
    $verdict['RegSvc_WritableRegKey'] = ($runnerNode -and $regNode -and (HasEdge 'PHCanWriteServiceRegistry' $runnerNode.id $regNode.id))
    $verdict['RegSvc_RunsAsSystem']   = RunsAsSystem $regNode

    # --- PHDirSvc: writable binary directory (DLL planting) ---
    $dirNode = DirNode $DirServiceName
    $verdict['DirSvc_WritableDirNode']   = [bool]$dirNode
    $verdict['DirSvc_CanWriteTo']        = ($runnerNode -and $dirNode -and (HasEdge 'PHCanWriteTo' $runnerNode.id $dirNode.id))
    $verdict['DirSvc_DllHijackToSystem'] = ($dirNode -and [bool]($edges | Where-Object { $_.kind -eq 'PHDLLHijackTo' -and $_.start.value -eq $dirNode.id }))

    # --- PHSvcDllSvc: svchost shared service -> ServiceDll resolved + writable ---
    $dllNode = SvcNode $DllServiceName
    $verdict['DllSvc_Present']            = [bool]$dllNode
    $verdict['DllSvc_ServiceDllWritable'] = ($dllNode -and [bool]($edges | Where-Object {
        $_.kind -eq 'PHCanWriteServiceBinary' -and $_.end.value -eq $dllNode.id -and $_.properties.binary_kind -eq 'ServiceDll' }))
    $verdict['DllSvc_RunsAsSystem']       = RunsAsSystem $dllNode
} else {
    $verdict['VulnSvc_Present'] = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as $RunnerUser?" -ForegroundColor Red
}

$required = @(
    'VulnSvc_Present','PHUser2_ChangeServiceConf','PHUser3_CanWriteBinary','Runner_No_VulnSvc_Access','VulnSvc_RunsAsSystem',
    'RegSvc_WritableRegKey','RegSvc_RunsAsSystem',
    'DirSvc_WritableDirNode','DirSvc_CanWriteTo','DirSvc_DllHijackToSystem',
    'DllSvc_ServiceDllWritable','DllSvc_RunsAsSystem'
)
$verdict['Pass'] = (@($required | ForEach-Object { [bool]$verdict[$_] }) -notcontains $false)
$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 1 VERDICT (cross-user) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-24} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (service findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'Svc|service|registry key|ServiceDll|directory|SYSTEM|Found \d|PHUser2|PHUser3|writable' |
        ForEach-Object { '  ' + $_.Line.Trim() }
}
}
finally {
    # 7. Teardown runs unless -SkipTeardown (artifacts were already copied to $ResultsDir).
    if ($SkipTeardown) {
        Write-Host "[teardown] skipped (-SkipTeardown) - lab left standing." -ForegroundColor Yellow
    } else {
        & "$here\Set-TearDownLab.ps1" -RunnerUser $RunnerUser -PrivUser $PrivUser `
            -ServiceName $ServiceName -LabDir $LabDir -TaskName $TaskName
    }
}

Write-Host "`nArtifacts in $ResultsDir" -ForegroundColor Green
