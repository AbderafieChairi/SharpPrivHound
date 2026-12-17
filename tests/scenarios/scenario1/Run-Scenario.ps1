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
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$PrivUser       = 'PHUser2',
    [string]$PrivPassword   = 'PHl@b-7h2M-2025!',
    [string]$BinUser        = 'PHUser3',
    [string]$BinPassword    = 'PHl@b-5k8Q-2025!',
    [string]$ServiceName    = 'PHVulnSvc',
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
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -OutputPath privhound.json -NoCredTest > privhound.log 2>&1"
$action  = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmdArgs
Register-ScheduledTask -TaskName $TaskName -Action $action `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Write-Host "[run] launching SharpPrivHound as $RunnerUser ..." -ForegroundColor Cyan
Start-ScheduledTask -TaskName $TaskName

# 4. Wait for completion (json produced, or the task finished/failed)
$deadline = (Get-Date).AddSeconds(90)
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

# 6. Verify cross-user attribution from the JSON graph
$verdict = [ordered]@{}
if (Test-Path $json) {
    $g     = Get-Content $json -Raw | ConvertFrom-Json
    $nodes = $g.graph.nodes
    $edges = $g.graph.edges

    $svcNode    = $nodes | Where-Object { $_.properties.service_name -eq $ServiceName } | Select-Object -First 1
    $privNode   = $nodes | Where-Object { $_.properties.username     -eq $PrivUser }    | Select-Object -First 1
    $binNode    = $nodes | Where-Object { $_.properties.username     -eq $BinUser }     | Select-Object -First 1
    $runnerNode = $nodes | Where-Object { $_.properties.username     -eq $RunnerUser }  | Select-Object -First 1

    # PHUser2 has DCRPWP -> expect PHCanChangeServiceConf (the takeover edge)
    $privEdge = $edges | Where-Object {
        $_.kind -eq 'PHCanChangeServiceConf' -and
        $_.end.value   -eq $svcNode.id       -and
        $_.start.value -eq $privNode.id
    } | Select-Object -First 1

    # The runner (PHUser1) must NOT be credited with access to this service.
    $runnerHasEdge = $false
    if ($runnerNode) {
        $runnerHasEdge = [bool]($edges | Where-Object {
            $_.start.value -eq $runnerNode.id -and $_.end.value -eq $svcNode.id })
    }

    $hasKind = {
        param($kind)
        [bool]($edges | Where-Object {
            $_.kind -eq $kind -and $_.start.value -eq $privNode.id -and $_.end.value -eq $svcNode.id })
    }

    # PHUser3 can write the service binary -> expect PHCanWriteServiceBinary
    $binWriteEdge = $false
    if ($binNode) {
        $binWriteEdge = [bool]($edges | Where-Object {
            $_.kind -eq 'PHCanWriteServiceBinary' -and
            $_.start.value -eq $binNode.id -and $_.end.value -eq $svcNode.id })
    }

    $verdict['ServiceNodePresent']        = [bool]$svcNode
    $verdict['PrivUserNode (PHUser2)']    = [bool]$privNode
    $verdict['PrivEdge_From_PHUser2']     = [bool]$privEdge
    $verdict['PHUser2_ChangeServiceConf'] = & $hasKind 'PHCanChangeServiceConf'
    $verdict['PHUser2_StartService']      = & $hasKind 'PHCanStartService'
    $verdict['PHUser2_StopService']       = & $hasKind 'PHCanStopService'
    $verdict['BinUserNode (PHUser3)']     = [bool]$binNode
    $verdict['PHUser3_CanWriteBinary']    = $binWriteEdge
    $verdict['Runner_Has_No_Access']      = -not $runnerHasEdge
    $verdict['RunsAsSystemEdge']          = [bool]($edges | Where-Object { $_.kind -eq 'PHRunsAs' -and $_.start.value -eq $svcNode.id })
} else {
    $verdict['ServiceNodePresent'] = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as $RunnerUser?" -ForegroundColor Red
}

$verdict['Pass'] = ($verdict['ServiceNodePresent'] -and
                    $verdict['PrivEdge_From_PHUser2']  -and
                    $verdict['PHUser3_CanWriteBinary'] -and
                    $verdict['Runner_Has_No_Access']   -and
                    $verdict['RunsAsSystemEdge'])
$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 1 VERDICT (cross-user) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-24} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (service findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'Svc|service perm|Unquoted|SYSTEM|Found \d|PHUser2|PHUser3|writable' |
        ForEach-Object { '  ' + $_.Line.Trim() }
}
}
finally {
    # 7. Teardown always runs (artifacts were already copied to $ResultsDir).
    & "$here\Set-TearDownLab.ps1" -RunnerUser $RunnerUser -PrivUser $PrivUser `
        -ServiceName $ServiceName -LabDir $LabDir -TaskName $TaskName
}

Write-Host "`nArtifacts in $ResultsDir" -ForegroundColor Green
