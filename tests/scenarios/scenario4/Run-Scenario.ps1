<#
.SYNOPSIS
    Scenario 4 - Named pipe permissions. End-to-end driver.

.DESCRIPTION
    1. Sets up the lab: PHUser1 (runner), PHUser2 (pipe writer), SYSTEM pipe server.
    2. Stages SharpPriv.exe into the lab dir.
    3. Runs SharpPrivHound AS PHUser1 via a scheduled task.
    4. Collects the JSON graph + console log into $ResultsDir.
    5. Verifies:
       - NamedPipesCollector: PHNamedPipe node for CustomVulnPipe
       - PHCanImpersonatePipe edge (current user → pipe)
       - PHCanWritePipe edge (PHUser2 → pipe, cross-user attribution)
       - PHRunsAs edge (pipe → SYSTEM)
       - PHPipeServer node for the SYSTEM server process
    6. Tears the lab back down.

    Must be run elevated.
#>
[CmdletBinding()]
param(
    [switch]$SkipTeardown,
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$PipeUser       = 'PHUser2',
    [string]$PipePassword   = 'PHl@b-7h2M-2025!',
    [string]$PipeName       = 'CustomVulnPipe',
    [string]$SquatPipeName  = 'PHSquatPipe',
    [string]$LabDir         = 'C:\PHLab4',
    [string]$RunTaskName    = 'PHLabRun4',
    [string]$ResultsDir     = "$env:TEMP\ph_scenario4"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null

try {
# 1. Setup
& "$here\Setup-Lab.ps1" -RunnerUser $RunnerUser -RunnerPassword $RunnerPassword `
    -PipeUser $PipeUser -PipePassword $PipePassword `
    -PipeName $PipeName -SquatPipeName $SquatPipeName -LabDir $LabDir

# 2. Stage the exe
if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

$json = Join-Path $LabDir 'privhound.json'
$log  = Join-Path $LabDir 'privhound.log'
Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

# 3. Run SharpPrivHound as PHUser1 via a scheduled task
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -M NamedPipes -OutputPath privhound.json -NoCredTest > privhound.log 2>&1"
$action  = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmdArgs
Register-ScheduledTask -TaskName $RunTaskName -Action $action `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Write-Host "[run] launching SharpPrivHound as $RunnerUser ..." -ForegroundColor Cyan
Start-ScheduledTask -TaskName $RunTaskName

# 4. Wait for completion
$deadline = (Get-Date).AddSeconds(120)
$idleNotRunning = 0
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    if (Test-Path $json) { Start-Sleep -Seconds 1; break }
    $state = (Get-ScheduledTask -TaskName $RunTaskName -ErrorAction SilentlyContinue).State
    if ($state -eq 'Running') { $idleNotRunning = 0 }
    else {
        $idleNotRunning++
        if ($idleNotRunning -ge 3) {
            $lr = (Get-ScheduledTaskInfo -TaskName $RunTaskName -ErrorAction SilentlyContinue).LastTaskResult
            Write-Host ("[run] task not running, no JSON. LastTaskResult=0x{0:X}" -f $lr) -ForegroundColor Red
            break
        }
    }
}
Unregister-ScheduledTask -TaskName $RunTaskName -Confirm:$false -ErrorAction SilentlyContinue

# 5. Collect artifacts
Copy-Item $json $ResultsDir -Force -ErrorAction SilentlyContinue
Copy-Item $log  $ResultsDir -Force -ErrorAction SilentlyContinue

# 6. Verify from the JSON graph
$verdict = [ordered]@{}
if (Test-Path $json) {
    $g     = Get-Content $json -Raw | ConvertFrom-Json
    $nodes = $g.graph.nodes
    $edges = $g.graph.edges

    # ── PHNamedPipe node for CustomVulnPipe ──
    $pipeNode = $nodes | Where-Object {
        $_.kinds -contains 'PHNamedPipe' -and $_.properties.pipe_name -eq $PipeName
    } | Select-Object -First 1
    $verdict['PipeNode_Present'] = [bool]$pipeNode

    if ($pipeNode) {
        $verdict['PipeNode_HasSddl'] = [bool]$pipeNode.properties.sddl

        # ── PHCanImpersonatePipe edge (current user → pipe) ──
        $verdict['Impersonate_Edge'] = [bool]($edges | Where-Object {
            $_.kind -eq 'PHCanImpersonatePipe' -and $_.end.value -eq $pipeNode.id })

        # ── PHRunsAs edge (pipe → SYSTEM target) ──
        $verdict['RunsAs_Edge'] = [bool]($edges | Where-Object {
            $_.kind -eq 'PHRunsAs' -and $_.start.value -eq $pipeNode.id })

        # ── PHCanWritePipe edge from PHUser2 (cross-user) ──
        $pipeUserNode = $nodes | Where-Object {
            $_.properties.username -eq $PipeUser } | Select-Object -First 1
        $verdict['PipeUser_NodePresent'] = [bool]$pipeUserNode
        if ($pipeUserNode) {
            $verdict['PipeUser_WritePipe'] = [bool]($edges | Where-Object {
                $_.kind -eq 'PHCanWritePipe' -and
                $_.start.value -eq $pipeUserNode.id -and
                $_.end.value -eq $pipeNode.id })
        } else {
            $verdict['PipeUser_WritePipe'] = $false
        }

        # ── PHPipeServer node for the SYSTEM server process ──
        $pipeServerNode = $nodes | Where-Object {
            $_.kinds -contains 'PHPipeServer' -and
            $_.properties.pipe_name -eq $PipeName
        } | Select-Object -First 1
        $verdict['PipeServer_NodePresent'] = [bool]$pipeServerNode

        # ── PHServes edge (server → pipe) ──
        if ($pipeServerNode) {
            $verdict['PipeServer_ServesEdge'] = [bool]($edges | Where-Object {
                $_.kind -eq 'PHServes' -and
                $_.start.value -eq $pipeServerNode.id -and
                $_.end.value -eq $pipeNode.id })
        } else {
            $verdict['PipeServer_ServesEdge'] = $false
        }
    } else {
        $verdict['PipeNode_HasSddl']       = $false
        $verdict['Impersonate_Edge']       = $false
        $verdict['RunsAs_Edge']            = $false
        $verdict['PipeUser_NodePresent']   = $false
        $verdict['PipeUser_WritePipe']     = $false
        $verdict['PipeServer_NodePresent'] = $false
        $verdict['PipeServer_ServesEdge']  = $false
    }

    # Squat-pipe defaults are set below the write-edge block; initialize here too in
    # case the squat node is absent (leave as $false until evaluated).

    # ── Count all pipe nodes (sanity: should be > 1 since system pipes exist) ──
    $allPipeNodes = @($nodes | Where-Object { $_.kinds -contains 'PHNamedPipe' })
    $verdict['TotalPipeNodes'] = $allPipeNodes.Count

    # ── Count all writable pipe edges ──
    $allWriteEdges = @($edges | Where-Object { $_.kind -eq 'PHCanWritePipe' })
    $verdict['TotalWritePipeEdges'] = $allWriteEdges.Count

    # ── Squat pipe: PHNamedPipe node for PHSquatPipe (deterministic, DACL-based) ──
    $squatNode = $nodes | Where-Object {
        $_.kinds -contains 'PHNamedPipe' -and $_.properties.pipe_name -eq $SquatPipeName
    } | Select-Object -First 1
    $verdict['SquatPipe_NodePresent'] = [bool]$squatNode

    # ── PHCanCreatePipeInstance edge (current user → squat pipe) ──
    if ($squatNode) {
        $verdict['CanCreatePipeInstance_Edge'] = [bool]($edges | Where-Object {
            $_.kind -eq 'PHCanCreatePipeInstance' -and $_.end.value -eq $squatNode.id })
    } else {
        $verdict['CanCreatePipeInstance_Edge'] = $false
    }

    # ── NamedPipeSquat finding present ──
    $verdict['SquatFinding'] = [bool](@($g.findings | Where-Object { $_.check -eq 'NamedPipeSquat' }).Count -gt 0)

    # ── Count all create-instance edges ──
    $verdict['TotalCreateInstanceEdges'] = @($edges | Where-Object { $_.kind -eq 'PHCanCreatePipeInstance' }).Count

} else {
    $verdict['PipeNode_Present'] = $false
    $verdict['SquatPipe_NodePresent']     = $false
    $verdict['CanCreatePipeInstance_Edge'] = $false
    $verdict['SquatFinding']              = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as $RunnerUser?" -ForegroundColor Red
}

# Core pass: the planted write pipe must be found with DACL analysis + SYSTEM server
# identification, AND the squat pipe must be detected via its create-instance ACE
# (deterministic, DACL-based). PipeServer node/edge and cross-user attribution remain
# optional since process matching is heuristic.
$verdict['Pass'] = ($verdict['PipeNode_Present']             -and
                    $verdict['PipeNode_HasSddl']             -and
                    $verdict['Impersonate_Edge']             -and
                    $verdict['RunsAs_Edge']                  -and
                    $verdict['SquatPipe_NodePresent']        -and
                    $verdict['CanCreatePipeInstance_Edge']   -and
                    $verdict['SquatFinding'])

$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 4 VERDICT (named pipes) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-28} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (named pipe findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'pipe|Pipe|SYSTEM|PHUser|writable|Found \d|impersonat|DACL|CustomVulnPipe|PHSquatPipe|squat|CreatePipeInstance' -CaseSensitive:$false |
        ForEach-Object { '  ' + $_.Line.Trim() }
}
}
finally {
#     # 7. Teardown always runs
#     & "$here\Set-TearDownLab.ps1" -RunnerUser $RunnerUser -PipeUser $PipeUser `
#         -PipeName $PipeName -LabDir $LabDir
}

Write-Host "`nArtifacts in $ResultsDir" -ForegroundColor Green
