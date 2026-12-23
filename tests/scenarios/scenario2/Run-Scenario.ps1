<#
.SYNOPSIS
    Scenario 2 - Weak scheduled-task permissions (cross-user). End-to-end driver.

.DESCRIPTION
    1. Sets up the lab: PHUser1 (runner, no access), PHUser2 (writable task
       definition), PHUser3 (writable task binary) + PHVulnTask (SYSTEM).
    2. Stages SharpPriv.exe into the lab dir.
    3. Runs SharpPrivHound AS PHUser1 via a scheduled task.
    4. Collects the JSON graph + console log into $ResultsDir.
    5. Verifies PHUser2 -> RunAs/Actions/Settings, PHUser4 -> ACL,
       PHUser1 -> Ownership, PHUser3 -> PHCanWriteTaskBinary,
       that the runner has no access, and that the task runs as SYSTEM.
    6. Tears the lab back down.

    Must be run elevated.
#>
[CmdletBinding()]
param(
    [switch]$SkipTeardown,
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$ConfUser       = 'PHUser2',
    [string]$ConfPassword   = 'PHl@b-7h2M-2025!',
    [string]$BinUser        = 'PHUser3',
    [string]$BinPassword    = 'PHl@b-5k8Q-2025!',
    [string]$AclUser        = 'PHUser4',
    [string]$AclPassword    = 'PHl@b-3w6N-2025!',
    [string]$AdminUser      = 'PHAdmin',
    [string]$AdminPassword  = 'PHl@b-1a4Z-2025!',
    [string]$TaskName       = 'PHVulnTask',
    [string]$AdminTaskName  = 'PHVulnTaskAdmin',
    [string]$ComTaskName    = 'PHVulnTaskCom',
    [string]$ComClsid       = 'b7a9f3e1-5c42-4d8a-9e21-7f3c6a1d2b40',
    [string]$LabDir         = 'C:\PHLab2',
    [string]$RunTaskName    = 'PHLabRun2',
    [string]$ResultsDir     = "$env:TEMP\ph_scenario2"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null

try {
# 1. Setup
& "$here\Setup-Lab.ps1" -RunnerUser $RunnerUser -RunnerPassword $RunnerPassword `
    -ConfUser $ConfUser -ConfPassword $ConfPassword `
    -BinUser $BinUser -BinPassword $BinPassword `
    -AclUser $AclUser -AclPassword $AclPassword `
    -AdminUser $AdminUser -AdminPassword $AdminPassword `
    -TaskName $TaskName -AdminTaskName $AdminTaskName `
    -ComTaskName $ComTaskName -ComClsid $ComClsid -LabDir $LabDir

# 2. Stage the exe where the Users group can read+execute it
if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

$json = Join-Path $LabDir 'privhound.json'
$log  = Join-Path $LabDir 'privhound.log'
Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

# 3. Run SharpPrivHound as the RUNNER (PHUser1) via a no-time-trigger task.
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -M ScheduledTasks -OutputPath privhound.json -NoCredTest > privhound.log 2>&1"
$action  = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmdArgs
Register-ScheduledTask -TaskName $RunTaskName -Action $action `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Write-Host "[run] launching SharpPrivHound as $RunnerUser ..." -ForegroundColor Cyan
Start-ScheduledTask -TaskName $RunTaskName

# 4. Wait for completion
$deadline = (Get-Date).AddSeconds(240)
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

# 6. Verify cross-user attribution from the JSON graph
$verdict = [ordered]@{}
if (Test-Path $json) {
    $g     = Get-Content $json -Raw | ConvertFrom-Json
    $nodes = $g.graph.nodes
    $edges = $g.graph.edges

    $taskNode = $nodes | Where-Object { $_.properties.task_name -eq $TaskName } | Select-Object -First 1
    $adminTaskNode = $nodes | Where-Object { $_.properties.task_name -eq $AdminTaskName } | Select-Object -First 1
    $comTaskNode   = $nodes | Where-Object { $_.properties.task_name -eq $ComTaskName } | Select-Object -First 1
    $nodeFor  = { param($name) $nodes | Where-Object { $_.properties.username -eq $name } | Select-Object -First 1 }
    $confNode = & $nodeFor $ConfUser
    $binNode  = & $nodeFor $BinUser
    $aclNode  = & $nodeFor $AclUser
    $runNode  = & $nodeFor $RunnerUser

    $edge = {
        param($node, $kind)
        if (-not $node) { return $false }
        [bool]($edges | Where-Object {
            $_.kind -eq $kind -and $_.start.value -eq $node.id -and $_.end.value -eq $taskNode.id })
    }
    # Edge test against an arbitrary target task node.
    $edgeTo = {
        param($node, $kind, $target)
        if (-not $node -or -not $target) { return $false }
        [bool]($edges | Where-Object {
            $_.kind -eq $kind -and $_.start.value -eq $node.id -and $_.end.value -eq $target.id })
    }

    $verdict['TaskNodePresent']            = [bool]$taskNode
    # PHUser2 (content write) -> RunAs + Actions + Settings
    $verdict['PHUser2_ChangeRunAs']        = & $edge $confNode 'PHCanChangeTaskRunAs'
    $verdict['PHUser2_ChangeActions']      = & $edge $confNode 'PHCanChangeTaskActions'
    $verdict['PHUser2_ChangeSettings']     = & $edge $confNode 'PHCanChangeTaskSettings'
    # PHUser4 (WRITE_DAC) -> change ACL
    $verdict['PHUser4_ChangeTaskACL']      = & $edge $aclNode  'PHCanChangeTaskACL'
    # PHUser1 (WRITE_OWNER) -> take ownership
    $verdict['PHUser1_TakeTaskOwnership']  = & $edge $runNode  'PHCanTakeTaskOwnership'
    # PHUser3 (binary write) -> replace binary
    $verdict['PHUser3_WriteTaskBinary']    = & $edge $binNode  'PHCanWriteTaskBinary'
    $verdict['RunsAsSystemEdge']           = [bool]($edges | Where-Object { $_.kind -eq 'PHRunsAs' -and $_.start.value -eq $taskNode.id })

    # ── NEW: privileged NON-SYSTEM run account (local admin) ──────────────
    $verdict['AdminTaskNodePresent']       = [bool]$adminTaskNode
    # PHUser3 can write the admin task's binary (cross-user), task runs as admin.
    $verdict['PHUser3_WriteAdminTaskBin']  = & $edgeTo $binNode 'PHCanWriteTaskBinary' $adminTaskNode
    # The admin task is attributed to its admin principal, not SYSTEM (proves the
    # collector no longer gates on SYSTEM-only; the task was detected at all).
    $verdict['AdminTaskRunsAsNonSystem']   = [bool]($adminTaskNode -and
        $adminTaskNode.properties.run_as -and
        $adminTaskNode.properties.run_as -notmatch 'S-1-5-18|SYSTEM|LocalSystem')
    $verdict['AdminTaskRunsAsEdge']        = [bool]($adminTaskNode -and ($edges | Where-Object { $_.kind -eq 'PHRunsAs' -and $_.start.value -eq $adminTaskNode.id }))

    # ── NEW: SYSTEM ComHandler task ───────────────────────────────────────
    $verdict['ComTaskNodePresent']         = [bool]$comTaskNode
    # PHUser1 (current user) can plant the missing COM server module.
    $verdict['PHUser1_PlantComHandler']    = & $edgeTo $runNode 'PHCanPlantTaskComHandler' $comTaskNode
    # PHUser1 can repoint the writable CLSID registration key.
    $verdict['PHUser1_HijackComHandler']   = & $edgeTo $runNode 'PHCanHijackTaskComHandler' $comTaskNode
} else {
    $verdict['TaskNodePresent'] = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as $RunnerUser?" -ForegroundColor Red
}

$verdict['Pass'] = ($verdict['TaskNodePresent'] -and
                    $verdict['PHUser2_ChangeRunAs']       -and
                    $verdict['PHUser2_ChangeActions']     -and
                    $verdict['PHUser2_ChangeSettings']    -and
                    $verdict['PHUser4_ChangeTaskACL']     -and
                    $verdict['PHUser1_TakeTaskOwnership'] -and
                    $verdict['PHUser3_WriteTaskBinary']   -and
                    $verdict['RunsAsSystemEdge']          -and
                    $verdict['AdminTaskNodePresent']      -and
                    $verdict['PHUser3_WriteAdminTaskBin'] -and
                    $verdict['AdminTaskRunsAsNonSystem']  -and
                    $verdict['AdminTaskRunsAsEdge']       -and
                    $verdict['ComTaskNodePresent']        -and
                    $verdict['PHUser1_PlantComHandler']   -and
                    $verdict['PHUser1_HijackComHandler'])
$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 2 VERDICT (scheduled task, cross-user) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-24} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (task findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'Task|task|SYSTEM|PHUser2|PHUser3|writable|Found \d' |
        ForEach-Object { '  ' + $_.Line.Trim() }
}
}
finally {
#     # 7. Teardown always runs
#     & "$here\Set-TearDownLab.ps1" -RunnerUser $RunnerUser -ConfUser $ConfUser -BinUser $BinUser `
#         -AclUser $AclUser -TaskName $TaskName -LabDir $LabDir -RunTaskName $RunTaskName
}

Write-Host "`nArtifacts in $ResultsDir" -ForegroundColor Green
