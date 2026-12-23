<#
.SYNOPSIS
    Scenario 5 - Process DLL sideloading (Processes collector). End-to-end driver.

.DESCRIPTION
    1. Sets up the lab: PHUser1 (runner), ph_vulnproc.exe in a writable dir,
       and ph_safeproc.exe in a read-only dir (negative control).
    2. Stages SharpPriv.exe into the lab dir.
    3. Runs SharpPrivHound AS PHUser1 (-M Processes) via a scheduled task.
    4. Collects the JSON graph + console log into $ResultsDir.
    5. Verifies:
       - PHProcess node for ph_vulnproc.exe with hijackable_dll and writable_base_path
       - PHCanSideload edge (PHUser1 -> ph_vulnproc, MITRE T1574.002)
       - ProcHijack finding for ph_vulnproc
       - Negative control: ph_safeproc (locked dir) is NOT flagged
    6. Tears the lab back down.

    Must be run elevated.
#>
[CmdletBinding()]
param(
    [switch]$SkipTeardown,
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab5',
    [string]$VulnProcName   = 'ph_vulnproc',
    [string]$SafeProcName   = 'ph_safeproc',
    [string]$RunTaskName    = 'PHLabRun5',
    [string]$VulnTaskName   = 'PHProcVuln5',
    [string]$SafeTaskName   = 'PHProcSafe5',
    [string]$ResultsDir     = "$env:TEMP\ph_scenario5"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null

try {
# 1. Setup
& "$here\Setup-Lab.ps1" -RunnerUser $RunnerUser -RunnerPassword $RunnerPassword `
    -LabDir $LabDir -VulnProcName $VulnProcName -SafeProcName $SafeProcName `
    -VulnTaskName $VulnTaskName -SafeTaskName $SafeTaskName

$vulnRunningBefore = [bool](Get-Process -Name $VulnProcName -ErrorAction SilentlyContinue)
$safeRunningBefore = [bool](Get-Process -Name $SafeProcName -ErrorAction SilentlyContinue)

# 2. Stage the exe
if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

$json = Join-Path $LabDir 'privhound.json'
$log  = Join-Path $LabDir 'privhound.log'
Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

# 3. Run SharpPrivHound as PHUser1 via a scheduled task
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -M Processes -OutputPath privhound.json -NoCredTest > privhound.log 2>&1"
$action  = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmdArgs
Register-ScheduledTask -TaskName $RunTaskName -Action $action `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Write-Host "[run] launching SharpPrivHound as $RunnerUser ..." -ForegroundColor Cyan
Start-ScheduledTask -TaskName $RunTaskName

# 4. Wait for completion
$deadline = (Get-Date).AddSeconds(90)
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
$verdict = [ordered]@{
    VulnProc_Running = $vulnRunningBefore
    SafeProc_Running = $safeRunningBefore
}

if (Test-Path $json) {
    $g        = Get-Content $json -Raw | ConvertFrom-Json
    $nodes    = @($g.graph.nodes)
    $edges    = @($g.graph.edges)
    $findings = @($g.findings)

    $vulnExePath = Join-Path $LabDir "WritableProc\$VulnProcName.exe"
    $safeExePath = Join-Path $LabDir "LockedProc\$SafeProcName.exe"

    $vulnNodes = @($nodes | Where-Object {
        ($_.kinds -contains 'PHProcess') -and
        ($_.properties.executable_path -ieq $vulnExePath)
    })
    $vulnNode = $vulnNodes | Select-Object -First 1

    $verdict['VulnProc_NodePresent']      = [bool]$vulnNode
    $verdict['VulnProc_SingleNode']       = ($vulnNodes.Count -eq 1)
    $verdict['VulnProc_WritableBasePath'] = if ($vulnNode) {
        $vulnNode.properties.writable_base_path -ieq (Join-Path $LabDir 'WritableProc')
    } else { $false }
    $verdict['VulnProc_HasHijackableDll'] = if ($vulnNode) {
        [bool]($vulnNode.properties.hijackable_dll -and $vulnNode.properties.hijackable_dll.ToLowerInvariant().EndsWith('.dll'))
    } else { $false }
    $verdict['VulnProc_HasPid']           = if ($vulnNode) {
        [int]$vulnNode.properties.process_id -gt 0
    } else { $false }

    # New coverage: both hijack methods and owner attribution.
    $vMethods = if ($vulnNode) { "$($vulnNode.properties.hijack_methods)" } else { '' }
    $vDlls    = if ($vulnNode) { "$($vulnNode.properties.hijackable_dlls)".ToLowerInvariant() } else { '' }
    $verdict['VulnProc_ShadowMethod'] = if ($vulnNode) {
        ($vMethods -match 'shadow') -and ($vDlls -match 'winhttp\.dll')
    } else { $false }
    $verdict['VulnProc_OverwriteMethod'] = if ($vulnNode) {
        ($vMethods -match 'overwrite') -and ($vDlls -match 'phnative\.dll')
    } else { $false }
    $verdict['VulnProc_OwnerAttributed'] = if ($vulnNode) {
        ($vulnNode.properties.runs_as_current_user -eq $true) -and
        ("$($vulnNode.properties.process_owner_sid)" -match '^S-1-5-21-')
    } else { $false }

    $runnerNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHUser') -and ($_.properties.username -ieq $RunnerUser)
    } | Select-Object -First 1
    $verdict['Runner_NodePresent'] = [bool]$runnerNode

    if ($vulnNode -and $runnerNode) {
        $sideloadEdge = $edges | Where-Object {
            $_.kind -eq 'PHCanSideload' -and
            $_.start.value -eq $runnerNode.id -and
            $_.end.value -eq $vulnNode.id
        } | Select-Object -First 1
        $verdict['CanSideload_Edge']       = [bool]$sideloadEdge
        $verdict['CanSideload_MitreValid'] = if ($sideloadEdge) {
            $sideloadEdge.properties.mitre -eq 'T1574.002'
        } else { $false }
    } else {
        $verdict['CanSideload_Edge']       = $false
        $verdict['CanSideload_MitreValid'] = $false
    }

    $verdict['Finding_ProcHijack'] = [bool]($findings | Where-Object {
        $_.check -eq 'ProcHijack' -and $_.description -match [regex]::Escape($VulnProcName)
    })

    $safeNodes = @($nodes | Where-Object {
        ($_.kinds -contains 'PHProcess') -and
        ($_.properties.executable_path -ieq $safeExePath)
    })
    $safeFindings = @($findings | Where-Object {
        $_.check -eq 'ProcHijack' -and $_.description -match [regex]::Escape($SafeProcName)
    })
    $verdict['SafeProc_NotFlagged'] = ($safeNodes.Count -eq 0 -and $safeFindings.Count -eq 0)

    $verdict['TotalProcessNodes'] = @($nodes | Where-Object { $_.kinds -contains 'PHProcess' }).Count
    $verdict['TotalSideloadEdges'] = @($edges | Where-Object { $_.kind -eq 'PHCanSideload' }).Count
} else {
    $verdict['VulnProc_NodePresent'] = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as $RunnerUser?" -ForegroundColor Red
}

$verdict['Pass'] = (
    $verdict['VulnProc_Running'] -and
    $verdict['SafeProc_Running'] -and
    $verdict['VulnProc_NodePresent'] -and
    $verdict['VulnProc_SingleNode'] -and
    $verdict['VulnProc_WritableBasePath'] -and
    $verdict['VulnProc_HasHijackableDll'] -and
    $verdict['VulnProc_HasPid'] -and
    $verdict['VulnProc_ShadowMethod'] -and
    $verdict['VulnProc_OverwriteMethod'] -and
    $verdict['VulnProc_OwnerAttributed'] -and
    $verdict['Runner_NodePresent'] -and
    $verdict['CanSideload_Edge'] -and
    $verdict['CanSideload_MitreValid'] -and
    $verdict['Finding_ProcHijack'] -and
    $verdict['SafeProc_NotFlagged']
)

$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 5 VERDICT (process DLL sideloading) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-28} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (process sideloading findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'Processes|sideload|ProcHijack|Found \d|ph_vulnproc|ph_safeproc|Nodes:' -CaseSensitive:$false |
        ForEach-Object { '  ' + $_.Line.Trim() }
}
}
finally {
    # 7. Teardown runs unless -SkipTeardown
    if ($SkipTeardown) {
        Write-Host "[teardown] skipped (-SkipTeardown) - lab left standing." -ForegroundColor Yellow
    } else {
        & "$here\Set-TearDownLab.ps1" -RunnerUser $RunnerUser -LabDir $LabDir `
            -VulnProcName $VulnProcName -SafeProcName $SafeProcName `
            -RunTaskName $RunTaskName -VulnTaskName $VulnTaskName -SafeTaskName $SafeTaskName
    }
}

Write-Host "`nArtifacts in $ResultsDir" -ForegroundColor Green
