<#
.SYNOPSIS
    Scenario 8 - Cached credential harvesting (CachedCreds collector). End-to-end driver.

.DESCRIPTION
    1. Sets up the lab: PHUser1 with three seeded cached-cred artifacts in its own
       HKCU/%APPDATA% (WinSCP session, PuTTY inline password, FileZilla recentservers.xml).
    2. Stages SharpPriv.exe into the lab dir.
    3. Runs SharpPrivHound AS PHUser1 (-M CachedCreds) via a scheduled task.
    4. Collects the JSON graph + console log into $ResultsDir.
    5. Verifies PHCachedCreds nodes, PHHasCachedCreds edges (MITRE T1552.001),
       CachedCreds findings, and extracted credentials for each source.
    6. Tears the lab back down.

    Must be run elevated.
#>
[CmdletBinding()]
param(
    [switch]$SkipTeardown,
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab8',
    [string]$RunTaskName    = 'PHLabRun8',
    [string]$InitTaskName   = 'PHLabInit8',
    [string]$WinScpSession  = 'PHLabSite',
    [string]$PuttyValueName = 'PHLabPlink',
    [string]$FileZillaHost  = 'ftp.phlab.local',
    [string]$ResultsDir     = "$env:TEMP\ph_scenario8"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null

try {
# 1. Setup
& "$here\Setup-Lab.ps1" -RunnerUser $RunnerUser -RunnerPassword $RunnerPassword `
    -LabDir $LabDir -InitTaskName $InitTaskName -WinScpSession $WinScpSession `
    -PuttyValueName $PuttyValueName -FileZillaHost $FileZillaHost

# 2. Stage the exe
if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

$json = Join-Path $LabDir 'privhound.json'
$log  = Join-Path $LabDir 'privhound.log'
Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

# 3. Run SharpPrivHound as PHUser1 via a scheduled task
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -M CachedCreds -OutputPath privhound.json -NoCredTest > privhound.log 2>&1"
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
$verdict = [ordered]@{}

if (Test-Path $json) {
    $g        = Get-Content $json -Raw | ConvertFrom-Json
    $nodes    = @($g.graph.nodes)
    $edges    = @($g.graph.edges)
    $findings = @($g.findings)
    $xcreds   = @($g.extracted_credentials)

    $runnerNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHUser') -and ($_.properties.username -ieq $RunnerUser)
    } | Select-Object -First 1
    $verdict['Runner_NodePresent'] = [bool]$runnerNode

    function Get-CachedNode($src, $sessionVal) {
        $nodes | Where-Object {
            ($_.kinds -contains 'PHCachedCreds') -and
            ($_.properties.source -ieq $src) -and
            ( (-not $sessionVal) -or ($_.properties.session -ieq $sessionVal) )
        } | Select-Object -First 1
    }
    function Test-HasCachedEdge($node) {
        if (-not $node) { return $false }
        [bool]($edges | Where-Object {
            $_.kind -eq 'PHHasCachedCreds' -and $_.end.value -eq $node.id -and
            $_.properties.mitre -eq 'T1552.001'
        })
    }

    # ── WinSCP (MEDIUM) ──
    $winscpNode = Get-CachedNode 'WinSCP' $WinScpSession
    $verdict['WinSCP_NodePresent'] = [bool]$winscpNode
    $verdict['WinSCP_Edge']        = Test-HasCachedEdge $winscpNode
    $verdict['WinSCP_Finding']     = [bool]($findings | Where-Object {
        $_.check -eq 'CachedCreds' -and $_.description -match [regex]::Escape($WinScpSession) })

    # ── PuTTY inline password (HIGH) ──
    $puttyNode = Get-CachedNode 'PuTTY' $PuttyValueName
    $verdict['PuTTY_NodePresent']  = [bool]$puttyNode
    $verdict['PuTTY_Edge']         = Test-HasCachedEdge $puttyNode
    $verdict['PuTTY_Finding']      = [bool]($findings | Where-Object {
        $_.check -eq 'CachedCreds' -and $_.severity -eq 'HIGH' -and $_.description -match [regex]::Escape($PuttyValueName) })
    $verdict['PuTTY_ExtractedCred'] = [bool]($xcreds | Where-Object {
        $_.source -ieq 'PuTTY' -and $_.username -eq 'phadmin' })

    # ── FileZilla (HIGH) ──
    $fzNode = Get-CachedNode 'FileZilla' $null
    $verdict['FileZilla_NodePresent'] = [bool]$fzNode
    $verdict['FileZilla_Finding']     = [bool]($findings | Where-Object {
        $_.check -eq 'CachedCreds' -and $_.severity -eq 'HIGH' -and $_.description -match 'FileZilla' })

    $verdict['TotalCachedCredsNodes'] = @($nodes | Where-Object { $_.kinds -contains 'PHCachedCreds' }).Count
    $verdict['TotalHasCachedEdges']   = @($edges | Where-Object { $_.kind -eq 'PHHasCachedCreds' }).Count
    $verdict['TotalCachedFindings']   = @($findings | Where-Object { $_.check -eq 'CachedCreds' }).Count
} else {
    $verdict['Runner_NodePresent']    = $false
    $verdict['WinSCP_NodePresent']    = $false
    $verdict['WinSCP_Edge']           = $false
    $verdict['WinSCP_Finding']        = $false
    $verdict['PuTTY_NodePresent']     = $false
    $verdict['PuTTY_Edge']            = $false
    $verdict['PuTTY_Finding']         = $false
    $verdict['PuTTY_ExtractedCred']   = $false
    $verdict['FileZilla_NodePresent'] = $false
    $verdict['FileZilla_Finding']     = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as ${RunnerUser}?" -ForegroundColor Red
}

$verdict['Pass'] = (
    $verdict['Runner_NodePresent'] -and
    $verdict['WinSCP_NodePresent'] -and
    $verdict['WinSCP_Edge'] -and
    $verdict['WinSCP_Finding'] -and
    $verdict['PuTTY_NodePresent'] -and
    $verdict['PuTTY_Edge'] -and
    $verdict['PuTTY_Finding'] -and
    $verdict['PuTTY_ExtractedCred'] -and
    $verdict['FileZilla_NodePresent'] -and
    $verdict['FileZilla_Finding']
)

$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 8 VERDICT (cached credential harvesting) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-28} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (cached cred findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'cached credential|WinSCP|FileZilla|PuTTY|WiFi|CachedCreds|Nodes:' -CaseSensitive:$false |
        ForEach-Object { '  ' + $_.Line.Trim() }
}
}
finally {
    # 7. Teardown runs unless -SkipTeardown
    if ($SkipTeardown) {
        Write-Host "[teardown] skipped (-SkipTeardown) - lab left standing." -ForegroundColor Yellow
    } else {
        & "$here\Set-TearDownLab.ps1" -RunnerUser $RunnerUser -LabDir $LabDir -RunTaskName $RunTaskName -InitTaskName $InitTaskName
    }
}

Write-Host "`nArtifacts in $ResultsDir" -ForegroundColor Green
