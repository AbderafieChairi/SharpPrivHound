<#
.SYNOPSIS
    Scenario 3 - Interesting files collectors. End-to-end driver.

.DESCRIPTION
    1. Sets up the lab: GPP XML, unattend.xml, SAM backup, recycle bin file.
    2. Stages SharpPriv.exe into the lab dir.
    3. Runs SharpPrivHound AS PHUser1 via a scheduled task.
    4. Collects the JSON graph + console log into $ResultsDir.
    5. Verifies:
       - GPPCollector: PHGPPPassword node + PHCanReadGPPPassword edge + ExtractedCreds
       - UnattendedCollector: PHUnattendedFile node + PHCanReadUnattended edge
       - InterestingFilesCollector: PHRegistryHiveBackup node + PHCanReadHiveBackup edge
       - (Optional) RecycleBin: PHRecycledFile node + PHCanRecover edge
    6. Tears the lab back down.

    Must be run elevated.
#>
[CmdletBinding()]
param(
    [switch]$SkipTeardown,
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab3',
    [string]$RunTaskName    = 'PHLabRun3',
    [string]$ResultsDir     = "$env:TEMP\ph_scenario3"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null

try {
# 1. Setup
& "$here\Setup-Lab.ps1" -RunnerUser $RunnerUser -RunnerPassword $RunnerPassword -LabDir $LabDir

# 2. Stage the exe
if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

$json = Join-Path $LabDir 'privhound.json'
$log  = Join-Path $LabDir 'privhound.log'
Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

# 3. Run SharpPrivHound as PHUser1 via a scheduled task
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -M GPPPasswords,UnattendedInstall,InterestingFiles -OutputPath privhound.json -NoCredTest > privhound.log 2>&1"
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

    # ── GPP ──
    $gppNode = $nodes | Where-Object { $_.kinds -contains 'PHGPPPassword' } | Select-Object -First 1
    $verdict['GPP_NodePresent'] = [bool]$gppNode
    if ($gppNode) {
        $verdict['GPP_HasUsername'] = [bool]$gppNode.properties.username
        $verdict['GPP_ReadEdge']   = [bool]($edges | Where-Object {
            $_.kind -eq 'PHCanReadGPPPassword' -and $_.end.value -eq $gppNode.id })
    } else {
        $verdict['GPP_HasUsername'] = $false
        $verdict['GPP_ReadEdge']   = $false
    }
    $verdict['GPP_ExtractedCred'] = [bool]($g.extracted_credentials | Where-Object { $_.source -eq 'GPP' })

    # ── GPP multi-entry: >=2 distinct PHGPPPassword nodes OR >=2 distinct GPP usernames ──
    $gppNodes = @($nodes | Where-Object { $_.kinds -contains 'PHGPPPassword' })
    $gppCreds = @($g.extracted_credentials | Where-Object { $_.source -eq 'GPP' })
    $gppUserNames = @($gppCreds | ForEach-Object { $_.username } | Where-Object { $_ } | Sort-Object -Unique)
    $verdict['GPP_MultiEntry'] = (($gppNodes.Count -ge 2) -or ($gppUserNames.Count -ge 2))

    # ── Unattended ──
    $unattendNode = $nodes | Where-Object { $_.kinds -contains 'PHUnattendedFile' } | Select-Object -First 1
    $verdict['Unattend_NodePresent'] = [bool]$unattendNode
    if ($unattendNode) {
        $verdict['Unattend_HasPasswords'] = [bool]$unattendNode.properties.has_passwords
        $verdict['Unattend_ReadEdge']     = [bool]($edges | Where-Object {
            $_.kind -eq 'PHCanReadUnattended' -and $_.end.value -eq $unattendNode.id })
        $verdict['Unattend_CredEdge']     = [bool]($edges | Where-Object {
            $_.kind -eq 'PHContainsCredentials' -and $_.start.value -eq $unattendNode.id })
    } else {
        $verdict['Unattend_HasPasswords'] = $false
        $verdict['Unattend_ReadEdge']     = $false
        $verdict['Unattend_CredEdge']     = $false
    }
    $verdict['Unattend_ExtractedCred'] = [bool]($g.extracted_credentials | Where-Object { $_.source -eq 'Unattended' })

    # ── Unattended INI (.inf) AdminPassword: extracted cred or node sourced from a .inf file ──
    $infCred = $g.extracted_credentials | Where-Object {
        $_.source -eq 'Unattended' -and (
            ($_.file -and $_.file -match '\.inf$') -or
            ($_.password_xml -and $_.password_xml -match 'AdminPassword')
        )
    }
    $infNode = $nodes | Where-Object {
        $_.kinds -contains 'PHUnattendedFile' -and $_.properties.file_path -and
        $_.properties.file_path -match '\.inf$' -and $_.properties.has_passwords }
    $verdict['Unattend_InfPassword'] = ([bool]$infCred -or [bool]$infNode)

    # ── Hive backup ──
    $hiveNode = $nodes | Where-Object { $_.kinds -contains 'PHRegistryHiveBackup' } | Select-Object -First 1
    $verdict['HiveBackup_NodePresent'] = [bool]$hiveNode
    if ($hiveNode) {
        $verdict['HiveBackup_ReadEdge'] = [bool]($edges | Where-Object {
            $_.kind -eq 'PHCanReadHiveBackup' -and $_.end.value -eq $hiveNode.id })
        $verdict['HiveBackup_CredEdge'] = [bool]($edges | Where-Object {
            $_.kind -eq 'PHContainsCredentials' -and $_.start.value -eq $hiveNode.id })
    } else {
        $verdict['HiveBackup_ReadEdge'] = $false
        $verdict['HiveBackup_CredEdge'] = $false
    }

    # ── Recycle bin (optional — COM access may not work from batch logon) ──
    $recycleNode = $nodes | Where-Object { $_.kinds -contains 'PHRecycledFile' } | Select-Object -First 1
    $verdict['RecycleBin_NodePresent'] = [bool]$recycleNode
    if ($recycleNode) {
        $verdict['RecycleBin_RecoverEdge'] = [bool]($edges | Where-Object {
            $_.kind -eq 'PHCanRecover' -and $_.end.value -eq $recycleNode.id })
    } else {
        $verdict['RecycleBin_RecoverEdge'] = $false
    }

    # ── Linux shells (informational, not required) ──
    $shellNode = $nodes | Where-Object { $_.kinds -contains 'PHLinuxShell' } | Select-Object -First 1
    $verdict['LinuxShell_NodePresent'] = [bool]$shellNode

} else {
    $verdict['GPP_NodePresent']        = $false
    $verdict['GPP_MultiEntry']         = $false
    $verdict['Unattend_InfPassword']   = $false
    $verdict['Unattend_NodePresent']   = $false
    $verdict['HiveBackup_NodePresent'] = $false
    $verdict['RecycleBin_NodePresent'] = $false
    $verdict['LinuxShell_NodePresent'] = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as $RunnerUser?" -ForegroundColor Red
}

# Core pass: GPP + Unattended + HiveBackup must all be detected.
# RecycleBin and LinuxShell are optional (environment-dependent).
$verdict['Pass'] = ($verdict['GPP_NodePresent']        -and
                    $verdict['GPP_ReadEdge']            -and
                    $verdict['GPP_ExtractedCred']       -and
                    $verdict['Unattend_NodePresent']    -and
                    $verdict['Unattend_HasPasswords']   -and
                    $verdict['Unattend_ReadEdge']       -and
                    $verdict['HiveBackup_NodePresent']  -and
                    $verdict['HiveBackup_ReadEdge']      -and
                    $verdict['GPP_MultiEntry']           -and
                    $verdict['Unattend_InfPassword'])

$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 3 VERDICT (interesting files) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-28} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (interesting files findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'GPP|unattend|hive|SAM|recycle|shell|Found \d|CRITICAL|credential' -CaseSensitive:$false |
        ForEach-Object { '  ' + $_.Line.Trim() }
}
}
finally {
#     # 7. Teardown always runs
#     & "$here\Set-TearDownLab.ps1" -RunnerUser $RunnerUser -LabDir $LabDir
}

Write-Host "`nArtifacts in $ResultsDir" -ForegroundColor Green
