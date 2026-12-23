<#
.SYNOPSIS
    Scenario 6 - PEASS File Analysis (FileAnalysis collector). End-to-end driver.

.DESCRIPTION
    1. Sets up the lab: PHUser1 (runner), Readable\.pgpass (catalog match),
       Readable\ph_secrets.env (regex match), Readable\ph_benign.txt (negative
       control), and Locked\ph_locked.env (ACL-restricted negative control).
    2. Stages SharpPriv.exe into the lab dir.
    3. Runs SharpPrivHound AS PHUser1 (-M FileAnalysis) via a scheduled task.
    4. Collects the JSON graph + console log into $ResultsDir.
    5. Verifies:
       - PHSensitiveFile node + PHCanReadSensitiveFile edge + FileAnalysisCatalog
         finding for Readable\.pgpass
       - PHSensitiveFile node + PHContainsSecret edge + FileAnalysisRegex
         finding for Readable\ph_secrets.env
       - Negative controls: ph_benign.txt and Locked\ph_locked.env are NOT flagged
    6. Tears the lab back down.

    Must be run elevated.
#>
[CmdletBinding()]
param(
    [switch]$SkipTeardown,
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab6',
    [string]$ScanDir        = 'C:\ProgramData\PHLab6',
    [string]$RunTaskName    = 'PHLabRun6',
    [string]$ResultsDir     = "$env:TEMP\ph_scenario6"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null

try {
# 1. Setup
& "$here\Setup-Lab.ps1" -RunnerUser $RunnerUser -RunnerPassword $RunnerPassword `
    -LabDir $LabDir -ScanDir $ScanDir

$catalogFile = Join-Path $ScanDir 'Readable\.pgpass'
$regexFile   = Join-Path $ScanDir 'Readable\ph_secrets.env'
$benignFile  = Join-Path $ScanDir 'Readable\ph_benign.txt'
$lockedFile  = Join-Path $ScanDir 'Locked\ph_locked.env'

# 2. Stage the exe
if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

$json = Join-Path $LabDir 'privhound.json'
$log  = Join-Path $LabDir 'privhound.log'
Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

# 3. Run SharpPrivHound as PHUser1 via a scheduled task
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -M FileAnalysis -OutputPath privhound.json -NoCredTest > privhound.log 2>&1"
$action  = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmdArgs
Register-ScheduledTask -TaskName $RunTaskName -Action $action `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Write-Host "[run] launching SharpPrivHound as $RunnerUser ..." -ForegroundColor Cyan
Start-ScheduledTask -TaskName $RunTaskName

# 4. Wait for completion
$deadline = (Get-Date).AddSeconds(180)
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
    CatalogFile_Seeded = (Test-Path $catalogFile)
    RegexFile_Seeded   = (Test-Path $regexFile)
    BenignFile_Seeded  = (Test-Path $benignFile)
    LockedFile_Seeded  = (Test-Path $lockedFile)
}

if (Test-Path $json) {
    $g        = Get-Content $json -Raw | ConvertFrom-Json
    $nodes    = @($g.graph.nodes)
    $edges    = @($g.graph.edges)
    $findings = @($g.findings)

    $runnerNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHUser') -and ($_.properties.username -ieq $RunnerUser)
    } | Select-Object -First 1
    $verdict['Runner_NodePresent'] = [bool]$runnerNode

    # Catalog match (.pgpass)
    $catalogNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHSensitiveFile') -and
        ($_.properties.file_path -ieq $catalogFile)
    } | Select-Object -First 1
    $verdict['CatalogFile_NodePresent'] = [bool]$catalogNode
    $verdict['CatalogFile_HasCategory'] = if ($catalogNode) {
        [bool]$catalogNode.properties.catalog_category
    } else { $false }

    if ($runnerNode -and $catalogNode) {
        $readEdge = $edges | Where-Object {
            $_.kind -eq 'PHCanReadSensitiveFile' -and
            $_.start.value -eq $runnerNode.id -and
            $_.end.value -eq $catalogNode.id
        } | Select-Object -First 1
        $verdict['CatalogFile_ReadEdge'] = [bool]$readEdge
    } else {
        $verdict['CatalogFile_ReadEdge'] = $false
    }

    $verdict['CatalogFile_Finding'] = [bool]($findings | Where-Object {
        $_.check -eq 'FileAnalysisCatalog' -and $_.description -match [regex]::Escape($catalogFile)
    })

    # Regex match (ph_secrets.env)
    $regexNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHSensitiveFile') -and
        ($_.properties.file_path -ieq $regexFile)
    } | Select-Object -First 1
    $verdict['RegexFile_NodePresent'] = [bool]$regexNode

    if ($runnerNode -and $regexNode) {
        $secretEdge = $edges | Where-Object {
            $_.kind -eq 'PHContainsSecret' -and
            $_.start.value -eq $runnerNode.id -and
            $_.end.value -eq $regexNode.id -and
            [bool]$_.properties.secret_category
        } | Select-Object -First 1
        $verdict['RegexFile_SecretEdge'] = [bool]$secretEdge
    } else {
        $verdict['RegexFile_SecretEdge'] = $false
    }

    $verdict['RegexFile_Finding'] = [bool]($findings | Where-Object {
        $_.check -eq 'FileAnalysisRegex' -and $_.description -match [regex]::Escape($regexFile)
    })

    # Negative controls
    $benignNodes = @($nodes | Where-Object {
        ($_.kinds -contains 'PHSensitiveFile') -and
        ($_.properties.file_path -ieq $benignFile)
    })
    $benignFindings = @($findings | Where-Object {
        $_.description -match [regex]::Escape($benignFile)
    })
    $verdict['BenignFile_NotFlagged'] = ($benignNodes.Count -eq 0 -and $benignFindings.Count -eq 0)

    $lockedNodes = @($nodes | Where-Object {
        ($_.kinds -contains 'PHSensitiveFile') -and
        ($_.properties.file_path -ieq $lockedFile)
    })
    $lockedFindings = @($findings | Where-Object {
        $_.description -match [regex]::Escape($lockedFile)
    })
    $verdict['LockedFile_NotFlagged'] = ($lockedNodes.Count -eq 0 -and $lockedFindings.Count -eq 0)

    $verdict['TotalSensitiveFileNodes']  = @($nodes | Where-Object { $_.kinds -contains 'PHSensitiveFile' }).Count
    $verdict['TotalReadSensitiveEdges']  = @($edges | Where-Object { $_.kind -eq 'PHCanReadSensitiveFile' }).Count
    $verdict['TotalContainsSecretEdges'] = @($edges | Where-Object { $_.kind -eq 'PHContainsSecret' }).Count
} else {
    $verdict['Runner_NodePresent']      = $false
    $verdict['CatalogFile_NodePresent'] = $false
    $verdict['CatalogFile_HasCategory'] = $false
    $verdict['CatalogFile_ReadEdge']    = $false
    $verdict['CatalogFile_Finding']     = $false
    $verdict['RegexFile_NodePresent']   = $false
    $verdict['RegexFile_SecretEdge']    = $false
    $verdict['RegexFile_Finding']       = $false
    $verdict['BenignFile_NotFlagged']   = $false
    $verdict['LockedFile_NotFlagged']   = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as ${RunnerUser}?" -ForegroundColor Red
}

$verdict['Pass'] = (
    $verdict['CatalogFile_Seeded'] -and
    $verdict['RegexFile_Seeded'] -and
    $verdict['BenignFile_Seeded'] -and
    $verdict['LockedFile_Seeded'] -and
    $verdict['Runner_NodePresent'] -and
    $verdict['CatalogFile_NodePresent'] -and
    $verdict['CatalogFile_HasCategory'] -and
    $verdict['CatalogFile_ReadEdge'] -and
    $verdict['CatalogFile_Finding'] -and
    $verdict['RegexFile_NodePresent'] -and
    $verdict['RegexFile_SecretEdge'] -and
    $verdict['RegexFile_Finding'] -and
    $verdict['BenignFile_NotFlagged'] -and
    $verdict['LockedFile_NotFlagged']
)

$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 6 VERDICT (file analysis) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-28} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (file analysis findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'File analysis|Sensitive file|Secret pattern|pgpass|ph_secrets|ph_benign|ph_locked|Nodes:' -CaseSensitive:$false |
        ForEach-Object { '  ' + $_.Line.Trim() }
}
}
finally {
    # 7. Teardown runs unless -SkipTeardown
    if ($SkipTeardown) {
        Write-Host "[teardown] skipped (-SkipTeardown) - lab left standing." -ForegroundColor Yellow
    } else {
        & "$here\Set-TearDownLab.ps1" -RunnerUser $RunnerUser -LabDir $LabDir -ScanDir $ScanDir -RunTaskName $RunTaskName
    }
}

Write-Host "`nArtifacts in $ResultsDir" -ForegroundColor Green
