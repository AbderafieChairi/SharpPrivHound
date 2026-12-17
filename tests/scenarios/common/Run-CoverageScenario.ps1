[CmdletBinding()]
param(
    [ValidateRange(5,40)][int]$ScenarioId,
    [string]$ExePath = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir = 'C:\PHLabCoverage',
    [string]$TaskName = 'PHCoverageRun',
    [string]$ResultsDir = "$env:TEMP\ph_coverage_$ScenarioId",
    [string]$ManifestPath = "$PSScriptRoot\..\scenario-manifest.json"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item $ResultsDir -ItemType Directory -Force | Out-Null

try {
    & "$here\Setup-CoverageScenario.ps1" -ScenarioId $ScenarioId -RunnerUser $RunnerUser `
        -RunnerPassword $RunnerPassword -LabDir $LabDir -ManifestPath $ManifestPath

    if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
    Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
    icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

    $manifest = Get-Content $ManifestPath -Raw | ConvertFrom-Json
    $entry = $manifest | Where-Object { [int]$_.id -eq $ScenarioId } | Select-Object -First 1
    $json = Join-Path $LabDir 'privhound.json'
    $log = Join-Path $LabDir 'privhound.log'
    Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

    $modules = ($entry.module -split ',' | ForEach-Object { $_.Trim() }) -join ','
    $cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -M `"$modules`" -NoCredTest -OutputPath privhound.json > privhound.log 2>&1"
    $action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmdArgs
    Register-ScheduledTask -TaskName $TaskName -Action $action `
        -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName

    $deadline = (Get-Date).AddSeconds(180)
    while ((Get-Date) -lt $deadline) {
        if (Test-Path $json) { Start-Sleep -Seconds 2; break }
        $taskState = (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue).State
        if ($taskState -ne 'Running') { Start-Sleep -Seconds 2 }
        else { Start-Sleep -Seconds 2 }
    }
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

    Copy-Item $json $ResultsDir -Force -ErrorAction SilentlyContinue
    Copy-Item $log $ResultsDir -Force -ErrorAction SilentlyContinue

    $verdict = [ordered]@{
        ScenarioId = $ScenarioId
        Name = [string]$entry.name
        Module = [string]$entry.module
        JSONProduced = $false
    }

    if (Test-Path $json) {
        $verdict.JSONProduced = $true
        $graph = Get-Content $json -Raw | ConvertFrom-Json
        $nodes = @($graph.graph.nodes)
        $edges = @($graph.graph.edges)
        $findings = @($graph.findings)

        foreach ($check in @($entry.checks)) {
            $verdict[$check] = $false
        }

        foreach ($kind in @($entry.expectedKinds)) {
            $kindFound = [bool](@($nodes | Where-Object { $_.kinds -contains $kind }).Count)
            $verdict["Kind:$kind"] = $kindFound
        }
        foreach ($finding in @($entry.expectedFindings)) {
            $findingFound = [bool](@($findings | Where-Object { $_.check -eq $finding }).Count)
            $verdict["Finding:$finding"] = $findingFound
        }

        $matchedKind = [bool](@($verdict.GetEnumerator() |
            Where-Object { $_.Key.StartsWith('Kind:') -and $_.Value -eq $true }).Count)
        $matchedFinding = [bool](@($verdict.GetEnumerator() |
            Where-Object { $_.Key.StartsWith('Finding:') -and $_.Value -eq $true }).Count)
        foreach ($check in @($entry.checks)) {
            $verdict[$check] = ($matchedKind -or $matchedFinding)
        }

        $verdict['Pass'] = -not (@($verdict.GetEnumerator() | Where-Object {
            $_.Key -ne 'ScenarioId' -and $_.Key -ne 'Name' -and
            $_.Key -ne 'Module' -and $_.Key -ne 'Pass' -and $_.Value -eq $false
        }).Count)
    } else {
        $verdict['Pass'] = $false
    }

    $verdict | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $ResultsDir 'verdict.json')
    $verdict.GetEnumerator() | ForEach-Object {
        Write-Host ("  {0,-38} = {1}" -f $_.Key, $_.Value)
    }
} finally {
    & "$here\Teardown-CoverageScenario.ps1" -ScenarioId $ScenarioId -RunnerUser $RunnerUser -LabDir $LabDir
}
