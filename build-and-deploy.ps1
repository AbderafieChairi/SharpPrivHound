<#
.SYNOPSIS
    Build SharpPrivHound, deploy it to the Windows 10 VM over scp, run it, and
    pull the JSON graph back to the host.

.DESCRIPTION
    Runs on the HOST. Steps:
      1. dotnet build -c Release  ->  bin\Release\SharpPriv.exe
      2. scp the exe onto the VM at $VmExePath, overriding the previous build.
      3. Run SharpPriv.exe on the VM (or the scenario-1 harness with -RunAsScenario).
      4. scp the JSON result(s) back to the host ($ResultsDir).

    Remote access uses the `ssh`/`scp` host alias in ~/.ssh/config (key auth).
    Default alias: local_lab. No VMware shared folder is used.

.EXAMPLE
    .\build-and-deploy.ps1
    .\build-and-deploy.ps1 -RunAsScenario
    .\build-and-deploy.ps1 -SkipRemote   # build only
#>
[CmdletBinding()]
param(
    [string]$SshHost    = 'local_lab',
    [string]$VmExePath  = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$ResultsDir = "$PSScriptRoot\vm_results",
    [switch]$SkipRemote,
    [switch]$RunAsScenario,
    [ValidateSet(
        '1','2','3','4','5','6','7','8','9','10',
        '11','12','13','14','15','16','17','18','19','20',
        '21','22','23','24','25','26','27','28','29','30',
        '31','32','33','34','35','36','37','38','39','40'
    )][string]$Scenario = '1',
    [switch]$TearDown
)
$ErrorActionPreference = 'Stop'
$ScriptRoot = $PSScriptRoot
$Project    = Join-Path $ScriptRoot 'SharpPrivHound.csproj'
$OutputExe  = Join-Path $ScriptRoot 'bin\Release\SharpPriv.exe'

function Info($m) { Write-Host "==> $m" -ForegroundColor Cyan }

# Scenario paths (selected by -Scenario 1|2)
$vmScenDir  = "C:\ph_scenario$Scenario"
$vmScenFwd  = "C:/ph_scenario$Scenario"
$localScen  = Join-Path $ScriptRoot "tests\scenarios\scenario$Scenario"
$vmTempFwd  = "C:/Users/user/AppData/Local/Temp/ph_scenario$Scenario"

# -TearDown: clean up the selected scenario lab on the VM and exit (no build/deploy).
if ($TearDown) {
    Info "Tearing down scenario-$Scenario lab on the VM ($SshHost) ..."
    ssh $SshHost "if not exist $vmScenDir mkdir $vmScenDir"
    if ([int]$Scenario -le 4) {
        scp (Join-Path $localScen 'Set-TearDownLab.ps1') "${SshHost}:$vmScenFwd/"
        ssh $SshHost "powershell -NoProfile -ExecutionPolicy Bypass -File $vmScenDir\Set-TearDownLab.ps1"
    } else {
        $commonScen = Join-Path $ScriptRoot 'tests\scenarios\common'
        scp (Join-Path $commonScen 'Teardown-CoverageScenario.ps1') `
            "${SshHost}:$vmScenFwd/"
        ssh $SshHost "powershell -NoProfile -ExecutionPolicy Bypass -File $vmScenDir\Teardown-CoverageScenario.ps1 -ScenarioId $Scenario"
    }
    Info "Teardown complete."
    return
}

# 1. Build
Info "Building SharpPrivHound (Release)..."
dotnet build $Project -c Release -nologo
if ($LASTEXITCODE -ne 0) { throw "Build failed with exit code $LASTEXITCODE." }
if (-not (Test-Path $OutputExe)) { throw "Expected build output not found: $OutputExe" }
$kb = [math]::Round((Get-Item $OutputExe).Length / 1KB, 1)
Info "Built SharpPriv.exe ($kb KB)"

if ($SkipRemote) { Info "SkipRemote set - done."; return }

# 2. Deploy onto the VM via scp (override previous build)
$vmExeFwd = $VmExePath -replace '\\', '/'
Info "Deploying to VM ($SshHost):$VmExePath via scp ..."
scp $OutputExe "${SshHost}:$vmExeFwd"
if ($LASTEXITCODE -ne 0) { throw "scp push failed." }

if (-not (Test-Path $ResultsDir)) { New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null }

if ($RunAsScenario) {
    # 3a. Run the selected scenario harness on the VM (setup -> run as PHUser1 -> teardown)
    Info "Running scenario-$Scenario harness on the VM ..."
    ssh $SshHost "if not exist $vmScenDir mkdir $vmScenDir"
    if ([int]$Scenario -le 4) {
        scp (Join-Path $localScen 'Setup-Lab.ps1') `
            (Join-Path $localScen 'Set-TearDownLab.ps1') `
            (Join-Path $localScen 'Run-Scenario.ps1') `
            "${SshHost}:$vmScenFwd/"
        ssh $SshHost "powershell -NoProfile -ExecutionPolicy Bypass -File $vmScenDir\Run-Scenario.ps1 -ExePath `"$VmExePath`""
    } else {
        $commonScen = Join-Path $ScriptRoot 'tests\scenarios\common'
        scp (Join-Path $commonScen 'Setup-CoverageScenario.ps1') `
            (Join-Path $commonScen 'Run-CoverageScenario.ps1') `
            (Join-Path $commonScen 'Teardown-CoverageScenario.ps1') `
            (Join-Path $ScriptRoot 'tests\scenarios\scenario-manifest.json') `
            "${SshHost}:$vmScenFwd/"
        ssh $SshHost "powershell -NoProfile -ExecutionPolicy Bypass -File $vmScenDir\Run-CoverageScenario.ps1 -ScenarioId $Scenario -ExePath `"$VmExePath`""
    }
    Info "Pulling scenario artifacts back to $ResultsDir ..."
    scp -r "${SshHost}:$vmTempFwd" $ResultsDir
}
else {
    # 3b. Plain scan: run as the current (admin) VM user and fetch the JSON
    $vmDir     = Split-Path -Parent $VmExePath
    $vmJson     = Join-Path $vmDir 'privhound_result.json'
    $vmJsonFwd  = $vmJson -replace '\\', '/'
    Info "Running SharpPriv.exe on the VM ..."
    ssh $SshHost "cmd /c cd /d `"$vmDir`" && `"$VmExePath`" -OutputPath `"$vmJson`""
    Info "Pulling JSON back to $ResultsDir ..."
    scp "${SshHost}:$vmJsonFwd" $ResultsDir
}

Info "Done. Results in $ResultsDir"
Get-ChildItem $ResultsDir | Select-Object Name, Length | Format-Table -AutoSize
