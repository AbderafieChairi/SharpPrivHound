#Requires -Version 5.1
<#
.SYNOPSIS
    Build SharpPrivHound, deploy it to the LAB desktop over PowerShell Remoting,
    run it, and pull the JSON graph back to the host.

.DESCRIPTION
    Runs on the HOST. Steps:
      1. dotnet build -c Release  ->  bin\Release\SharpPriv.exe
      2. Upload the exe to the LAB at $RemoteExePath via Copy-Item -ToSession,
         overriding the previous build, then verify the SHA-256 matches the host.
      3. Run SharpPriv.exe on the LAB via Invoke-Command (or the scenario harness
         with -RunAsScenario).
      4. Copy the JSON result(s) back to the host ($ResultsDir) with
         Copy-Item -FromSession.

    Remote access uses PowerShell Remoting (WinRM), modelled on
    uploadSharpPrivToLab.ps1: a PSCredential is built from the lab account (or an
    explicit -Credential), a single PSSession is opened to $LabAddress with
    -Authentication Negotiate and reused for every upload / command / download,
    then removed in a finally.

    NOTE: the LAB must have PS Remoting enabled (Enable-PSRemoting) and, for an
    IP / non-domain target, the host's TrustedHosts must list it, e.g.:
        Set-Item WSMan:\localhost\Client\TrustedHosts -Value '192.168.36.142' -Concatenate

.EXAMPLE
    .\build-and-deploy.ps1
    .\build-and-deploy.ps1 -RunAsScenario
    .\build-and-deploy.ps1 -RunAsScenario -SkipTeardown   # leave the lab standing
    .\build-and-deploy.ps1 -SkipRemote   # build only
    .\build-and-deploy.ps1 -SaveJson C:\scans\host1.json   # save the scan JSON locally
#>
[CmdletBinding()]
param(
    [string]$LabAddress           = '192.168.36.142',
    [string]$LabCredentialUser    = 'desktop-6h5k57j\user',
    [string]$LabCredentialPassword = 'user',
    [pscredential]$Credential,
    [string]$RemoteExePath = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$ResultsDir    = "$PSScriptRoot\vm_results",
    [string]$SaveJson,
    [switch]$SkipRemote,
    [switch]$RunAsScenario,
    [ValidateSet(
        '1','2','3','4','5','6','7','8','9','10',
        '11','12','13','14','15','16','17','18','19','20',
        '21','22','23','24','25','26','27','28','29','30',
        '31','32','33','34','35','36','37','38','39','40'
    )][string]$Scenario = '1',
    [switch]$TearDown,
    [switch]$SkipTeardown
)
$ErrorActionPreference = 'Stop'
$ScriptRoot = $PSScriptRoot
$Project    = Join-Path $ScriptRoot 'SharpPrivHound.csproj'
$OutputExe  = Join-Path $ScriptRoot 'bin\Release\SharpPriv.exe'

function Info($m) { Write-Host "==> $m" -ForegroundColor Cyan }

# Scenario paths (selected by -Scenario). With remoting, destinations are plain
# Windows paths on the LAB — no forward-slash conversion needed.
$vmScenDir  = "C:\ph_scenario$Scenario"
$localScen  = Join-Path $ScriptRoot "tests\scenarios\scenario$Scenario"
$vmTempDir  = "C:\Users\user\AppData\Local\Temp\ph_scenario$Scenario"

# Build the lab credential the same way uploadSharpPrivToLab.ps1 does (explicit
# -Credential wins), then open one reusable remoting session with Negotiate auth.
function Get-LabCredential {
    if ($Credential) { return $Credential }
    $securePassword = ConvertTo-SecureString $LabCredentialPassword -AsPlainText -Force
    return [pscredential]::new($LabCredentialUser, $securePassword)
}

function New-VmSession {
    Info "Opening PSSession to $LabAddress ..."
    New-PSSession -ComputerName $LabAddress -Credential (Get-LabCredential) -Authentication Negotiate
}

# -TearDown: clean up the selected scenario lab on the LAB and exit (no build/deploy).
if ($TearDown) {
    $session = New-VmSession
    try {
        Info "Tearing down scenario-$Scenario lab on the LAB ($LabAddress) ..."
        Invoke-Command -Session $session -ScriptBlock {
            if (-not (Test-Path $using:vmScenDir)) { New-Item -ItemType Directory -Path $using:vmScenDir -Force | Out-Null }
        }
        if ([int]$Scenario -le 8) {
            Copy-Item -Path (Join-Path $localScen 'Set-TearDownLab.ps1') -Destination $vmScenDir -ToSession $session -Force
            Invoke-Command -Session $session -ScriptBlock {
                powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $using:vmScenDir 'Set-TearDownLab.ps1')
            }
        } else {
            $commonScen = Join-Path $ScriptRoot 'tests\scenarios\common'
            Copy-Item -Path (Join-Path $commonScen 'Teardown-CoverageScenario.ps1') -Destination $vmScenDir -ToSession $session -Force
            Invoke-Command -Session $session -ScriptBlock {
                powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $using:vmScenDir 'Teardown-CoverageScenario.ps1') -ScenarioId $using:Scenario
            }
        }
        Info "Teardown complete."
    }
    finally {
        if ($session) { Remove-PSSession -Session $session }
    }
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

if (-not (Test-Path $ResultsDir)) { New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null }

$session = New-VmSession
try {
    # 2. Deploy onto the LAB via Copy-Item -ToSession (override previous build)
    $vmExeDir = Split-Path -Parent $RemoteExePath
    Info "Deploying to LAB ($LabAddress):$RemoteExePath via Copy-Item -ToSession ..."
    Invoke-Command -Session $session -ScriptBlock {
        if (-not (Test-Path $using:vmExeDir)) { New-Item -ItemType Directory -Path $using:vmExeDir -Force | Out-Null }
    }
    Copy-Item -Path $OutputExe -Destination $RemoteExePath -ToSession $session -Force

    # Verify the uploaded exe matches the host build (same check as uploadSharpPrivToLab.ps1).
    $localHash  = (Get-FileHash -LiteralPath $OutputExe -Algorithm SHA256).Hash
    $remoteHash = Invoke-Command -Session $session -ScriptBlock {
        (Get-FileHash -LiteralPath $using:RemoteExePath -Algorithm SHA256).Hash
    }
    if ($remoteHash -ne $localHash) {
        throw "Uploaded executable hash ($remoteHash) does not match the host build ($localHash)."
    }
    Info "Verified SHA-256 on the LAB: $localHash"

    if ($RunAsScenario) {
        # 3a. Run the selected scenario harness on the LAB (setup -> run as PHUser1 -> teardown)
        Info "Running scenario-$Scenario harness on the LAB ..."
        Invoke-Command -Session $session -ScriptBlock {
            if (-not (Test-Path $using:vmScenDir)) { New-Item -ItemType Directory -Path $using:vmScenDir -Force | Out-Null }
        }
        if ([int]$Scenario -le 8) {
            Copy-Item -ToSession $session -Destination $vmScenDir -Force -Path @(
                (Join-Path $localScen 'Setup-Lab.ps1'),
                (Join-Path $localScen 'Set-TearDownLab.ps1'),
                (Join-Path $localScen 'Run-Scenario.ps1')
            )
            Invoke-Command -Session $session -ScriptBlock {
                $psArgs = @('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $using:vmScenDir 'Run-Scenario.ps1'),'-ExePath',$using:RemoteExePath)
                if ($using:SkipTeardown) { $psArgs += '-SkipTeardown' }
                powershell @psArgs
            }
        } else {
            $commonScen = Join-Path $ScriptRoot 'tests\scenarios\common'
            Copy-Item -ToSession $session -Destination $vmScenDir -Force -Path @(
                (Join-Path $commonScen 'Setup-CoverageScenario.ps1'),
                (Join-Path $commonScen 'Run-CoverageScenario.ps1'),
                (Join-Path $commonScen 'Teardown-CoverageScenario.ps1'),
                (Join-Path $ScriptRoot 'tests\scenarios\scenario-manifest.json')
            )
            Invoke-Command -Session $session -ScriptBlock {
                $psArgs = @('-NoProfile','-ExecutionPolicy','Bypass','-File',(Join-Path $using:vmScenDir 'Run-CoverageScenario.ps1'),'-ScenarioId',$using:Scenario,'-ExePath',$using:RemoteExePath)
                if ($using:SkipTeardown) { $psArgs += '-SkipTeardown' }
                powershell @psArgs
            }
        }
        Info "Pulling scenario artifacts back to $ResultsDir ..."
        Copy-Item -FromSession $session -Path $vmTempDir -Destination $ResultsDir -Recurse -Force

        # -SaveJson: also save the scenario's JSON graph to an explicit local path.
        if ($SaveJson) {
            $scenJson = Join-Path $ResultsDir (Join-Path "ph_scenario$Scenario" 'privhound.json')
            if (Test-Path $scenJson) {
                $saveParent = Split-Path -Parent $SaveJson
                if ($saveParent -and -not (Test-Path $saveParent)) {
                    New-Item -ItemType Directory -Path $saveParent -Force | Out-Null
                }
                Copy-Item -Path $scenJson -Destination $SaveJson -Force
                Info "Saved JSON to $SaveJson"
            } else {
                Write-Warning "SaveJson: scenario JSON not found at $scenJson"
            }
        }
    }
    else {
        # 3b. Plain scan: run as the current (admin) LAB user and fetch the JSON
        $vmJson = Join-Path $vmExeDir 'privhound_result.json'
        Info "Running SharpPriv.exe on the LAB ..."
        Invoke-Command -Session $session -ScriptBlock {
            Set-Location (Split-Path -Parent $using:RemoteExePath)
            & $using:RemoteExePath -OutputPath $using:vmJson
        }
        Info "Pulling JSON back to $ResultsDir ..."
        Copy-Item -FromSession $session -Path $vmJson -Destination $ResultsDir -Force

        # -SaveJson: also save the JSON to an explicit path on this (local) machine.
        if ($SaveJson) {
            $saveParent = Split-Path -Parent $SaveJson
            if ($saveParent -and -not (Test-Path $saveParent)) {
                New-Item -ItemType Directory -Path $saveParent -Force | Out-Null
            }
            Copy-Item -FromSession $session -Path $vmJson -Destination $SaveJson -Force
            Info "Saved JSON to $SaveJson"
        }
    }

    Info "Done. Results in $ResultsDir"
    Get-ChildItem $ResultsDir | Select-Object Name, Length | Format-Table -AutoSize
}
finally {
    # 4. Close the session when finished
    if ($session) { Remove-PSSession -Session $session }
}
