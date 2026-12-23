<#
.SYNOPSIS
    Scenario 7 - COM Object Hijacking (COMHijacking collector). End-to-end driver.

.DESCRIPTION
    1. Sets up the lab: PHUser1 (runner), HKLM positive-control CLSID
       ({0f87369f-a4e5-4cfc-bd3e-73e6154572dd}, Scheduled Task Handler) without
       HKCU override, and HKCU-overridden negative-control CLSID
       ({4590F811-1D3A-11D0-891F-00AA004B2E24}, WBEM Locator).
    2. Stages SharpPriv.exe into the lab dir.
    3. Runs SharpPrivHound AS PHUser1 (-M COMHijacking) via a scheduled task.
    4. Collects the JSON graph + console log into $ResultsDir.
    5. Verifies:
       - PHCOMHijack node for {0f87369f-a4e5-4cfc-bd3e-73e6154572dd} with original_dll
       - PHCanHijackCOM edge (PHUser1 -> PHCOMHijack, MITRE T1546.015)
       - PHExecutesAs edge (PHCOMHijack -> LocalAdmin)
       - COMHijack finding for {0f87369f-a4e5-4cfc-bd3e-73e6154572dd}
       - Negative control: {4590F811-1D3A-11D0-891F-00AA004B2E24} is NOT flagged
    6. Tears the lab back down.

    Must be run elevated.
#>
[CmdletBinding()]
param(
    [switch]$SkipTeardown,
    [string]$ExePath        = 'C:\Users\user\Desktop\SharpPriv.exe',
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab7',
    [string]$RunTaskName    = 'PHLabRun7',
    [string]$InitTaskName   = 'PHLabInit7',
    [string]$PosClsid       = '{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}',
    [string]$NegClsid       = '{4590F811-1D3A-11D0-891F-00AA004B2E24}',
    [string]$PhantomClsid   = '{b7c8d9e0-1a2b-3c4d-5e6f-708192a3b4c5}',
    [string]$WritableClsid  = '{c8d9e0f1-2b3c-4d5e-6f70-8192a3b4c5d6}',
    [string]$ResultsDir     = "$env:TEMP\ph_scenario7"
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path

if (Test-Path $ResultsDir) { Remove-Item $ResultsDir -Recurse -Force }
New-Item -ItemType Directory -Path $ResultsDir -Force | Out-Null

try {
# 1. Setup
& "$here\Setup-Lab.ps1" -RunnerUser $RunnerUser -RunnerPassword $RunnerPassword `
    -LabDir $LabDir -InitTaskName $InitTaskName -PosClsid $PosClsid -NegClsid $NegClsid `
    -PhantomClsid $PhantomClsid -WritableClsid $WritableClsid

$posHklmPresent = Test-Path "HKLM:\SOFTWARE\Classes\CLSID\$PosClsid\InprocServer32"

# 2. Stage the exe
if (-not (Test-Path $ExePath)) { throw "SharpPriv.exe not found at $ExePath" }
Copy-Item $ExePath (Join-Path $LabDir 'SharpPriv.exe') -Force
icacls (Join-Path $LabDir 'SharpPriv.exe') /grant:r "*S-1-5-32-545:(RX)" | Out-Null

$json = Join-Path $LabDir 'privhound.json'
$log  = Join-Path $LabDir 'privhound.log'
Remove-Item $json, $log -Force -ErrorAction SilentlyContinue

# 3. Run SharpPrivHound as PHUser1 via a scheduled task
$cmdArgs = "/c cd /d `"$LabDir`" && SharpPriv.exe -M COMHijacking -OutputPath privhound.json -NoCredTest > privhound.log 2>&1"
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
    PosClsid_HklmPresent = $posHklmPresent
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

    $adminNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHPrivTarget') -and ($_.properties.account -ieq 'BUILTIN\Administrators')
    } | Select-Object -First 1
    $verdict['AdminTarget_NodePresent'] = [bool]$adminNode

    $posNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHCOMHijack') -and ($_.properties.clsid -ieq $PosClsid)
    } | Select-Object -First 1
    $verdict['PosClsid_NodePresent']    = [bool]$posNode
    $verdict['PosClsid_HasOriginalDll'] = if ($posNode) { [bool]$posNode.properties.original_dll } else { $false }

    if ($runnerNode -and $posNode) {
        $hijackEdge = $edges | Where-Object {
            $_.kind -eq 'PHCanHijackCOM' -and
            $_.start.value -eq $runnerNode.id -and
            $_.end.value -eq $posNode.id
        } | Select-Object -First 1
        $verdict['CanHijackCOM_Edge']       = [bool]$hijackEdge
        $verdict['CanHijackCOM_MitreValid'] = if ($hijackEdge) { $hijackEdge.properties.mitre -eq 'T1546.015' } else { $false }
    } else {
        $verdict['CanHijackCOM_Edge']       = $false
        $verdict['CanHijackCOM_MitreValid'] = $false
    }

    if ($posNode -and $adminNode) {
        $execEdge = $edges | Where-Object {
            $_.kind -eq 'PHExecutesAs' -and
            $_.start.value -eq $posNode.id -and
            $_.end.value -eq $adminNode.id
        } | Select-Object -First 1
        $verdict['ExecutesAs_Edge'] = [bool]$execEdge
    } else {
        $verdict['ExecutesAs_Edge'] = $false
    }

    $verdict['Finding_COMHijack'] = [bool]($findings | Where-Object {
        $_.check -eq 'COMHijack' -and $_.description -match [regex]::Escape($PosClsid)
    })

    # Negative control: NegClsid has an HKCU override so it must NOT be flagged
    $negNodes = @($nodes | Where-Object {
        ($_.kinds -contains 'PHCOMHijack') -and ($_.properties.clsid -ieq $NegClsid)
    })
    $negFindings = @($findings | Where-Object {
        $_.check -eq 'COMHijack' -and $_.description -match [regex]::Escape($NegClsid)
    })
    $verdict['NegClsid_NotFlagged'] = ($negNodes.Count -eq 0 -and $negFindings.Count -eq 0)

    # Vector B: phantom (missing, plantable) COM server module
    $phantomNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHCOMHijack') -and ($_.properties.clsid -ieq $PhantomClsid)
    } | Select-Object -First 1
    $verdict['Phantom_NodePresent'] = [bool]$phantomNode
    $verdict['Phantom_Method']      = if ($phantomNode) { "$($phantomNode.properties.method)" -eq 'phantom_server' } else { $false }
    $verdict['Phantom_Finding']     = [bool]($findings | Where-Object {
        $_.check -eq 'COMHijackPhantom' -and $_.description -match [regex]::Escape($PhantomClsid)
    })

    # Vector B: writable (resident, overwritable) COM server module
    $writableNode = $nodes | Where-Object {
        ($_.kinds -contains 'PHCOMHijack') -and ($_.properties.clsid -ieq $WritableClsid)
    } | Select-Object -First 1
    $verdict['Writable_NodePresent'] = [bool]$writableNode
    $verdict['Writable_Method']      = if ($writableNode) { "$($writableNode.properties.method)" -eq 'writable_server' } else { $false }
    $verdict['Writable_Finding']     = [bool]($findings | Where-Object {
        $_.check -eq 'COMHijackWritable' -and $_.description -match [regex]::Escape($WritableClsid)
    })

    $verdict['TotalCOMHijackNodes']    = @($nodes | Where-Object { $_.kinds -contains 'PHCOMHijack' }).Count
    $verdict['TotalCanHijackCOMEdges'] = @($edges | Where-Object { $_.kind -eq 'PHCanHijackCOM' }).Count
    $verdict['TotalExecutesAsEdges']   = @($edges | Where-Object { $_.kind -eq 'PHExecutesAs' }).Count
} else {
    $verdict['Runner_NodePresent']      = $false
    $verdict['AdminTarget_NodePresent'] = $false
    $verdict['PosClsid_NodePresent']    = $false
    $verdict['PosClsid_HasOriginalDll'] = $false
    $verdict['CanHijackCOM_Edge']       = $false
    $verdict['CanHijackCOM_MitreValid'] = $false
    $verdict['ExecutesAs_Edge']         = $false
    $verdict['Finding_COMHijack']       = $false
    $verdict['NegClsid_NotFlagged']     = $false
    Write-Host "[verify] ERROR: no JSON produced - did the task run as ${RunnerUser}?" -ForegroundColor Red
}

$verdict['Pass'] = (
    $verdict['PosClsid_HklmPresent'] -and
    $verdict['Runner_NodePresent'] -and
    $verdict['AdminTarget_NodePresent'] -and
    $verdict['PosClsid_NodePresent'] -and
    $verdict['PosClsid_HasOriginalDll'] -and
    $verdict['CanHijackCOM_Edge'] -and
    $verdict['CanHijackCOM_MitreValid'] -and
    $verdict['ExecutesAs_Edge'] -and
    $verdict['Finding_COMHijack'] -and
    $verdict['NegClsid_NotFlagged']
)

$verdict | ConvertTo-Json | Set-Content (Join-Path $ResultsDir 'verdict.json')

Write-Host "`n=== SCENARIO 7 VERDICT (COM object hijacking) ===" -ForegroundColor Magenta
$verdict.GetEnumerator() | ForEach-Object { "  {0,-28} = {1}" -f $_.Key, $_.Value }

Write-Host "`n=== LOG (COM hijacking findings) ===" -ForegroundColor Magenta
if (Test-Path $log) {
    Select-String -Path $log -Pattern 'COM object|hijackable|COMHijack|Nodes:' -CaseSensitive:$false |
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
