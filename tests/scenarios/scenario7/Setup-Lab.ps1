<#
.SYNOPSIS
    Scenario 7 - COM Object Hijacking (COMHijacking collector). Builds the lab.

.DESCRIPTION
    Creates one low-privilege user (PHUser1) and configures two COM CLSID test cases:
      * Positive control: {0f87369f-a4e5-4cfc-bd3e-73e6154572dd} (Scheduled Task Handler)
        Present in HKLM\...\InprocServer32 with NO HKCU override for PHUser1.
        COMHijackingCollector must flag this as hijackable (MITRE T1546.015).
      * Negative control: {4590F811-1D3A-11D0-891F-00AA004B2E24} (WBEM Locator)
        Seeded with an explicit HKCU\Software\Classes\CLSID\...\InprocServer32
        override inside PHUser1's registry hive so COMHijackingCollector must
        NOT flag it.

    Must be run elevated. Idempotent.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab7',
    [string]$InitTaskName   = 'PHLabInit7',
    [string]$PosClsid       = '{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}',
    [string]$NegClsid       = '{4590F811-1D3A-11D0-891F-00AA004B2E24}',
    [string]$PhantomClsid   = '{b7c8d9e0-1a2b-3c4d-5e6f-708192a3b4c5}',
    [string]$WritableClsid  = '{c8d9e0f1-2b3c-4d5e-6f70-8192a3b4c5d6}'
)
$ErrorActionPreference = 'Stop'
function Info($m) { Write-Host "[setup] $m" -ForegroundColor Cyan }

function New-LowPrivUser([string]$Name, [string]$Password) {
    $sec = ConvertTo-SecureString $Password -AsPlainText -Force
    if (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue) {
        Set-LocalUser -Name $Name -Password $sec
    } else {
        New-LocalUser -Name $Name -Password $sec -FullName "PrivHound Lab $Name" `
            -Description 'Low-priv scenario account' -PasswordNeverExpires | Out-Null
    }
    Remove-LocalGroupMember -Group 'Administrators' -Member $Name -ErrorAction SilentlyContinue
    Add-LocalGroupMember    -Group 'Users'          -Member $Name -ErrorAction SilentlyContinue
    return (Get-LocalUser -Name $Name).SID.Value
}

function Grant-SeBatchLogonRight([string]$Sid) {
    $cfg = Join-Path $env:TEMP 'ph_secpol.inf'
    $db  = Join-Path $env:TEMP 'ph_secpol.sdb'
    secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null
    $lines = Get-Content $cfg
    $line  = $lines | Where-Object { $_ -match '^SeBatchLogonRight' } | Select-Object -First 1
    if ($line) {
        if ($line -notmatch [regex]::Escape($Sid)) {
            $updated = $line.TrimEnd() + ",*$Sid"
            $lines   = $lines -replace [regex]::Escape($line), $updated
        } else { return }
    } else {
        $lines = $lines -replace '(\[Privilege Rights\])', ("`$1`r`nSeBatchLogonRight = *$Sid")
    }
    Set-Content -Path $cfg -Value $lines -Encoding Unicode
    secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null
    Remove-Item $cfg, $db -Force -ErrorAction SilentlyContinue
}

# 1. Lab staging dir & low-priv runner
if (-not (Test-Path $LabDir)) { New-Item -ItemType Directory -Path $LabDir -Force | Out-Null }
Info "Lab dir: $LabDir"

$runnerSid = New-LowPrivUser -Name $RunnerUser -Password $RunnerPassword
Info "Runner $RunnerUser SID: $runnerSid"
Grant-SeBatchLogonRight -Sid $runnerSid
Info "Granted SeBatchLogonRight to $RunnerUser"

icacls $LabDir /grant:r "${RunnerUser}:(OI)(CI)M" | Out-Null
icacls $LabDir /grant:r "*S-1-5-32-545:(OI)(CI)RX" | Out-Null

# 2. Ensure positive & negative control CLSIDs exist in HKLM (only seed if missing on this OS)
$hklmPosInproc = "HKLM:\SOFTWARE\Classes\CLSID\$PosClsid\InprocServer32"
$createdHklmPos = $false
if (-not (Test-Path $hklmPosInproc)) {
    New-Item -Path $hklmPosInproc -Force | Out-Null
    Set-ItemProperty -Path $hklmPosInproc -Name '(default)' -Value "$env:SystemRoot\System32\taskschd.dll" -Force
    $createdHklmPos = $true
    Info "Seeded missing HKLM positive-control CLSID: $PosClsid"
} else {
    Info "Verified existing HKLM positive-control CLSID: $PosClsid"
}

$hklmNegInproc = "HKLM:\SOFTWARE\Classes\CLSID\$NegClsid\InprocServer32"
$createdHklmNeg = $false
if (-not (Test-Path $hklmNegInproc)) {
    New-Item -Path $hklmNegInproc -Force | Out-Null
    Set-ItemProperty -Path $hklmNegInproc -Name '(default)' -Value "$env:SystemRoot\System32\wbem\wbemprox.dll" -Force
    $createdHklmNeg = $true
    Info "Seeded missing HKLM negative-control CLSID: $NegClsid"
} else {
    Info "Verified existing HKLM negative-control CLSID: $NegClsid"
}

# 3. Configure PHUser1 HKCU in PHUser1's own context (no direct NTUSER.DAT file locking)
$psCmd = @"
`$ErrorActionPreference = 'Stop'
Remove-Item 'HKCU:\Software\Classes\CLSID\$PosClsid' -Recurse -Force -ErrorAction SilentlyContinue
New-Item 'HKCU:\Software\Classes\CLSID\$NegClsid\InprocServer32' -Force | Out-Null
Set-ItemProperty 'HKCU:\Software\Classes\CLSID\$NegClsid\InprocServer32' -Name '(default)' -Value "`$env:SystemRoot\System32\wbem\wbemprox.dll" -Force
"@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($psCmd))
$initAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded"
Register-ScheduledTask -TaskName $InitTaskName -Action $initAction `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Info "Configuring HKCU CLSID state as $RunnerUser ..."
Start-ScheduledTask -TaskName $InitTaskName

$deadline = (Get-Date).AddSeconds(30)
do {
    Start-Sleep -Milliseconds 500
    $taskState = (Get-ScheduledTask -TaskName $InitTaskName -ErrorAction SilentlyContinue).State
} while ($taskState -eq 'Running' -and (Get-Date) -lt $deadline)

$initResult = (Get-ScheduledTaskInfo -TaskName $InitTaskName -ErrorAction SilentlyContinue).LastTaskResult
Unregister-ScheduledTask -TaskName $InitTaskName -Confirm:$false -ErrorAction SilentlyContinue
if ($initResult -ne 0) {
    throw ("$InitTaskName failed with LastTaskResult=0x{0:X}" -f $initResult)
}
Info "Seeded HKCU override for negative-control CLSID: $NegClsid (and ensured no HKCU override for $PosClsid)"

# 4. Vector B controls: HKLM CLSID server-module weaknesses (enumeration path).
#    Phantom: InprocServer32 -> a MISSING DLL in the PHUser1-writable lab dir
#    (plantable). Writable: InprocServer32 -> a RESIDENT DLL in the lab dir that
#    PHUser1 can overwrite. Both are detectable by a low-priv enumeration.
$phantomDll  = Join-Path $LabDir 'phantomcom.dll'
$writableDll = Join-Path $LabDir 'writablecom.dll'

Remove-Item -LiteralPath $phantomDll -Force -ErrorAction SilentlyContinue  # ensure MISSING
Copy-Item -LiteralPath (Join-Path ([Environment]::SystemDirectory) 'winhttp.dll') `
    -Destination $writableDll -Force                                        # RESIDENT + writable (inherits PHUser1 Modify)

$hklmPhantom = "HKLM:\SOFTWARE\Classes\CLSID\$PhantomClsid\InprocServer32"
New-Item -Path $hklmPhantom -Force | Out-Null
Set-ItemProperty -Path $hklmPhantom -Name '(default)' -Value $phantomDll -Force
Info "Seeded phantom COM server CLSID $PhantomClsid -> $phantomDll (missing = plantable)"

$hklmWritable = "HKLM:\SOFTWARE\Classes\CLSID\$WritableClsid\InprocServer32"
New-Item -Path $hklmWritable -Force | Out-Null
Set-ItemProperty -Path $hklmWritable -Name '(default)' -Value $writableDll -Force
Info "Seeded writable COM server CLSID $WritableClsid -> $writableDll (resident = overwritable)"

$state = [ordered]@{
    RunnerUser      = $RunnerUser
    RunnerSid       = $runnerSid
    PosClsid        = $PosClsid
    NegClsid        = $NegClsid
    PhantomClsid    = $PhantomClsid
    WritableClsid   = $WritableClsid
    CreatedHklmPos  = $createdHklmPos
    CreatedHklmNeg  = $createdHklmNeg
}
$state | ConvertTo-Json | Set-Content (Join-Path $LabDir 'lab_state.json') -Encoding UTF8

Write-Host "SETUP_OK runner=$RunnerUser($runnerSid) pos=$PosClsid neg=$NegClsid phantom=$PhantomClsid writable=$WritableClsid" -ForegroundColor Green
