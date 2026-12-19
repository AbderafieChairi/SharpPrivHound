<#
.SYNOPSIS
    Scenario 6 - PEASS File Analysis (FileAnalysis collector). Builds the lab.

.DESCRIPTION
    Creates one low-privilege user (PHUser1) and seeds four test files under
    C:\ProgramData\PHLab6 (CommonApplicationData, always included in
    FileAnalysisCollector.GetRoots()):
      * Readable\.pgpass       - matches PEASS sensitive_files.yaml (PostgreSQL)
      * Readable\ph_secrets.env - matches PEASS regexes.yaml (AWS Client ID / Basic Auth)
      * Readable\ph_benign.txt - negative control (readable, no sensitive filename/secret)
      * Locked\ph_locked.env   - negative control (ACLs restricted to SYSTEM/Admins)

    Must be run elevated. Idempotent.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab6',
    [string]$ScanDir        = 'C:\ProgramData\PHLab6'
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

# 2. Seed readable and locked scan directories under ProgramData
if (Test-Path $ScanDir) { Remove-Item $ScanDir -Recurse -Force }
$readableDir = Join-Path $ScanDir 'Readable'
$lockedDir   = Join-Path $ScanDir 'Locked'
New-Item -ItemType Directory -Path $readableDir -Force | Out-Null
New-Item -ItemType Directory -Path $lockedDir   -Force | Out-Null

icacls $ScanDir /inheritance:r `
    /grant "*S-1-5-18:(OI)(CI)F" `
    /grant "*S-1-5-32-544:(OI)(CI)F" `
    /grant "*S-1-5-32-545:(OI)(CI)RX" `
    /grant "${RunnerUser}:(OI)(CI)RX" | Out-Null

icacls $readableDir /inheritance:r `
    /grant "*S-1-5-18:(OI)(CI)F" `
    /grant "*S-1-5-32-544:(OI)(CI)F" `
    /grant "*S-1-5-32-545:(OI)(CI)RX" `
    /grant "${RunnerUser}:(OI)(CI)RX" | Out-Null
Info "Readable scan dir: $readableDir ($RunnerUser has RX)"

# 3. Plant catalog-matched file (.pgpass), regex-matched file (.env), and benign control
$catalogFile = Join-Path $readableDir '.pgpass'
$regexFile   = Join-Path $readableDir 'ph_secrets.env'
$benignFile  = Join-Path $readableDir 'ph_benign.txt'

Set-Content -Path $catalogFile -Value "localhost:5432:phlabdb:phlabuser:phlabpass" -Encoding ASCII
Set-Content -Path $regexFile   -Value @(
    'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE'
    'API_URL=https://phuser:phsecret99@example.invalid/v1'
) -Encoding ASCII
Set-Content -Path $benignFile  -Value "SharpPrivHound Scenario 6 benign text file without secrets." -Encoding ASCII
Info "Planted readable files: $catalogFile, $regexFile, $benignFile"

# 4. Plant locked negative control BEFORE restricting ACLs
$lockedFile = Join-Path $lockedDir 'ph_locked.env'
Set-Content -Path $lockedFile -Value 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7LOCKED1' -Encoding ASCII

icacls $lockedDir /inheritance:r `
    /grant "*S-1-5-18:(OI)(CI)F" `
    /grant "*S-1-5-32-544:(OI)(CI)F" | Out-Null
Info "Locked scan dir: $lockedDir (SYSTEM/Administrators only; $RunnerUser denied)"

Write-Host "SETUP_OK runner=$RunnerUser($runnerSid) catalog=$catalogFile regex=$regexFile benign=$benignFile locked=$lockedFile" -ForegroundColor Green
