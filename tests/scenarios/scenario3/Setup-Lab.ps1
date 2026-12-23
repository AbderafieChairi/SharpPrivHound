<#
.SYNOPSIS
    Scenario 3 - Interesting files (GPP, unattended, hive backups, recycle bin).

.DESCRIPTION
    Plants artifacts that exercise the three InterestingFiles collectors:
      * GPP: a fake Groups.xml with a cpassword field in the GPO cache dir
      * Unattended: a fake unattend.xml with a <Password> element
      * HiveBackup: copies a small SAM-sized file into the RegBack dir
      * RecycleBin: drops a .kdbx file into the recycle bin (Shell.Application)

    Creates ONE low-priv user (PHUser1) who runs SharpPrivHound.
    Must be run elevated. Idempotent.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab3'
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

# 1. Lab directory
if (-not (Test-Path $LabDir)) { New-Item -ItemType Directory -Path $LabDir -Force | Out-Null }
Info "Lab dir: $LabDir"

# 2. Low-priv runner
$runnerSid = New-LowPrivUser -Name $RunnerUser -Password $RunnerPassword
Info "Runner $RunnerUser SID: $runnerSid"
Grant-SeBatchLogonRight -Sid $runnerSid
Info "Granted SeBatchLogonRight to $RunnerUser"
icacls $LabDir /grant:r "${RunnerUser}:(OI)(CI)M" | Out-Null

# ── GPP: fake cached GPO password ──────────────────────────────────
$gppDir = Join-Path $env:ALLUSERSPROFILE 'Microsoft\Group Policy\History\PHLabGPO\Machine\Preferences\Groups'
if (-not (Test-Path $gppDir)) { New-Item -ItemType Directory -Path $gppDir -Force | Out-Null }
$gppXml = Join-Path $gppDir 'Groups.xml'
# cpassword value = AES-256-CBC encrypted "P@ssw0rd123" with the MS-published GPP key
# (the well-known test cpassword from Microsoft's own documentation).
# TWO <User> entries (different userName each, each with its own cpassword) so the
# collector's multi-entry parsing (SelectNodes over /Groups/User) is exercised.
@'
<?xml version="1.0" encoding="utf-8"?>
<Groups clsid="{3125E937-EB16-4b4c-9934-544FC6D24D26}">
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="PHLabGPPUser" changed="2024-01-15 10:30:00" uid="{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}">
    <Properties action="U" newName="" fullName="" description="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="PHLabAdmin" />
  </User>
  <User clsid="{DF5F1855-51E5-4d24-8B1A-D9BDE98BA1D1}" name="PHLabGPPUser2" changed="2024-02-20 14:45:00" uid="{B2C3D4E5-F6A7-8901-BCDE-F23456789012}">
    <Properties action="U" newName="" fullName="" description="" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="PHLabSvc" />
  </User>
</Groups>
'@ | Set-Content $gppXml -Encoding UTF8
icacls $gppDir /grant:r "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
Info "GPP Groups.xml planted at $gppXml (2 users: PHLabAdmin, PHLabSvc)"

# ── Unattended (INI): sysprep.inf with an AdminPassword= line ──────
$sysprepDir = Join-Path $env:windir 'sysprep'
if (-not (Test-Path $sysprepDir)) { New-Item -ItemType Directory -Path $sysprepDir -Force | Out-Null }
$sysprepInf = Join-Path $sysprepDir 'sysprep.inf'
$createdSysprepInf = $false
if (-not (Test-Path $sysprepInf)) {
    @'
[GuiUnattended]
AdminPassword=PHLab-InfSecret123
OEMSkipRegional=1
TimeZone=4

[UserData]
FullName="PHLab User"
OrgName="PHLab"
ComputerName=PHLABHOST
'@ | Set-Content $sysprepInf -Encoding ASCII
    $createdSysprepInf = $true
    Info "sysprep.inf planted at $sysprepInf (INI AdminPassword=)"
} else {
    Info "sysprep.inf already exists at $sysprepInf (not overwritten)"
}
icacls $sysprepInf /grant:r "*S-1-5-32-545:(R)" | Out-Null

# ── Unattended: fake unattend.xml with password ───────────────────
$unattendDir = Join-Path $env:windir 'Panther'
if (-not (Test-Path $unattendDir)) { New-Item -ItemType Directory -Path $unattendDir -Force | Out-Null }
$unattendXml = Join-Path $unattendDir 'Unattend.xml'
# Only create if not already present (don't overwrite a real one)
$createdUnattend = $false
if (-not (Test-Path $unattendXml)) {
    @'
<?xml version="1.0" encoding="utf-8"?>
<unattend xmlns="urn:schemas-microsoft-com:unattend">
  <settings pass="oobeSystem">
    <component name="Microsoft-Windows-Shell-Setup">
      <UserAccounts>
        <AdministratorPassword>
          <Value>UABIAEwAYQBiAC0AUwBlAGMAcgBlAHQAMQAyADMA</Value>
          <PlainText>false</PlainText>
        </AdministratorPassword>
        <LocalAccounts>
          <LocalAccount>
            <Password>
              <Value>PHLab-Secret123</Value>
              <PlainText>true</PlainText>
            </Password>
            <Name>PHLabLocal</Name>
          </LocalAccount>
        </LocalAccounts>
      </UserAccounts>
    </component>
  </settings>
</unattend>
'@ | Set-Content $unattendXml -Encoding UTF8
    $createdUnattend = $true
    Info "Unattend.xml planted at $unattendXml"
} else {
    Info "Unattend.xml already exists at $unattendXml (not overwritten)"
}
icacls $unattendXml /grant:r "*S-1-5-32-545:(R)" | Out-Null

# ── Hive backup: plant a readable SAM backup ─────────────────────
$regBackDir = Join-Path $env:SystemRoot 'System32\config\RegBack'
if (-not (Test-Path $regBackDir)) { New-Item -ItemType Directory -Path $regBackDir -Force | Out-Null }
$samBackup = Join-Path $regBackDir 'SAM'
$createdSAM = $false
if (-not (Test-Path $samBackup)) {
    # Create a small dummy file (real SAM extraction is tested separately)
    [System.IO.File]::WriteAllBytes($samBackup, [byte[]](0x72, 0x65, 0x67, 0x66))  # "regf" magic
    $createdSAM = $true
    Info "SAM backup stub planted at $samBackup"
} else {
    Info "SAM backup already exists at $samBackup"
}
icacls $samBackup /grant:r "*S-1-5-32-545:(R)" | Out-Null

# ── Recycle bin: drop a sensitive-looking file ────────────────────
$sensitiveFile = Join-Path $LabDir 'credentials.kdbx'
[System.IO.File]::WriteAllText($sensitiveFile, 'PHLab dummy keepass file')
# Move to recycle bin via Shell.Application COM
try {
    $shell = New-Object -ComObject Shell.Application
    $item  = $shell.Namespace(0).ParseName($sensitiveFile)
    if ($item) {
        $item.InvokeVerb('delete')
        Start-Sleep -Milliseconds 500
        Info "Moved $sensitiveFile to recycle bin"
    } else {
        Info "WARNING: could not parse file for recycle bin move"
    }
    [System.Runtime.InteropServices.Marshal]::ReleaseComObject($shell) | Out-Null
} catch {
    Info "WARNING: recycle bin seeding failed: $_"
}

# Track what we created for teardown
$state = @{
    RunnerUser      = $RunnerUser
    RunnerSid       = $runnerSid
    GPPDir          = $gppDir
    GPPXml          = $gppXml
    UnattendXml     = $unattendXml
    CreatedUnattend = $createdUnattend
    SysprepInf          = $sysprepInf
    CreatedSysprepInf   = $createdSysprepInf
    SAMBackup       = $samBackup
    CreatedSAM      = $createdSAM
    LabDir          = $LabDir
}
$state | ConvertTo-Json | Set-Content (Join-Path $LabDir 'lab_state.json') -Encoding UTF8

Write-Host "SETUP_OK runner=$RunnerUser($runnerSid)" -ForegroundColor Green
