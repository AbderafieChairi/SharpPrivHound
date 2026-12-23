<#
.SYNOPSIS
    Scenario 8 - Cached credential harvesting (CachedCreds collector). Builds the lab.

.DESCRIPTION
    Creates one low-privilege user (PHUser1) and seeds three cached-credential
    artifacts entirely inside PHUser1's OWN per-user context (HKCU + %APPDATA%),
    so the lab is non-destructive and makes no system/HKLM changes:

      * WinSCP saved session  (MEDIUM)
          HKCU\Software\Martin Prikryl\WinSCP 2\Sessions\PHLabSite
          with HostName / UserName / Password values.
      * PuTTY inline password  (HIGH)
          A VALUE on HKCU\Software\SimonTatham\PuTTY\Sessions whose string carries
          a plink-style "-pw <password> user@host" command line.
      * FileZilla recentservers.xml  (HIGH)
          %APPDATA%\FileZilla\recentservers.xml containing a <Pass> element.

    The CachedCreds collector reads all of these from Registry.CurrentUser /
    Environment.SpecialFolder.ApplicationData, i.e. the running user's hive and
    roaming profile. Seeding and scanning therefore both happen as PHUser1.

    Teardown removes PHUser1 and its profile, which wipes every seeded artifact.

    Must be run elevated. Idempotent.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab8',
    [string]$InitTaskName   = 'PHLabInit8',
    [string]$WinScpSession  = 'PHLabSite',
    [string]$PuttyValueName = 'PHLabPlink',
    [string]$FileZillaHost  = 'ftp.phlab.local'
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

# 2. Seed cached-cred artifacts inside PHUser1's own HKCU + %APPDATA%.
#    Runs as PHUser1 via a scheduled task so HKCU/APPDATA resolve to that profile.
$fzBase64Pass = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('PHLab-FTP-Pass!'))
$psCmd = @"
`$ErrorActionPreference = 'Stop'

# --- WinSCP saved session (HKCU) ---
`$winscp = 'HKCU:\Software\Martin Prikryl\WinSCP 2\Sessions\$WinScpSession'
New-Item `$winscp -Force | Out-Null
Set-ItemProperty `$winscp -Name 'HostName' -Value 'files.phlab.local' -Force
Set-ItemProperty `$winscp -Name 'UserName' -Value 'phsvc' -Force
Set-ItemProperty `$winscp -Name 'Password' -Value 'A35C3D8E1F0A4B6C9D2E' -Force

# --- PuTTY inline password as a VALUE on the Sessions key (plink-style) ---
`$putty = 'HKCU:\Software\SimonTatham\PuTTY\Sessions'
New-Item `$putty -Force | Out-Null
Set-ItemProperty `$putty -Name '$PuttyValueName' -Value 'plink -ssh -pw S3cr3tPlink1 phadmin@10.10.0.5' -Force

# --- FileZilla recentservers.xml (%APPDATA%) ---
`$fzDir = Join-Path `$env:APPDATA 'FileZilla'
New-Item -ItemType Directory -Path `$fzDir -Force | Out-Null
`$fzXml = @'
<?xml version="1.0" encoding="UTF-8"?>
<FileZilla3>
 <RecentServers>
  <Server>
   <Host>$FileZillaHost</Host>
   <Port>21</Port>
   <User>phftp</User>
   <Pass encoding="base64">$fzBase64Pass</Pass>
  </Server>
 </RecentServers>
</FileZilla3>
'@
Set-Content -Path (Join-Path `$fzDir 'recentservers.xml') -Value `$fzXml -Encoding UTF8
"@
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($psCmd))
$initAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded"
Register-ScheduledTask -TaskName $InitTaskName -Action $initAction `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Info "Seeding cached creds as $RunnerUser ..."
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
Info "Seeded WinSCP ($WinScpSession), PuTTY ($PuttyValueName), FileZilla ($FileZillaHost) under $RunnerUser"

$state = [ordered]@{
    RunnerUser     = $RunnerUser
    RunnerSid      = $runnerSid
    WinScpSession  = $WinScpSession
    PuttyValueName = $PuttyValueName
    FileZillaHost  = $FileZillaHost
}
$state | ConvertTo-Json | Set-Content (Join-Path $LabDir 'lab_state.json') -Encoding UTF8

Write-Host "SETUP_OK runner=$RunnerUser($runnerSid) winscp=$WinScpSession putty=$PuttyValueName filezilla=$FileZillaHost" -ForegroundColor Green
