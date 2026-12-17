[CmdletBinding()]
param(
    [ValidateRange(5,40)][int]$ScenarioId,
    [string]$RunnerUser = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir = 'C:\PHLabCoverage',
    [string]$ManifestPath = "$PSScriptRoot\..\scenario-manifest.json"
)
$ErrorActionPreference = 'Stop'

function Info([string]$Message) {
    Write-Host "[setup] $Message" -ForegroundColor Cyan
}

function New-LowPrivUser([string]$Name, [string]$Password) {
    $secure = ConvertTo-SecureString $Password -AsPlainText -Force
    if (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue) {
        Set-LocalUser -Name $Name -Password $secure
    } else {
        New-LocalUser -Name $Name -Password $secure -FullName "PrivHound Lab $Name" `
            -Description 'Coverage scenario account' -PasswordNeverExpires | Out-Null
    }
    Remove-LocalGroupMember -Group 'Administrators' -Member $Name -ErrorAction SilentlyContinue
    Add-LocalGroupMember -Group 'Users' -Member $Name -ErrorAction SilentlyContinue
    return (Get-LocalUser -Name $Name).SID.Value
}

function Grant-UserRight([string]$Sid, [string]$Right) {
    $cfg = Join-Path $env:TEMP "ph_$($Right).inf"
    $db = Join-Path $env:TEMP "ph_$($Right).sdb"
    secedit /export /cfg $cfg /areas USER_RIGHTS | Out-Null
    $lines = Get-Content $cfg
    $line = $lines | Where-Object { $_ -match "^$Right" } | Select-Object -First 1
    if ($line) {
        if ($line -notmatch [regex]::Escape($Sid)) {
            $lines = $lines -replace [regex]::Escape($line), ($line.TrimEnd() + ",*$Sid")
        }
    } else {
        $lines = $lines -replace '(\[Privilege Rights\])', ("`$1`r`n$Right = *$Sid")
    }
    Set-Content -Path $cfg -Value $lines -Encoding Unicode
    secedit /configure /db $db /cfg $cfg /areas USER_RIGHTS | Out-Null
    Remove-Item $cfg, $db -Force -ErrorAction SilentlyContinue
}

$manifest = Get-Content $ManifestPath -Raw | ConvertFrom-Json
$entry = $manifest | Where-Object { [int]$_.id -eq $ScenarioId } | Select-Object -First 1
if (-not $entry) { throw "Scenario $ScenarioId is missing from scenario-manifest.json" }

New-Item -ItemType Directory -Path $LabDir -Force | Out-Null
$runnerSid = New-LowPrivUser $RunnerUser $RunnerPassword
Grant-UserRight $runnerSid 'SeBatchLogonRight'
icacls $LabDir /grant:r "${RunnerUser}:(OI)(CI)M" "*S-1-5-32-545:(OI)(CI)RX" | Out-Null

switch ($ScenarioId) {
    5 {
        $processDir = Join-Path $LabDir 'Processes'
        New-Item -ItemType Directory -Path $processDir -Force | Out-Null
        icacls $processDir /grant:r "${RunnerUser}:(OI)(CI)M" | Out-Null
        Copy-Item "$env:WINDIR\System32\cmd.exe" (Join-Path $processDir 'cmd.exe') -Force
        $script = Join-Path $LabDir 'hold-process.ps1'
        Set-Content $script -Value "Start-Sleep -Seconds 300" -Encoding UTF8
        $task = 'PHCoverageProcess'
        schtasks /create /tn $task /tr "powershell.exe -NoProfile -File `"$script`"" /sc ONCE /st 23:59 /ru $RunnerUser /rp $RunnerPassword /rl LIMITED /f | Out-Null
    }
    6 {
        New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Force | Out-Null
        New-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -PropertyType DWord -Value 1 -Force
        New-Item 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Force | Out-Null
        New-ItemProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -PropertyType DWord -Value 1 -Force
    }
    7 {
        $runnerProfile = "Registry::HKEY_USERS\$runnerSid"
        New-Item "$runnerProfile\Software\Microsoft\Windows\CurrentVersion\Run" -Force | Out-Null
        New-ItemProperty "$runnerProfile\Software\Microsoft\Windows\CurrentVersion\Run" -Name 'PHCoverageAutorun' -PropertyType String -Value "$LabDir\payload.exe" -Force
        New-Item 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Force | Out-Null
        New-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'PHCoverageAutorun' -PropertyType String -Value "$LabDir\payload.exe" -Force
    }
    8 {
        New-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\PHCoverageSvc' -Force | Out-Null
        New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\PHCoverageSvc' -Name ImagePath -PropertyType ExpandString -Value "$LabDir\service.exe" -Force
        icacls $LabDir /grant:r "*S-1-5-32-545:(OI)(CI)M" | Out-Null
    }
    9 {
        New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Force | Out-Null
        New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -PropertyType DWord -Value 0 -Force
    }
    10 {
        New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Force | Out-Null
        New-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name WUServer -PropertyType String -Value 'http://coverage-wsus.invalid:8530' -Force
        New-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Name WUStatusServer -PropertyType String -Value 'http://coverage-wsus.invalid:8530' -Force
    }
    11 {
        Grant-UserRight $runnerSid 'SeImpersonatePrivilege'
        Grant-UserRight $runnerSid 'SeAssignPrimaryTokenPrivilege'
        Grant-UserRight $runnerSid 'SeBackupPrivilege'
        Grant-UserRight $runnerSid 'SeRestorePrivilege'
        Grant-UserRight $runnerSid 'SeDebugPrivilege'
    }
    12 {
        New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name DefaultUserName -PropertyType String -Value 'PHCoverageUser' -Force
        New-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name DefaultPassword -PropertyType String -Value 'PHCoveragePassword' -Force
    }
    13 {
        $dir = Join-Path $env:ALLUSERSPROFILE 'Microsoft\Group Policy\History\PHCoverageGPO\Machine\Preferences\Groups'
        New-Item $dir -ItemType Directory -Force | Out-Null
        Set-Content (Join-Path $dir 'Groups.xml') @'
<Groups><User name="CoverageUser"><Properties cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="CoverageAdmin"/></User></Groups>
'@ -Encoding UTF8
    }
    14 {
        $dir = Join-Path $env:SystemRoot 'Panther'
        New-Item $dir -ItemType Directory -Force | Out-Null
        Set-Content (Join-Path $dir 'Unattend.xml') @'
<unattend><settings pass="oobeSystem"><component name="Microsoft-Windows-Shell-Setup"><UserAccounts><AdministratorPassword><Value>PHCoverageUnattend</Value><PlainText>true</PlainText></AdministratorPassword></UserAccounts></component></settings></unattend>
'@ -Encoding UTF8
    }
    15 {
        $dir = Join-Path "C:\Users\$RunnerUser" 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'
        New-Item $dir -ItemType Directory -Force | Out-Null
        Set-Content (Join-Path $dir 'ConsoleHost_history.txt') '$password="PHCoverageHistoryPassword"; $username="PHCoverageHistoryUser"' -Encoding UTF8
        $transcript = Join-Path "C:\Users\$RunnerUser" 'Documents\PowerShell_transcripts'
        New-Item $transcript -ItemType Directory -Force | Out-Null
        Set-Content (Join-Path $transcript 'PHCoverage-transcript.txt') 'Start-Transcript coverage' -Encoding UTF8
    }
    16 {
        Set-Content (Join-Path $LabDir 'git-credentials') 'https://CoverageUser:CoveragePassword@example.invalid' -Encoding UTF8
        Set-Content (Join-Path $LabDir 'coverage.env') 'AWS_ACCESS_KEY_ID=PHCoverageKey`nAWS_SECRET_ACCESS_KEY=PHCoverageSecret' -Encoding UTF8
        Set-Content (Join-Path $LabDir 'coverage.log') 'AKIAIOSFODNN7EXAMPLE' -Encoding UTF8
    }
    17 {
        $dir = Join-Path $env:ProgramFiles 'PHCoverageWritable'
        New-Item $dir -ItemType Directory -Force | Out-Null
        icacls $dir /grant:r "*S-1-5-32-545:(OI)(CI)M" | Out-Null
    }
    18 {
        $profile = "C:\Users\$RunnerUser"
        New-Item $profile -ItemType Directory -Force | Out-Null
        Set-Content (Join-Path $profile 'git-credentials') 'https://CoverageProfile:CoveragePassword@example.invalid' -Encoding UTF8
        icacls $profile /grant:r "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
    }
    19 {
        $dir = Join-Path $env:SystemRoot 'System32\config\RegBack'
        New-Item $dir -ItemType Directory -Force | Out-Null
        [System.IO.File]::WriteAllBytes((Join-Path $dir 'SAM'), [byte[]](0x72,0x65,0x67,0x66))
        icacls (Join-Path $dir 'SAM') /grant:r "*S-1-5-32-545:(R)" | Out-Null
    }
    20 {
        foreach ($name in @('MakeMeAdmin','CyberArk','BeyondTrust','Admin By Request','Thycotic Software Ltd','Delinea')) {
            New-Item (Join-Path $env:ProgramFiles $name) -ItemType Directory -Force | Out-Null
        }
    }
    21 {
        New-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\Spooler' -Force | Out-Null
        New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\Spooler' -Name Start -PropertyType DWord -Value 2 -Force
        New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Force | Out-Null
        New-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Name NoWarningNoElevationOnInstall -PropertyType DWord -Value 1 -Force
        New-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Name UpdatePromptSettings -PropertyType DWord -Value 0 -Force
        New-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Name RestrictDriverInstallationToAdministrators -PropertyType DWord -Value 0 -Force
    }
    22 {
        New-Item 'C:\Windows\CCM' -ItemType Directory -Force | Out-Null
    }
    23 {
        $path = "Registry::HKEY_CLASSES_ROOT\CLSID\{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}\InprocServer32"
        New-Item $path -Force | Out-Null
        New-ItemProperty $path -Name '(default)' -PropertyType String -Value "$env:SystemRoot\System32\coverage.dll" -Force
    }
    24 {
        $profile = "Registry::HKEY_USERS\$runnerSid"
        New-Item "$profile\Software\Martin Prikryl\WinSCP 2\Sessions\PHCoverage" -Force | Out-Null
        New-ItemProperty "$profile\Software\Martin Prikryl\WinSCP 2\Sessions\PHCoverage" -Name HostName -PropertyType String -Value 'coverage.invalid' -Force
        New-ItemProperty "$profile\Software\Martin Prikryl\WinSCP 2\Sessions\PHCoverage" -Name UserName -PropertyType String -Value 'coverage' -Force
        New-ItemProperty "$profile\Software\Martin Prikryl\WinSCP 2\Sessions\PHCoverage" -Name Password -PropertyType String -Value 'coverage-password' -Force
        New-Item "$profile\Software\SimonTatham\PuTTY\Sessions" -Force | Out-Null
        New-ItemProperty "$profile\Software\SimonTatham\PuTTY\Sessions" -Name PHCoverage -PropertyType String -Value 'plink -pw coverage-password user@coverage.invalid' -Force
    }
    25 {
        try {
            $filter = Set-WmiInstance -Namespace root\subscription -Class __EventFilter -Arguments @{
                Name='PHCoverageFilter'; EventNamespace='root\cimv2'; QueryLanguage='WQL';
                Query="SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA 'Win32_LocalTime'"
            }
            $consumer = Set-WmiInstance -Namespace root\subscription -Class CommandLineEventConsumer -Arguments @{
                Name='PHCoverageConsumer'; ExecutablePath="$LabDir\coverage.cmd"; CommandLineTemplate="$LabDir\coverage.cmd"
            }
            Set-WmiInstance -Namespace root\subscription -Class __FilterToConsumerBinding -Arguments @{Filter=$filter; Consumer=$consumer} | Out-Null
        } catch { Write-Warning "WMI coverage seed failed: $_" }
    }
    26 {
        New-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\WebClient' -Force | Out-Null
        New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WebClient' -Name Start -PropertyType DWord -Value 2 -Force
    }
    27 {
        $runnerProfile = "Registry::HKEY_USERS\$runnerSid"
        New-Item "$runnerProfile\Software\TightVNC\Server" -Force | Out-Null
        New-ItemProperty "$runnerProfile\Software\TightVNC\Server" -Name Password -PropertyType String -Value 'coverage-vnc' -Force
        $rdc = "C:\Users\$RunnerUser\AppData\Local\Microsoft\Remote Desktop Connection Manager"
        New-Item $rdc -ItemType Directory -Force | Out-Null
        Set-Content (Join-Path $rdc 'RDCMan.settings') '<RDCMan><password>coverage-rdc</password></RDCMan>' -Encoding UTF8
    }
    28 { }
    29 {
        New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\LSA' -Force | Out-Null
        New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\LSA' -Name RunAsPPL -PropertyType DWord -Value 0 -Force
        New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\LSA' -Name LsaCfgFlags -PropertyType DWord -Value 0 -Force
        New-Item 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Force | Out-Null
        New-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -PropertyType DWord -Value 1 -Force
    }
    30 {
        New-Item "Registry::HKEY_USERS\$runnerSid\Software\SimonTatham\PuTTY\Sessions" -Force | Out-Null
    }
    31 {
        New-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Force | Out-Null
    }
    32 {
        Set-Content (Join-Path $LabDir 'cloud-credentials.json') '{"access_key":"PHCoverageCloudKey"}' -Encoding UTF8
    }
    33 {
        New-Item 'HKLM:\SOFTWARE\Microsoft\AppCmdCoverage' -Force | Out-Null
    }
    34 { Set-Content (Join-Path $LabDir 'git-credentials') 'https://CoverageUser:CoveragePassword@example.invalid' -Encoding UTF8 }
    35 { Set-Content (Join-Path $LabDir 'coverage.env') 'AWS_SECRET_ACCESS_KEY=PHCoverageSecretValue' -Encoding UTF8 }
    36 { }
    37 { }
    38 { }
    39 {
        Set-Clipboard 'PHCoverageClipboardSecret'
        $runnerProfile = "Registry::HKEY_USERS\$runnerSid"
        New-Item "$runnerProfile\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" -Force | Out-Null
        New-ItemProperty "$runnerProfile\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU" -Name phcoverage -PropertyType String -Value "$LabDir\coverage.exe`1" -Force
    }
    40 {
        New-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Force | Out-Null
        New-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Name AlwaysInstallElevated -PropertyType DWord -Value 1 -Force
    }
}

$state = @{ ScenarioId=$ScenarioId; Entry=$entry; RunnerUser=$RunnerUser; RunnerSid=$runnerSid; LabDir=$LabDir }
$state | ConvertTo-Json -Depth 5 | Set-Content (Join-Path $LabDir 'lab_state.json') -Encoding UTF8
Write-Host "SETUP_OK scenario=$ScenarioId module=$($entry.module) runner=$RunnerUser($runnerSid)" -ForegroundColor Green
