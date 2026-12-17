[CmdletBinding()]
param(
    [ValidateRange(5,40)][int]$ScenarioId,
    [string]$RunnerUser = 'PHUser1',
    [string]$LabDir = 'C:\PHLabCoverage',
    [string]$TaskName = 'PHCoverageRun'
)
$ErrorActionPreference = 'SilentlyContinue'

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Unregister-ScheduledTask -TaskName 'PHCoverageProcess' -Confirm:$false

switch ($ScenarioId) {
    5 { sc.exe delete PHCoverageProcess | Out-Null }
    6 {
        Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Recurse -Force
        Remove-Item 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Recurse -Force
    }
    7 {
        Remove-Item 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run\PHCoverageAutorun' -Force
    }
    8 { Remove-Item 'HKLM:\SYSTEM\CurrentControlSet\Services\PHCoverageSvc' -Recurse -Force }
    9 { Remove-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA }
    10 { Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -Recurse -Force }
    13 { Remove-Item (Join-Path $env:ALLUSERSPROFILE 'Microsoft\Group Policy\History\PHCoverageGPO') -Recurse -Force }
    14 { Remove-Item (Join-Path $env:SystemRoot 'Panther\Unattend.xml') -Force }
    17 { Remove-Item (Join-Path $env:ProgramFiles 'PHCoverageWritable') -Recurse -Force }
    19 { Remove-Item (Join-Path $env:SystemRoot 'System32\config\RegBack\SAM') -Force }
    20 {
        foreach ($name in @('MakeMeAdmin','CyberArk','BeyondTrust','Admin By Request','Thycotic Software Ltd','Delinea')) {
            Remove-Item (Join-Path $env:ProgramFiles $name) -Recurse -Force
        }
    }
    21 { Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' -Recurse -Force }
    22 { Remove-Item 'C:\Windows\CCM' -Recurse -Force }
    23 { Remove-Item 'Registry::HKEY_CLASSES_ROOT\CLSID\{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}' -Recurse -Force }
    25 {
        Get-WmiObject -Namespace root\subscription -Class __EventFilter |
            Where-Object Name -eq 'PHCoverageFilter' | ForEach-Object { $_.Delete() }
        Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer |
            Where-Object Name -eq 'PHCoverageConsumer' | ForEach-Object { $_.Delete() }
    }
    26 { Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\WebClient' -Name Start }
    29 {
        Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\LSA' -Name RunAsPPL
        Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\LSA' -Name LsaCfgFlags
        Remove-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential
    }
    32 { Remove-Item (Join-Path $LabDir 'cloud-credentials.json') -Force }
    34 { Remove-Item (Join-Path $LabDir 'git-credentials') -Force }
    35 { Remove-Item (Join-Path $LabDir 'coverage.env') -Force }
    39 { Set-Clipboard '' }
    40 { Remove-Item 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -Recurse -Force }
}

Remove-LocalUser -Name $RunnerUser -ErrorAction SilentlyContinue
Get-CimInstance Win32_UserProfile -ErrorAction SilentlyContinue |
    Where-Object { $_.LocalPath -and ($_.LocalPath -like "C:\Users\$RunnerUser*" ) } |
    ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue }
Remove-Item $LabDir -Recurse -Force -ErrorAction SilentlyContinue
Write-Host 'TEARDOWN_OK' -ForegroundColor Green
