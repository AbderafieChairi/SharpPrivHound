<#
.SYNOPSIS
    Scenario 5 - Process DLL sideloading (Processes collector). Builds the lab.

.DESCRIPTION
    Creates one low-privilege user (PHUser1) and starts two harmless sleeping
    .NET console processes as PHUser1:
      * C:\PHLab5\WritableProc\ph_vulnproc.exe  (base dir writable by PHUser1)
      * C:\PHLab5\LockedProc\ph_safeproc.exe    (base dir read-only to PHUser1)

    Both processes load .NET Framework runtime/native-image DLLs outside
    C:\Windows\System32 and outside KnownDLLs, none of which exist in either
    executable's directory. ProcessCollector must flag ph_vulnproc (writable
    base dir) and must NOT flag ph_safeproc (locked base dir).

    Must be run elevated. Idempotent.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$LabDir         = 'C:\PHLab5',
    [string]$VulnProcName   = 'ph_vulnproc',
    [string]$SafeProcName   = 'ph_safeproc',
    [string]$VulnTaskName   = 'PHProcVuln5',
    [string]$SafeTaskName   = 'PHProcSafe5'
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

# Stop any prior test processes/tasks before overwriting binaries
foreach ($t in @($VulnTaskName, $SafeTaskName)) {
    cmd /c "schtasks /end    /tn `"$t`" >nul 2>&1"
    cmd /c "schtasks /delete /tn `"$t`" /f >nul 2>&1"
}
Get-Process -Name $VulnProcName, $SafeProcName -ErrorAction SilentlyContinue |
    Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 300

# 1. Lab directory & low-priv runner
if (-not (Test-Path $LabDir)) { New-Item -ItemType Directory -Path $LabDir -Force | Out-Null }
Info "Lab dir: $LabDir"

$runnerSid = New-LowPrivUser -Name $RunnerUser -Password $RunnerPassword
Info "Runner $RunnerUser SID: $runnerSid"
Grant-SeBatchLogonRight -Sid $runnerSid
Info "Granted SeBatchLogonRight to $RunnerUser"

icacls $LabDir /grant:r "${RunnerUser}:(OI)(CI)M" | Out-Null
icacls $LabDir /grant:r "*S-1-5-32-545:(OI)(CI)RX" | Out-Null

# 2. Prepare directories with explicit ACLs (no inherited runner write on LockedProc)
$vulnDir = Join-Path $LabDir 'WritableProc'
$safeDir = Join-Path $LabDir 'LockedProc'
New-Item -ItemType Directory -Path $vulnDir -Force | Out-Null
New-Item -ItemType Directory -Path $safeDir -Force | Out-Null

icacls $vulnDir /inheritance:r `
    /grant "*S-1-5-18:(OI)(CI)F" `
    /grant "*S-1-5-32-544:(OI)(CI)F" `
    /grant "*S-1-5-32-545:(OI)(CI)RX" `
    /grant "${RunnerUser}:(OI)(CI)M" | Out-Null
Info "Writable process dir: $vulnDir ($RunnerUser has Modify)"

icacls $safeDir /inheritance:r `
    /grant "*S-1-5-18:(OI)(CI)F" `
    /grant "*S-1-5-32-544:(OI)(CI)F" `
    /grant "*S-1-5-32-545:(OI)(CI)RX" | Out-Null
Info "Locked process dir:   $safeDir (Users have RX only)"

# 3. Compile a minimal sleeping .NET console stub for both processes.
#    The stub loads two DLLs so the collector sees both hijack methods:
#      * winhttp.dll  -> a non-KnownDLL that resolves to System32 and is absent
#                        from the app dir (SHADOW / search-order plant target),
#      * phnative.dll -> a real DLL resident in the app dir (OVERWRITE target
#                        when the app dir is writable).
$vulnExe = Join-Path $vulnDir "$VulnProcName.exe"
$safeExe = Join-Path $safeDir "$SafeProcName.exe"
$source = @'
using System;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Threading;
public static class Program
{
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern IntPtr LoadLibrary(string name);
    public static void Main()
    {
        try { LoadLibrary("winhttp.dll"); } catch { }
        try {
            string dir = Path.GetDirectoryName(Assembly.GetExecutingAssembly().Location);
            LoadLibrary(Path.Combine(dir, "phnative.dll"));
        } catch { }
        Thread.Sleep(300000);
    }
}
'@
Add-Type -TypeDefinition $source -OutputAssembly $vulnExe -OutputType ConsoleApplication
Copy-Item -LiteralPath $vulnExe -Destination $safeExe -Force

# Stage a real native DLL as phnative.dll in each dir (the overwrite target).
$seedDll = Join-Path ([Environment]::SystemDirectory) 'winhttp.dll'
Copy-Item -LiteralPath $seedDll -Destination (Join-Path $vulnDir 'phnative.dll') -Force
Copy-Item -LiteralPath $seedDll -Destination (Join-Path $safeDir 'phnative.dll') -Force
Info "Compiled stub executables and staged phnative.dll (overwrite target)"

# 4. Launch both processes as PHUser1 via LIMITED scheduled tasks
$actionVuln = New-ScheduledTaskAction -Execute $vulnExe
Register-ScheduledTask -TaskName $VulnTaskName -Action $actionVuln `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Start-ScheduledTask -TaskName $VulnTaskName

$actionSafe = New-ScheduledTaskAction -Execute $safeExe
Register-ScheduledTask -TaskName $SafeTaskName -Action $actionSafe `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Start-ScheduledTask -TaskName $SafeTaskName

# 5. Wait until both processes are alive
$deadline = (Get-Date).AddSeconds(20)
$vulnUp = $false
$safeUp = $false
while ((Get-Date) -lt $deadline) {
    $vulnUp = [bool](Get-Process -Name $VulnProcName -ErrorAction SilentlyContinue)
    $safeUp = [bool](Get-Process -Name $SafeProcName -ErrorAction SilentlyContinue)
    if ($vulnUp -and $safeUp) { break }
    Start-Sleep -Milliseconds 500
}

if (-not $vulnUp) { throw "Target vulnerable process $VulnProcName did not start." }
if (-not $safeUp) { throw "Target safe process $SafeProcName did not start." }
Info "Verified running: $VulnProcName and $SafeProcName"

Write-Host "SETUP_OK runner=$RunnerUser($runnerSid) vulnproc=$vulnExe safeproc=$safeExe" -ForegroundColor Green
