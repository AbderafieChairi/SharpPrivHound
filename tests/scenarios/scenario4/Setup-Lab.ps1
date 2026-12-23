<#
.SYNOPSIS
    Scenario 4 - Named pipe permissions (cross-user). Builds the lab.

.DESCRIPTION
    Creates a named pipe server running as SYSTEM whose DACL grants write
    access to low-privilege principals, then creates TWO low-priv users:
      * PHUser1 - the runner who executes SharpPrivHound
      * PHUser2 - a low-priv user whose SID is granted write on the pipe

    The pipe server is a small PowerShell background job that:
      1. Creates \\.\pipe\CustomVulnPipe
      2. Sets its DACL: SYSTEM=Full, Admins=Full, Users=Read, PHUser2=Write
      3. Waits for the scenario to complete (or times out)

    Validates that the NamedPipesCollector:
      - Discovers the pipe
      - Detects low-priv write access via DACL analysis
      - Attributes the write to PHUser2 via PHCanWritePipe
      - Detects the SYSTEM server process via PHRunsAs

    Must be run elevated. Idempotent.
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$PipeUser       = 'PHUser2',
    [string]$PipePassword   = 'PHl@b-7h2M-2025!',
    [string]$PipeName       = 'CustomVulnPipe',
    [string]$SquatPipeName  = 'PHSquatPipe',
    [string]$LabDir         = 'C:\PHLab4'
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

# 2. Low-priv users
$runnerSid = New-LowPrivUser -Name $RunnerUser -Password $RunnerPassword
Info "Runner $RunnerUser SID: $runnerSid"
Grant-SeBatchLogonRight -Sid $runnerSid
Info "Granted SeBatchLogonRight to $RunnerUser"
icacls $LabDir /grant:r "${RunnerUser}:(OI)(CI)M" | Out-Null

$pipeSid = New-LowPrivUser -Name $PipeUser -Password $PipePassword
Info "PipeUser $PipeUser SID: $pipeSid (will have write access to $PipeName)"

# 3. Create the named pipe server as a SYSTEM scheduled task.
#    The script creates a pipe with a permissive DACL and holds it open.
$pipeServerScript = Join-Path $LabDir 'Start-PipeServer.ps1'
@"
`$ErrorActionPreference = 'SilentlyContinue'

# Signal file so the driver knows the pipe is up
`$signalFile = '$LabDir\pipe_ready.txt'

try {
    # Create the named pipe server
    `$pipeSecurity = New-Object System.IO.Pipes.PipeSecurity

    # SYSTEM: FullControl
    `$systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
    `$pipeSecurity.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule(
        `$systemSid, [System.IO.Pipes.PipeAccessRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow)))

    # Administrators: FullControl
    `$adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
    `$pipeSecurity.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule(
        `$adminSid, [System.IO.Pipes.PipeAccessRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow)))

    # Users (S-1-5-32-545): ReadWrite — broad low-priv group
    `$usersSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
    `$pipeSecurity.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule(
        `$usersSid, ([System.IO.Pipes.PipeAccessRights]::ReadWrite -bor [System.IO.Pipes.PipeAccessRights]::ReadPermissions),
        [System.Security.AccessControl.AccessControlType]::Allow)))

    # PHUser2 specifically: Write
    `$pipeUserSid = New-Object System.Security.Principal.SecurityIdentifier('$pipeSid')
    `$pipeSecurity.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule(
        `$pipeUserSid, ([System.IO.Pipes.PipeAccessRights]::ReadWrite -bor [System.IO.Pipes.PipeAccessRights]::ReadPermissions),
        [System.Security.AccessControl.AccessControlType]::Allow)))

    # Keep several listening instances available concurrently. This avoids
    # tiny "no server instance" gaps when setup/scanner clients open the pipe.
    `$pipes = @()
    `$waits = @()
    for (`$i = 0; `$i -lt 5; `$i++) {
        `$pipe = New-Object System.IO.Pipes.NamedPipeServerStream(
            '$PipeName',
            [System.IO.Pipes.PipeDirection]::InOut,
            5,
            [System.IO.Pipes.PipeTransmissionMode]::Byte,
            [System.IO.Pipes.PipeOptions]::Asynchronous,
            4096, 4096,
            `$pipeSecurity)
        `$pipes += `$pipe
        `$waits += `$pipe.WaitForConnectionAsync()
    }
    # ── Squat pipe: DACL grants Users FILE_CREATE_PIPE_INSTANCE only (no full write) ──
    # This specifically exercises the named-pipe instance creation / squatting path.
    `$squatSecurity = New-Object System.IO.Pipes.PipeSecurity

    `$squatSecurity.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule(
        `$systemSid, [System.IO.Pipes.PipeAccessRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow)))
    `$squatSecurity.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule(
        `$adminSid, [System.IO.Pipes.PipeAccessRights]::FullControl,
        [System.Security.AccessControl.AccessControlType]::Allow)))

    # Users (S-1-5-32-545): CreateNewInstance + ReadAttributes + ReadPermissions — NO ReadData/Write.
    # CreateNewInstance == FILE_CREATE_PIPE_INSTANCE (0x0004) is the squat primitive.
    # ReadAttributes (0x80) + ReadPermissions (READ_CONTROL 0x20000) let the low-priv scanner
    # OPEN the pipe (CreateFile wants READ_CONTROL|FILE_READ_ATTRIBUTES) and read its DACL — without
    # them the pipe is not SDDL-readable as the runner and the analyzer never sees the squat ACE.
    `$squatSecurity.AddAccessRule((New-Object System.IO.Pipes.PipeAccessRule(
        `$usersSid, ([System.IO.Pipes.PipeAccessRights]::CreateNewInstance -bor [System.IO.Pipes.PipeAccessRights]::ReadAttributes -bor [System.IO.Pipes.PipeAccessRights]::ReadPermissions),
        [System.Security.AccessControl.AccessControlType]::Allow)))

    for (`$i = 0; `$i -lt 5; `$i++) {
        `$squatPipe = New-Object System.IO.Pipes.NamedPipeServerStream(
            '$SquatPipeName',
            [System.IO.Pipes.PipeDirection]::InOut,
            5,
            [System.IO.Pipes.PipeTransmissionMode]::Byte,
            [System.IO.Pipes.PipeOptions]::Asynchronous,
            4096, 4096,
            `$squatSecurity)
        `$pipes += `$squatPipe
        `$waits += `$squatPipe.WaitForConnectionAsync()
    }

    Set-Content -Path `$signalFile -Value 'READY' -Encoding ASCII
    Start-Sleep -Seconds 300
    foreach (`$pipe in `$pipes) { `$pipe.Dispose() }
} catch {
    Set-Content -Path `$signalFile -Value "ERROR: `$_" -Encoding ASCII
}
"@ | Set-Content $pipeServerScript -Encoding UTF8

Info "Pipe server script written to $pipeServerScript"

# 4. Run the pipe server as SYSTEM via a scheduled task
$pipeTaskName = 'PHPipeServer4'
$signalFile = Join-Path $LabDir 'pipe_ready.txt'
Remove-Item -LiteralPath $signalFile -Force -ErrorAction SilentlyContinue
cmd /c "schtasks /end    /tn `"$pipeTaskName`" >nul 2>&1"
cmd /c "schtasks /delete /tn `"$pipeTaskName`" /f >nul 2>&1"
Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and $_.CommandLine -match 'Start-PipeServer' } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
schtasks /create /tn $pipeTaskName `
    /tr "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$pipeServerScript`"" `
    /sc ONCE /st 23:59 /ru SYSTEM /rl HIGHEST /f | Out-Null
schtasks /run /tn $pipeTaskName | Out-Null
Info "Pipe server task $pipeTaskName started as SYSTEM"

# 5. Wait for the pipe to be ready
$deadline = (Get-Date).AddSeconds(30)
while ((Get-Date) -lt $deadline) {
    if (Test-Path $signalFile) {
        $content = Get-Content $signalFile -Raw
        if ($content -match 'READY') {
            Info "Pipe \\.\pipe\$PipeName is ready"
            break
        } elseif ($content -match 'ERROR') {
            Write-Host "[setup] WARNING: Pipe server error: $content" -ForegroundColor Yellow
            break
        }
    }
    Start-Sleep -Seconds 1
}

if (-not (Test-Path $signalFile)) {
    Write-Host "[setup] WARNING: pipe server signal not received within 30s" -ForegroundColor Yellow
}

# Verify the pipes exist
$pipeList = [System.IO.Directory]::GetFiles('\\.\pipe\')
if ($pipeList -contains "\\.\pipe\$PipeName") {
    Info "Verified: \\.\pipe\$PipeName exists"
} else {
    Write-Host "[setup] WARNING: pipe \\.\pipe\$PipeName not found" -ForegroundColor Yellow
}
if ($pipeList -contains "\\.\pipe\$SquatPipeName") {
    Info "Verified: \\.\pipe\$SquatPipeName exists (create-instance / squat)"
} else {
    Write-Host "[setup] WARNING: pipe \\.\pipe\$SquatPipeName not found" -ForegroundColor Yellow
}

Write-Host "SETUP_OK runner=$RunnerUser($runnerSid) pipeuser=$PipeUser($pipeSid) pipe=$PipeName squatpipe=$SquatPipeName" -ForegroundColor Green
