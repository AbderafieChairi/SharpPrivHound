<#
.SYNOPSIS
    Scenario 2 - Scheduled Task Access Rights Checker for PHUser1.

.DESCRIPTION
    A diagnostic controller that does NOT run SharpPrivHound. Instead it
    directly inspects every access right PHUser1 holds on the PHVulnTask
    scheduled task, its definition file, and its binary. Produces extensive
    debug output so you can verify the lab setup is correct before (or
    instead of) running the full scenario.

    Checks performed:
      1. PHUser1 exists and is non-admin.
      2. Task Scheduler COM object: can PHUser1 enumerate the task?
      3. Task definition file ACL: every ACE decoded, with per-right breakdown
         (Read, Write, WriteDAC, WriteOwner, Execute, etc.).
      4. Task binary ACL: same per-right breakdown.
      5. Summary: which SharpPrivHound edge kinds PHUser1 would qualify for.

    Must be run elevated (it impersonates PHUser1 via scheduled task or
    reads the ACLs as admin and filters for PHUser1's SID).
#>
[CmdletBinding()]
param(
    [string]$RunnerUser     = 'PHUser1',
    [string]$RunnerPassword = 'PHl@b-9f3K-2025!',
    [string]$TaskName       = 'PHVulnTask',
    [string]$LabDir         = 'C:\PHLab2'
)
$ErrorActionPreference = 'Stop'

function Banner($msg) { Write-Host "`n$('=' * 70)" -ForegroundColor Magenta; Write-Host "  $msg" -ForegroundColor Magenta; Write-Host "$('=' * 70)" -ForegroundColor Magenta }
function Info($msg)   { Write-Host "  [INFO]  $msg" -ForegroundColor Cyan }
function Debug($msg)  { Write-Host "  [DEBUG] $msg" -ForegroundColor DarkGray }
function Pass($msg)   { Write-Host "  [PASS]  $msg" -ForegroundColor Green }
function Fail($msg)   { Write-Host "  [FAIL]  $msg" -ForegroundColor Red }
function Warn($msg)   { Write-Host "  [WARN]  $msg" -ForegroundColor Yellow }

# ── Friendly names for FileSystemRights bit flags ────────────────────────
$RightsMap = [ordered]@{
    ReadData            = 0x00000001
    WriteData           = 0x00000002
    AppendData          = 0x00000004
    ReadExtendedAttrs   = 0x00000008
    WriteExtendedAttrs  = 0x00000010
    ExecuteFile         = 0x00000020
    DeleteChild         = 0x00000040
    ReadAttributes      = 0x00000080
    WriteAttributes     = 0x00000100
    Delete              = 0x00010000
    ReadPermissions     = 0x00020000
    ChangePermissions   = 0x00040000  # WRITE_DAC
    TakeOwnership       = 0x00080000  # WRITE_OWNER
    Synchronize         = 0x00100000
    GenericAll          = 0x10000000
    GenericExecute      = 0x20000000
    GenericWrite        = 0x40000000
    GenericRead         = [int]0x80000000
}

function Decode-Rights([int]$mask) {
    $names = @()
    foreach ($kv in $RightsMap.GetEnumerator()) {
        if (($mask -band $kv.Value) -ne 0) { $names += $kv.Key }
    }
    if ($names.Count -eq 0) { return "(none: 0x{0:X8})" -f $mask }
    return ($names -join ', ') + " (0x{0:X8})" -f $mask
}

function Dump-Acl([string]$Path, [string]$Label, [string]$TargetSid) {
    Banner "ACL Analysis: $Label"
    Debug "Path: $Path"

    if (-not (Test-Path $Path)) {
        Fail "$Path does not exist!"
        return
    }

    $acl = Get-Acl -Path $Path
    Debug "Owner: $($acl.Owner)"
    Debug "Group: $($acl.Group)"
    Debug "SDDL:  $($acl.Sddl)"
    Debug "Access rule count: $($acl.Access.Count)"
    Write-Host ""

    $matchCount = 0
    $idx = 0
    foreach ($rule in $acl.Access) {
        $idx++
        $sid = $null
        try {
            $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            $sid = '(could not resolve)'
        }

        $isTarget = ($sid -eq $TargetSid)
        $marker = if ($isTarget) { ' <<<< PHUser1' } else { '' }
        $color = if ($isTarget) { 'Yellow' } else { 'DarkGray' }

        Write-Host "  ── ACE #$idx ──$marker" -ForegroundColor $color
        Write-Host "    Identity : $($rule.IdentityReference)  (SID: $sid)" -ForegroundColor $color
        Write-Host "    Type     : $($rule.AccessControlType)" -ForegroundColor $color
        Write-Host "    Rights   : $(Decode-Rights $rule.FileSystemRights.value__)" -ForegroundColor $color
        Write-Host "    Inherited: $($rule.IsInherited)" -ForegroundColor $color
        Write-Host "    Flags    : $($rule.InheritanceFlags) | $($rule.PropagationFlags)" -ForegroundColor $color

        if ($isTarget) {
            $matchCount++
            $mask = $rule.FileSystemRights.value__
            Write-Host ""
            Info "PHUser1 ACE breakdown:"
            # Check each interesting right
            $checks = [ordered]@{
                'ReadData (0x01)'           = ($mask -band 0x00000001) -ne 0
                'WriteData (0x02)'          = ($mask -band 0x00000002) -ne 0
                'AppendData (0x04)'         = ($mask -band 0x00000004) -ne 0
                'ExecuteFile (0x20)'        = ($mask -band 0x00000020) -ne 0
                'Delete (0x10000)'          = ($mask -band 0x00010000) -ne 0
                'ReadPermissions (0x20000)' = ($mask -band 0x00020000) -ne 0
                'WRITE_DAC (0x40000)'       = ($mask -band 0x00040000) -ne 0
                'WRITE_OWNER (0x80000)'     = ($mask -band 0x00080000) -ne 0
                'Synchronize (0x100000)'    = ($mask -band 0x00100000) -ne 0
                'GenericAll (0x10000000)'   = ($mask -band 0x10000000) -ne 0
                'GenericWrite (0x40000000)' = ($mask -band 0x40000000) -ne 0
            }
            foreach ($c in $checks.GetEnumerator()) {
                if ($c.Value) { Pass "  HAS  $($c.Key)" } else { Debug "  ---  $($c.Key)" }
            }
            Write-Host ""
        }
    }

    if ($matchCount -eq 0) {
        Fail "No ACE found matching PHUser1 SID ($TargetSid) on $Label"
    } else {
        Info "Found $matchCount ACE(s) for PHUser1 on $Label"
    }
}

# ══════════════════════════════════════════════════════════════════════════
#  STEP 0: Resolve PHUser1
# ══════════════════════════════════════════════════════════════════════════
Banner "Step 0: Resolve $RunnerUser"

$userObj = Get-LocalUser -Name $RunnerUser -ErrorAction SilentlyContinue
if (-not $userObj) {
    Fail "$RunnerUser does not exist! Run Setup-Lab.ps1 first."
    exit 1
}
$runnerSid = $userObj.SID.Value
Info "User   : $RunnerUser"
Info "SID    : $runnerSid"
Info "Enabled: $($userObj.Enabled)"

$isAdmin = $false
try {
    $adminMembers = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
        Where-Object { $_.SID.Value -eq $runnerSid }
    $isAdmin = [bool]$adminMembers
} catch {}
if ($isAdmin) { Warn "$RunnerUser IS a member of Administrators (unexpected for this test)" }
else          { Pass "$RunnerUser is NOT an administrator" }

# ══════════════════════════════════════════════════════════════════════════
#  STEP 1: Task Scheduler COM visibility
# ══════════════════════════════════════════════════════════════════════════
Banner "Step 1: COM Task Scheduler visibility check"

Info "Connecting to Task Scheduler COM object (as current admin user)..."
try {
    $scheduler = New-Object -ComObject Schedule.Service
    $scheduler.Connect()
    $taskObj = $scheduler.GetFolder("\").GetTask($TaskName)
    Pass "Task '$TaskName' exists in Task Scheduler"

    Debug "Task state   : $($taskObj.State)"
    Debug "Task enabled : $($taskObj.Enabled)"
    Debug "Last run     : $($taskObj.LastRunTime)"
    Debug "Next run     : $($taskObj.NextRunTime)"

    # Read the task's COM-level SDDL
    Info "Reading task COM security descriptor (DACL_SECURITY_INFORMATION = 4)..."
    try {
        $sddl = $taskObj.GetSecurityDescriptor(4)
        Debug "Task SDDL: $sddl"

        if ($sddl -match [regex]::Escape($runnerSid)) {
            Pass "PHUser1 SID ($runnerSid) is present in the task SDDL"
            # Parse each ACE from SDDL for PHUser1
            $acePattern = "\(([^)]*$([regex]::Escape($runnerSid))[^)]*)\)"
            $aces = [regex]::Matches($sddl, $acePattern)
            foreach ($ace in $aces) {
                Debug "  Matching ACE string: $($ace.Value)"
            }
        } else {
            Warn "PHUser1 SID ($runnerSid) is NOT in the task SDDL"
            Warn "PHUser1 may not be able to enumerate this task via COM API"
        }
    } catch {
        Warn "Could not read task SDDL: $_"
    }

    # Read principal
    Info "Reading task principal (RunAs)..."
    try {
        $def = $taskObj.Definition
        $principal = $def.Principal
        Debug "Principal UserId : $($principal.UserId)"
        Debug "Principal RunLevel: $($principal.RunLevel)"
        if ($principal.UserId -match 'SYSTEM|S-1-5-18|LocalSystem') {
            Pass "Task runs as SYSTEM"
        } else {
            Warn "Task runs as: $($principal.UserId) (expected SYSTEM)"
        }
    } catch {
        Warn "Could not read task definition: $_"
    }
} catch {
    Fail "Could not access task '$TaskName' via COM: $_"
}

# ══════════════════════════════════════════════════════════════════════════
#  STEP 1.5: Run COM enumeration AS PHUser1 (impersonated via schtask)
# ══════════════════════════════════════════════════════════════════════════
Banner "Step 1.5: COM Task Enumeration running AS $RunnerUser"

Info "Building inline enumeration script to run as $RunnerUser..."

# Use single-quoted here-string so $_ and all other PS variables are preserved
# literally, then replace the two placeholders we need.
$enumScript = @'
$ErrorActionPreference = 'Continue'
$logFile = '%%LABDIR%%\task_enum_phuser1.log'
$targetTaskName = '%%TASKNAME%%'

function Log($msg) { Add-Content -Path $logFile -Value $msg -Encoding UTF8 }

Log "=========================================="
Log "COM Task Enumeration - running as: $env:USERNAME"
Log ("Date: " + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'))
Log "=========================================="
Log ""

# Connect to Task Scheduler COM
try {
    $sch = New-Object -ComObject Schedule.Service
    $sch.Connect()
    Log "[OK] Connected to Task Scheduler COM service"
} catch {
    Log "[FAIL] Cannot connect to Task Scheduler COM: $_"
    exit 1
}

# Get root folder
try {
    $root = $sch.GetFolder("\")
    Log "[OK] Got root folder"
} catch {
    Log "[FAIL] Cannot get root folder: $_"
    exit 1
}

$script:found = 0

function Show-Task($task) {
    $script:found++
    Log ""
    Log ("--- Task #" + $script:found + " ---")
    Log ("  Name : " + $task.Name)
    Log ("  Path : " + $task.Path)
    Log ("  State: " + $task.State)
    try {
        Log ("  Enabled: " + $task.Enabled)
    } catch {
        Log "  Enabled: (cannot read)"
    }
    try {
        $def = $task.Definition
        $principal = $def.Principal
        Log ("  RunAs   : " + $principal.UserId)
        Log ("  RunLevel: " + $principal.RunLevel)
    } catch {
        Log "  RunAs   : (cannot read definition: $_)"
    }
    try {
        $sddl = $task.GetSecurityDescriptor(4)
        Log ("  SDDL : " + $sddl)
    } catch {
        Log "  SDDL : (cannot read: $_)"
    }
    try {
        Log "  XML:"
        Log $task.Definition.XmlText
    } catch {
        Log "  XML: (cannot read: $_)"
    }
    Log "---"
}

function Get-AllTasks($folder) {
    try {
        $tasks = $folder.GetTasks(0)
        foreach ($task in $tasks) {
            if ($task.Name -eq $targetTaskName) {
                Log ("[MATCH] Found target task '" + $targetTaskName + "' in folder enumeration!")
                Show-Task $task
            } else {
                $script:otherCount++
            }
        }
    } catch {
        Log "[DEBUG] Cannot enumerate tasks in $($folder.Path): $_"
    }

    try {
        $subfolders = $folder.GetFolders(0)
        foreach ($subfolder in $subfolders) {
            Get-AllTasks $subfolder
        }
    } catch {}
}

$script:otherCount = 0

Log ""
Log ("=== Enumerating tasks visible to " + $env:USERNAME + " (filtering for " + $targetTaskName + ") ===")
Get-AllTasks $root

Log ""
if ($script:found -eq 0) {
    Log ("[FAIL] Target task '" + $targetTaskName + "' was NOT visible in folder enumeration")
} else {
    Log ("[OK] Target task '" + $targetTaskName + "' found in enumeration")
}
Log ("  Other tasks visible (skipped): " + $script:otherCount)
Log ("  Total tasks visible: " + ($script:found + $script:otherCount))

# Now try to directly access the target task
Log ""
Log "=== Direct access attempt for $targetTaskName ==="
try {
    $targetObj = $sch.GetFolder("\").GetTask($targetTaskName)
    Log "[OK] Direct GetTask succeeded!"
    Log ("  Name : " + $targetObj.Name)
    Log ("  Path : " + $targetObj.Path)
    Log ("  State: " + $targetObj.State)
    try {
        $sddl = $targetObj.GetSecurityDescriptor(4)
        Log ("  SDDL : " + $sddl)
    } catch {
        Log "  SDDL : (cannot read: $_)"
    }
    try {
        Log "  XML:"
        Log $targetObj.Definition.XmlText
    } catch {
        Log "  XML: (cannot read: $_)"
    }
} catch {
    Log "[FAIL] Direct GetTask failed: $_"
    Log "  This means the current user cannot see this task via COM API"
}

Log ""
Log "=== DONE ==="
'@

# Inject the actual values into the placeholders
$enumScript = $enumScript.Replace('%%LABDIR%%', $LabDir).Replace('%%TASKNAME%%', $TaskName)

$enumScriptPath = Join-Path $LabDir 'enum_tasks_as_phuser1.ps1'
$enumLogPath    = Join-Path $LabDir 'task_enum_phuser1.log'
$tempTaskName   = 'PHTestEnumTask'

Set-Content -Path $enumScriptPath -Value $enumScript -Encoding UTF8
icacls $enumScriptPath /grant:r "*S-1-5-32-545:(RX)" | Out-Null
Remove-Item $enumLogPath -Force -ErrorAction SilentlyContinue

Debug "Enumeration script written to: $enumScriptPath"
Debug "Log output will be at: $enumLogPath"

# Register and run the enumeration as PHUser1 using Register-ScheduledTask
# (schtasks /create mangles the /tr quoting; this is the same approach Run-Scenario.ps1 uses)
Info "Creating temporary scheduled task '$tempTaskName' to run as $RunnerUser..."
$cmdArgs = "/c powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$enumScriptPath`" > `"$LabDir\task_enum_stderr.log`" 2>&1"
Unregister-ScheduledTask -TaskName $tempTaskName -Confirm:$false -ErrorAction SilentlyContinue
$action = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument $cmdArgs
Register-ScheduledTask -TaskName $tempTaskName -Action $action `
    -User $RunnerUser -Password $RunnerPassword -RunLevel Limited -Force | Out-Null
Debug "Task registered. Starting as $RunnerUser..."
Start-ScheduledTask -TaskName $tempTaskName

# Wait for completion (longer timeout, with debug state output)
$deadline = (Get-Date).AddSeconds(45)
$idleCount = 0
while ((Get-Date) -lt $deadline) {
    Start-Sleep -Seconds 2
    $taskInfo = Get-ScheduledTask -TaskName $tempTaskName -ErrorAction SilentlyContinue
    $state = $taskInfo.State
    Debug "  Task state: $state"
    if ($state -eq 'Ready' -or $state -eq 'Disabled') {
        $idleCount++
        if ($idleCount -ge 2) { break }
    } elseif ($state -eq 'Running') {
        $idleCount = 0
    } else {
        $idleCount++
        if ($idleCount -ge 3) {
            Warn "Task in unexpected state: $state"
            break
        }
    }
}

# Check the task's exit code
try {
    $taskResult = (Get-ScheduledTaskInfo -TaskName $tempTaskName -ErrorAction SilentlyContinue).LastTaskResult
    Debug "LastTaskResult: 0x{0:X}" -f $taskResult
} catch {}

Unregister-ScheduledTask -TaskName $tempTaskName -Confirm:$false -ErrorAction SilentlyContinue

# Display the results
if (Test-Path $enumLogPath) {
    Pass "Enumeration completed. Log output from $RunnerUser`:"
    Write-Host ""
    $logLines = Get-Content $enumLogPath -Encoding UTF8
    foreach ($line in $logLines) {
        $color = 'Gray'
        if ($line -match '^\[OK\]')    { $color = 'Green' }
        if ($line -match '^\[FAIL\]')  { $color = 'Red' }
        if ($line -match '^\[DEBUG\]') { $color = 'DarkGray' }
        if ($line -match $TaskName)    { $color = 'Yellow' }
        Write-Host "    $line" -ForegroundColor $color
    }

    # Check if the target task was visible
    $taskVisible = $logLines | Where-Object { $_ -match "Direct GetTask.*succeeded" }
    $taskInList  = $logLines | Where-Object { $_ -match "Name\s*:\s*$TaskName" }
    Write-Host ""
    if ($taskVisible) {
        Pass "$RunnerUser CAN directly access '$TaskName' via COM GetTask()"
    } else {
        Fail "$RunnerUser CANNOT directly access '$TaskName' via COM GetTask()"
    }
    if ($taskInList) {
        Pass "$RunnerUser CAN see '$TaskName' in folder enumeration"
    } else {
        Warn "$RunnerUser CANNOT see '$TaskName' in folder enumeration"
    }
} else {
    Fail "No log file produced - the enumeration task may have failed to start"
    $stderrLog = Join-Path $LabDir 'task_enum_stderr.log'
    if (Test-Path $stderrLog) {
        Warn "stderr/stdout capture from cmd.exe wrapper:"
        Get-Content $stderrLog -Encoding UTF8 | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkYellow }
    } else {
        Warn "No stderr log either - cmd.exe likely never launched"
        Warn "Check that $RunnerUser has SeBatchLogonRight and the password is correct"
    }
}

# Clean up
Remove-Item $enumScriptPath -Force -ErrorAction SilentlyContinue
Remove-Item $enumLogPath -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $LabDir 'task_enum_stderr.log') -Force -ErrorAction SilentlyContinue

# ══════════════════════════════════════════════════════════════════════════
#  STEP 2: Task definition file ACL
# ══════════════════════════════════════════════════════════════════════════
$taskFile = Join-Path "$env:WINDIR\System32\Tasks" $TaskName
Dump-Acl -Path $taskFile -Label "Task Definition File ($TaskName)" -TargetSid $runnerSid

# Summarise what SharpPrivHound would infer for PHUser1 on the task file
Banner "SharpPrivHound edge prediction for PHUser1 on task file"
if (Test-Path $taskFile) {
    $acl = Get-Acl -Path $taskFile
    $phUser1Rights = 0
    foreach ($rule in $acl.Access) {
        $sid = $null
        try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
        if ($sid -eq $runnerSid -and $rule.AccessControlType -eq 'Allow') {
            $phUser1Rights = $phUser1Rights -bor $rule.FileSystemRights.value__
        }
    }

    Debug "Combined allowed rights mask for PHUser1: 0x{0:X8}" -f $phUser1Rights

    $hasWriteData  = ($phUser1Rights -band 0x00000002) -ne 0
    $hasWriteDAC   = ($phUser1Rights -band 0x00040000) -ne 0
    $hasWriteOwner = ($phUser1Rights -band 0x00080000) -ne 0
    $hasGenericAll = ($phUser1Rights -band 0x10000000) -ne 0

    Info "Edge analysis (task file):"
    if ($hasWriteData -or $hasGenericAll) {
        Pass "PHCanChangeTaskRunAs     - PHUser1 has WriteData => can rewrite task XML"
        Pass "PHCanChangeTaskActions   - PHUser1 has WriteData => can rewrite task actions"
        Pass "PHCanChangeTaskSettings  - PHUser1 has WriteData => can rewrite task settings"
    } else {
        Debug "PHCanChangeTaskRunAs/Actions/Settings - NO (no WriteData)"
    }

    if ($hasWriteDAC -or $hasGenericAll) {
        Pass "PHCanChangeTaskACL       - PHUser1 has WRITE_DAC => can change task ACL"
    } else {
        Debug "PHCanChangeTaskACL       - NO (no WRITE_DAC)"
    }

    if ($hasWriteOwner -or $hasGenericAll) {
        Pass "PHCanTakeTaskOwnership   - PHUser1 has WRITE_OWNER => can take task ownership"
    } else {
        Debug "PHCanTakeTaskOwnership   - NO (no WRITE_OWNER)"
    }
} else {
    Fail "Task file not found at $taskFile"
}

# ══════════════════════════════════════════════════════════════════════════
#  STEP 3: Task binary ACL
# ══════════════════════════════════════════════════════════════════════════
$taskBinary = Join-Path $LabDir 'vulntask.exe'
Dump-Acl -Path $taskBinary -Label "Task Binary (vulntask.exe)" -TargetSid $runnerSid

Banner "SharpPrivHound edge prediction for PHUser1 on task binary"
if (Test-Path $taskBinary) {
    $acl = Get-Acl -Path $taskBinary
    $phUser1BinRights = 0
    foreach ($rule in $acl.Access) {
        $sid = $null
        try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
        if ($sid -eq $runnerSid -and $rule.AccessControlType -eq 'Allow') {
            $phUser1BinRights = $phUser1BinRights -bor $rule.FileSystemRights.value__
        }
    }

    Debug "Combined allowed rights mask for PHUser1: 0x{0:X8}" -f $phUser1BinRights

    $hasBinWrite = ($phUser1BinRights -band 0x00000002) -ne 0
    $hasBinAll   = ($phUser1BinRights -band 0x10000000) -ne 0

    if ($hasBinWrite -or $hasBinAll) {
        Pass "PHCanWriteTaskBinary     - PHUser1 has WriteData on binary"
    } else {
        Debug "PHCanWriteTaskBinary     - NO (no WriteData on binary)"
    }

    # Also check via broad group membership (Users group)
    Info "Checking if PHUser1 inherits write via Users group (S-1-5-32-545)..."
    $usersGroupWrite = $false
    foreach ($rule in $acl.Access) {
        $sid = $null
        try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
        if ($sid -eq 'S-1-5-32-545' -and $rule.AccessControlType -eq 'Allow') {
            $mask = $rule.FileSystemRights.value__
            if (($mask -band 0x00000002) -ne 0) { $usersGroupWrite = $true }
        }
    }
    if ($usersGroupWrite) {
        Warn "Users group has WriteData on binary - PHUser1 would inherit this!"
    } else {
        Debug "Users group does NOT have WriteData on binary (as expected)"
    }
} else {
    Fail "Task binary not found at $taskBinary"
}

# ══════════════════════════════════════════════════════════════════════════
#  STEP 4: Summary
# ══════════════════════════════════════════════════════════════════════════
Banner "SUMMARY: PHUser1 access rights on $TaskName"

$summary = [ordered]@{}

# Task file rights
if (Test-Path $taskFile) {
    $acl = Get-Acl -Path $taskFile
    $mask = 0
    foreach ($rule in $acl.Access) {
        $sid = $null
        try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
        if ($sid -eq $runnerSid -and $rule.AccessControlType -eq 'Allow') {
            $mask = $mask -bor $rule.FileSystemRights.value__
        }
    }
    $summary['TaskFile_ReadData']     = ($mask -band 0x01) -ne 0
    $summary['TaskFile_WriteData']    = ($mask -band 0x02) -ne 0
    $summary['TaskFile_Execute']      = ($mask -band 0x20) -ne 0
    $summary['TaskFile_WRITE_DAC']    = ($mask -band 0x00040000) -ne 0
    $summary['TaskFile_WRITE_OWNER']  = ($mask -band 0x00080000) -ne 0
    $summary['TaskFile_GenericAll']   = ($mask -band 0x10000000) -ne 0
}

# Binary rights
if (Test-Path $taskBinary) {
    $acl = Get-Acl -Path $taskBinary
    $mask = 0
    foreach ($rule in $acl.Access) {
        $sid = $null
        try { $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch {}
        if ($sid -eq $runnerSid -and $rule.AccessControlType -eq 'Allow') {
            $mask = $mask -bor $rule.FileSystemRights.value__
        }
    }
    $summary['Binary_ReadData']    = ($mask -band 0x01) -ne 0
    $summary['Binary_WriteData']   = ($mask -band 0x02) -ne 0
    $summary['Binary_Execute']     = ($mask -band 0x20) -ne 0
    $summary['Binary_WRITE_DAC']   = ($mask -band 0x00040000) -ne 0
    $summary['Binary_WRITE_OWNER'] = ($mask -band 0x00080000) -ne 0
}

# Expected SharpPrivHound edges for PHUser1
$summary['Edge_PHCanTakeTaskOwnership'] = $summary['TaskFile_WRITE_OWNER'] -eq $true
$summary['Edge_PHCanChangeTaskRunAs']   = $summary['TaskFile_WriteData'] -eq $true
$summary['Edge_PHCanChangeTaskActions'] = $summary['TaskFile_WriteData'] -eq $true
$summary['Edge_PHCanChangeTaskACL']     = $summary['TaskFile_WRITE_DAC'] -eq $true
$summary['Edge_PHCanWriteTaskBinary']   = $summary['Binary_WriteData'] -eq $true

Write-Host ""
foreach ($kv in $summary.GetEnumerator()) {
    $color = if ($kv.Value) { 'Green' } else { 'DarkGray' }
    $icon  = if ($kv.Value) { '[YES]' } else { '[ - ]' }
    Write-Host ("  {0} {1,-35} = {2}" -f $icon, $kv.Key, $kv.Value) -ForegroundColor $color
}

# Per the lab setup, PHUser1 should have: RX + WRITE_OWNER on the task file,
# and NO direct write on the binary (that's PHUser3).
Write-Host ""
Info "Expected for PHUser1 per Setup-Lab.ps1:"
Info "  Task file: RX + WRITE_OWNER  =>  PHCanTakeTaskOwnership = True"
Info "  Task file: NO WriteData      =>  PHCanChangeTask* = False"
Info "  Task file: NO WRITE_DAC      =>  PHCanChangeTaskACL = False"
Info "  Binary:    NO WriteData      =>  PHCanWriteTaskBinary = False"
Write-Host ""

$expectedPass = (
    $summary['Edge_PHCanTakeTaskOwnership'] -eq $true -and
    $summary['Edge_PHCanChangeTaskRunAs']   -eq $false -and
    $summary['Edge_PHCanChangeTaskACL']     -eq $false -and
    $summary['Edge_PHCanWriteTaskBinary']   -eq $false
)

if ($expectedPass) {
    Pass "PHUser1 access rights match expected lab configuration"
} else {
    Fail "PHUser1 access rights do NOT match expected lab configuration"
}

Write-Host "`nDone." -ForegroundColor Green
