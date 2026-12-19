---
name: lab-scenario1-runner
description: Run SharpPrivHound scenario 1 end to end in the LAB at 192.168.36.142, including HTTP staging, WinRM preflight, lab setup, scenario execution, artifact collection, and cleanup diagnostics.
---

# LAB Scenario 1 Runner

Use this skill when asked to run `tests/scenarios/scenario1` against the SharpPrivHound LAB.

## Fixed topology

- LAB: `192.168.36.142`
- Host HTTP gateway used by the LAB: `192.168.36.1:5000`
- Host repository: SharpPrivHound repository root
- WinRM credential:
  - User: `desktop-6h5k57j\user`
  - Password: `user`
- LAB executable: `C:\Users\user\Desktop\SharpPriv.exe`
- Remote staging directory: `C:\ph_scenario1`

Do not run arbitrary commands in the LAB. Use only the scenario scripts and the read-only diagnostics below.

## 1. Run on the host

From a PowerShell session in the repository root:

```powershell
Set-Location 'C:\Users\OrangeUser\Desktop\Dektop\comp2\SharpPrivHound'
python -m http.server 5000
```

Keep that server running until staging is complete. The server must be reachable through the host interface used by the LAB (normally `192.168.36.1:5000`). Confirm with a separate PowerShell session:

```powershell
$lab = '192.168.36.142'
$sec = ConvertTo-SecureString 'user' -AsPlainText -Force
$cred = [pscredential]::new('desktop-6h5k57j\user', $sec)

Invoke-Command -ComputerName $lab -Credential $cred -Authentication Negotiate -ScriptBlock {
    hostname
    whoami
    Test-NetConnection -ComputerName '192.168.36.1' -Port 5000 |
        Select-Object ComputerName, RemoteAddress, TcpTestSucceeded
    Test-Path 'C:\Users\user\Desktop\SharpPriv.exe'
}
```

The remote session must report the LAB hostname, an administrator identity, `TcpTestSucceeded=True`, and the executable path as `True`.

## 2. Stage scenario scripts

Download scripts using the host HTTP server. Avoid `C:\test\test`-style string escaping mistakes and use `C:/ph_scenario1` consistently.

```powershell
$lab = '192.168.36.142'
$sec = ConvertTo-SecureString 'user' -AsPlainText -Force
$cred = [pscredential]::new('desktop-6h5k57j\user', $sec)

Invoke-Command -ComputerName $lab -Credential $cred -Authentication Negotiate -ScriptBlock {
    $dir = 'C:/ph_scenario1'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null

    $base = 'http://192.168.36.1:5000/tests/scenarios/scenario1'
    foreach ($name in 'Setup-Lab.ps1', 'Run-Scenario.ps1', 'Set-TearDownLab.ps1') {
        Invoke-WebRequest -UseBasicParsing `
            -Uri "$base/$name" `
            -OutFile (Join-Path $dir $name)
    }

    Get-ChildItem $dir |
        Select-Object Name, Length |
        Format-Table -AutoSize
}
```

All three downloads must succeed and have non-zero lengths.

## 3. Run setup and scenario

Run setup directly first, then run the end-to-end scenario driver. `Run-Scenario.ps1` itself performs setup, so this intentionally exercises both entry points requested for scenario 1.

```powershell
$lab = '192.168.36.142'
$sec = ConvertTo-SecureString 'user' -AsPlainText -Force
$cred = [pscredential]::new('desktop-6h5k57j\user', $sec)

Invoke-Command -ComputerName $lab -Credential $cred -Authentication Negotiate -ScriptBlock {
    Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

    & 'C:/ph_scenario1/Setup-Lab.ps1'
    if ($LASTEXITCODE -ne $null -and $LASTEXITCODE -ne 0) {
        throw "Setup-Lab.ps1 failed with exit code $LASTEXITCODE"
    }

    & 'C:/ph_scenario1/Run-Scenario.ps1' `
        -ExePath 'C:\Users\user\Desktop\SharpPriv.exe'
}
```

PowerShell scripts do not reliably set `$LASTEXITCODE`; the important success/failure signal is `SETUP_OK` from setup and the scenario verdict printed by `Run-Scenario.ps1`.

If setup or run throws, stop and capture the remote exception rather than continuing to cleanup or reporting success.

## 4. Expected result

A successful scenario should print `PHLabRun` launch status, a PASS verdict, and artifacts under `C:\Users\user\AppData\Local\Temp\ph_scenario1`.

The scenario pass requires:

- `ServiceNodePresent=True`
- `PrivEdge_From_PHUser2=True`
- `PHUser3_CanWriteBinary=True`
- `Runner_Has_No_Access=True`
- `RunsAsSystemEdge=True`
- `Pass=True`

Do not mark the run successful solely because `Run-Scenario.ps1` reached teardown.

## 5. Collect artifacts

After `Run-Scenario.ps1` returns:

```powershell
$lab = '192.168.36.142'
$sec = ConvertTo-SecureString 'user' -AsPlainText -Force
$cred = [pscredential]::new('desktop-6h5k57j\user', $sec)

Invoke-Command -ComputerName $lab -Credential $cred -Authentication Negotiate -ScriptBlock {
    $dir = 'C:\Users\user\AppData\Local\Temp\ph_scenario1'
    Get-ChildItem $dir -Force |
        Select-Object Name, Length, LastWriteTime |
        Format-Table -AutoSize

    if (Test-Path (Join-Path $dir 'verdict.json')) {
        Get-Content (Join-Path $dir 'verdict.json') -Raw
    }
    if (Test-Path (Join-Path $dir 'privhound.log')) {
        Get-Content (Join-Path $dir 'privhound.log') -Tail 80
    }
}
```

## 6. Crash diagnostics

If no `privhound.json` is produced and `Run-Scenario.ps1` reports a scheduled-task result such as `0xC0000005`, treat the run as failed. Inspect Application Error and Windows Error Reporting events:

```powershell
$lab = '192.168.36.142'
$sec = ConvertTo-SecureString 'user' -AsPlainText -Force
$cred = [pscredential]::new('desktop-6h5k57j\user', $sec)

Invoke-Command -ComputerName $lab -Credential $cred -Authentication Negotiate -ScriptBlock {
    Get-WinEvent -FilterHashtable @{
        LogName = 'Application'
        StartTime = (Get-Date).AddMinutes(-30)
    } -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -in 1000, 1001 } |
        Sort-Object TimeCreated -Descending |
        Select-Object -First 10 TimeCreated, Id, ProviderName, Message |
        Format-List
}
```

Also verify that the executable is accessible to `PHUser1` and that `C:\PHLab` was cleaned up after the driver:

```powershell
$lab = '192.168.36.142'
$sec = ConvertTo-SecureString 'user' -AsPlainText -Force
$cred = [pscredential]::new('desktop-6h5k57j\user', $sec)

Invoke-Command -ComputerName $lab -Credential $cred -Authentication Negotiate -ScriptBlock {
    Get-Item 'C:\Users\user\Desktop\SharpPriv.exe' |
        Select-Object FullName, Length, LastWriteTime
    Test-Path 'C:\PHLab'
    Get-ScheduledTask -TaskName 'PHLabRun' -ErrorAction SilentlyContinue |
        Select-Object TaskName, State
}
```

Do not claim "entire chain without error" when `SharpPriv.exe` crashes. This skill must expose the crash and return failure; modifying or replacing the executable is outside scenario-script automation. A .NET CLR access violation can indicate an executable/runtime defect and should be assigned to the SharpPrivHound executable for fixing and a clean rebuild before rerunning.

## 7. Failure checklist

Stop and report one of these when applicable:

1. HTTP server is not running or the LAB cannot reach `192.168.36.1:5000`.
2. `SharpPriv.exe` is missing or unreadable by LAB users.
3. Script download has zero length or 404 content.
4. Setup did not print `SETUP_OK`.
5. Scenario did not produce `privhound.json`.
6. Scheduled task exits `0xC0000005` or another non-success result.
7. Verdict values do not match the expected PASS table.

Keep teardown/cleanup failures explicit. Re-run only after the underlying prerequisite or executable crash is resolved.
