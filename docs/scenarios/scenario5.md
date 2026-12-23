# Scenario 5 - Process DLL Sideloading

Validates writable process base directories and missing loaded-DLL candidates.

## LAB setup

The setup script must be run with elevated privileges. It creates one standard
runner and starts two sleeping .NET console processes under that account:

| Identity | Password in the harness | LAB access |
|---|---|---|
| `PHUser1` | `PHl@b-9f3K-2025!` | Batch logon; Modify in the writable positive-control directory |

Setup creates:

| Process | Executable | Base-directory ACL | Expected |
|---|---|---|---|
| `ph_vulnproc` | `C:\PHLab5\WritableProc\ph_vulnproc.exe` | SYSTEM/Admins Full; Users RX; `PHUser1` Modify | Positive control |
| `ph_safeproc` | `C:\PHLab5\LockedProc\ph_safeproc.exe` | SYSTEM/Admins Full; Users RX; no `PHUser1` write | Negative control |

Both directories disable inheritance. Setup compiles a minimal .NET console
application that sleeps for five minutes, copies it to the two directories,
and launches each executable through a Limited scheduled task running as
`PHUser1`.

Both processes are required to become visible before setup completes. The
collector is expected to detect missing/native modules from the writable process
directory while excluding the identical read-only process.

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario5\Setup-Lab.ps1
```

The setup must print `SETUP_OK` with both executable paths and show both process
names as running.

## Run SharpPrivHound

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 5
.\build-and-deploy.ps1 -RunAsScenario -Scenario 5 -SkipTeardown   # leave the lab standing
```

Manual LAB run:

```powershell
SharpPriv.exe -M Processes -OutputPath privhound.json -NoCredTest
```

## Findings

- `PHProcess` for the writable-directory process.
- `writable_base_path=true`.
- `hijackable_dll` naming the missing module.
- `PHCanSideload` edge from `PHUser1`.
- No finding for the read-only negative-control process.

Artifacts: `tests/scenarios/scenario5/Setup-Lab.ps1`,
`Run-Scenario.ps1`, `Set-TearDownLab.ps1`, and `Lab-Results.md`.
