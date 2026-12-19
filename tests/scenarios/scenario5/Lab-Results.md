# Scenario 5 — Process DLL Sideloading (Processes Collector)

Validates that `ProcessCollector` (`-M Processes`) detects a running process
whose base directory is writable by the current low-privilege user (**PHUser1**)
and that loads a non-`KnownDLLs`, non-`System32` DLL missing from that base
directory, while **not** flagging an identical process running from a read-only
directory (negative control).

## What the collector checks

| Check | Description | Node/Edge/Finding |
|---|---|---|
| Process & base-dir ACL | Enumerates `Process.GetProcesses()`, checks `MainModule.FileName` and `AclHelpers.TestWritableAcl(basePath)` | Skips processes in non-writable dirs |
| Module filtering | Enumerates `proc.Modules`, skips `HKLM\...\KnownDLLs` and DLLs under `Environment.SystemDirectory` | Filters out non-hijackable system modules |
| Missing DLL check | Checks `!File.Exists(Path.Combine(basePath, moduleName))` (stops at first hit per process) | `PHProcess` (`process_id`, `executable_path`, `writable_base_path`, `hijackable_dll`) |
| Sideload edge | Links current user (`Environment.UserName`) to the vulnerable process | `PHCanSideload` (`mitre: T1574.002`) |
| Finding emission | Records high-severity sideloading finding | `ProcHijack` (`HIGH`) |

## Lab topology

| Component | Details |
|---|---|
| `PHUser1` (runner) | Low-priv local user granted `SeBatchLogonRight`, runs tasks as `Limited` |
| `C:\PHLab5\WritableProc\ph_vulnproc.exe` | Sleeping .NET console stub launched as `PHUser1` (`PHProcVuln5`); `PHUser1` has Modify on `WritableProc` |
| `C:\PHLab5\LockedProc\ph_safeproc.exe` | Identical sleeping .NET console stub launched as `PHUser1` (`PHProcSafe5`); `LockedProc` has inheritance disabled and `Users` (`*S-1-5-32-545`) RX only |
| Scan execution | `SharpPriv.exe -M Processes -OutputPath privhound.json -NoCredTest` run as `PHUser1` via `PHLabRun5` scheduled task |

Both stub executables load .NET Framework runtime/native-image DLLs outside
`C:\Windows\System32` and outside `KnownDLLs`, none of which exist in either
executable's directory.

## How to run

From the **host**:

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 5   # build, deploy, run, fetch
.\build-and-deploy.ps1 -TearDown -Scenario 5        # cleanup only
```

Or on the **LAB** (elevated, matching `lab-scenario1-runner`):

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario5\Setup-Lab.ps1
powershell -ExecutionPolicy Bypass -File C:\ph_scenario5\Run-Scenario.ps1 `
    -ExePath C:\Users\user\Desktop\SharpPriv.exe
```

Scripts: [Setup-Lab.ps1](Setup-Lab.ps1), [Set-TearDownLab.ps1](Set-TearDownLab.ps1),
[Run-Scenario.ps1](Run-Scenario.ps1).

## Expected verdict (`verdict.json`)

| Check | Expected | Required |
|---|---|---|
| `VulnProc_Running` | `True` | Yes |
| `SafeProc_Running` | `True` | Yes |
| `VulnProc_NodePresent` | `True` | Yes |
| `VulnProc_SingleNode` | `True` | Yes |
| `VulnProc_WritableBasePath` | `True` | Yes |
| `VulnProc_HasHijackableDll` | `True` | Yes |
| `VulnProc_HasPid` | `True` | Yes |
| `Runner_NodePresent` | `True` | Yes |
| `CanSideload_Edge` | `True` | Yes |
| `CanSideload_MitreValid` | `True` (`T1574.002`) | Yes |
| `Finding_ProcHijack` | `True` | Yes |
| `SafeProc_NotFlagged` | `True` | Yes |
| `TotalProcessNodes` | `>= 1` | - |
| `TotalSideloadEdges` | `>= 1` | - |
| `Pass` | `True` | Yes |

## Actual run

> **Status: PASS** — captured on `DESKTOP-6H5K57J` (LAB `192.168.36.142`) with
> `SharpPriv.exe -M Processes -OutputPath privhound.json -NoCredTest` (`SharpPrivHound v1.4.0 (C# Port)`).
> Artifacts in `C:\Users\user\AppData\Local\Temp\ph_scenario5\` (`privhound.json`, `privhound.log`, `verdict.json`).

```text
=== SCENARIO 5 VERDICT (process DLL sideloading) ===
  VulnProc_Running             = True
  SafeProc_Running             = True
  VulnProc_NodePresent         = True
  VulnProc_SingleNode          = True
  VulnProc_WritableBasePath    = True
  VulnProc_HasHijackableDll    = True
  VulnProc_HasPid              = True
  Runner_NodePresent           = True
  CanSideload_Edge             = True
  CanSideload_MitreValid       = True
  Finding_ProcHijack           = True
  SafeProc_NotFlagged          = True
  TotalProcessNodes            = 2
  TotalSideloadEdges           = 2
  Pass                         = True
```

Console log summary (`privhound.log`):

```text
  SharpPrivHound v1.4.0 (C# Port) - Windows PrivEsc -> BloodHound OpenGraph
  Target: DESKTOP-6H5K57J | User: DESKTOP-6H5K57J\PHUser1

  [i] Creating core nodes...
  [i] Checking for process DLL hijacking (sideloading)...
  [f] Found 2 process(es) vulnerable to DLL sideloading
  [w] Skipping LoginPaths
  [w] Skipping CrossUserPrivileges

  === COLLECTION COMPLETE ===
  [i] Nodes: 6 | Edges: 5 | Findings: 2
```

Teardown completed cleanly (`TEARDOWN_OK`): `C:\PHLab5`, `PHUser1` (and profile),
test processes (`ph_vulnproc`, `ph_safeproc`), and scheduled tasks (`PHLabRun5`,
`PHProcVuln5`, `PHProcSafe5`) were all removed.

## Notes / correctness checks

- `SafeProc_NotFlagged = True` confirms `ph_safeproc.exe` in `C:\PHLab5\LockedProc`
  produced zero `PHProcess` nodes and zero `ProcHijack` findings, proving the
  directory-writability gate prevents false positives on locked directories.
- `VulnProc_SingleNode = True` confirms `ProcessCollector` stops after the first
  hijackable module per process (`break`), emitting one `PHProcess` node per
  vulnerable process rather than one per loaded DLL.
- Two `PHProcess` nodes / `PHCanSideload` edges were recorded overall (`ph_vulnproc.exe`
  plus one other process running from a directory writable by `PHUser1`).
- Teardown runs inside `try { ... } finally { ... }` in `Run-Scenario.ps1` so lab
  state is cleaned up even if verification fails.
