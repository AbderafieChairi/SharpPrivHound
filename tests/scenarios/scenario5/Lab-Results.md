# Scenario 5 — Process DLL Sideloading (Processes Collector)

Validates that `ProcessCollector` (`-M Processes`), run as the low-privilege user
**PHUser1**, detects every unprivileged DLL-hijack method against a process whose
application directory it controls — **shadowing** a non-`KnownDLLs` DLL that
currently resolves to System32, and **overwriting** a writable DLL resident in the
app dir — attributes the process **owner**, and does **not** flag an identical
process running from a read-only directory (negative control).

## What the collector checks

| Check | Description | Node/Edge/Finding |
|---|---|---|
| Base-dir writability | Enumerates `Process.GetProcesses()`; computes an unprivileged *plant trustee* for the base dir via the SID-based `AclHelpers.GetWritableTargetReason` (**not** the token-based `TestWritableAcl`, which over-reports on a filtered-admin token) | Gates shadow candidates |
| Module filtering | Enumerates `proc.Modules`, skips only `HKLM\...\KnownDLLs` and the process's own image | System32-resolved modules are **kept** — they are the prime shadow targets |
| Shadow (search-order) | Module is absent from the writable app dir → a planted copy wins the search order | `hijack_methods` contains `shadow` |
| Overwrite | Module is resident in the app dir and that file is unprivileged-writable | `hijack_methods` contains `overwrite` |
| Owner attribution | `OpenProcessToken` → owner SID; classifies `runs_as_current_user` / `owner_privileged` / `owner_unknown` | severity `LOW` for self-owned non-priv, else `HIGH`; `PHExecutesAs` → SYSTEM when owner is confirmed SYSTEM |
| Node / edge / finding | One `PHProcess` node per vulnerable process (lists all hijackable DLLs) | `PHProcess`, `PHCanSideload` (`mitre: T1574.002`), `ProcHijack` |

> **Model limitation (documented, not a bug):** a loaded-module scan can only
> introspect processes whose token the scanner may open — in a pure low-privilege
> context, essentially its own. Privileged processes a low-priv user cannot open
> are audited through the Service and Task **binary/directory** analysis in their
> collectors, not here. This scenario therefore demonstrates the three methods and
> owner attribution against self-accessible processes; the `PHExecutesAs`→SYSTEM
> edge fires only where a SYSTEM owner is actually readable.

## Lab topology

| Component | Details |
|---|---|
| `PHUser1` (runner) | Low-priv local user granted `SeBatchLogonRight`, runs tasks as `Limited` |
| `C:\PHLab5\WritableProc\ph_vulnproc.exe` | Sleeping .NET console stub launched as `PHUser1` (`PHProcVuln5`); `PHUser1` has Modify on `WritableProc` |
| `C:\PHLab5\LockedProc\ph_safeproc.exe` | Identical sleeping .NET console stub launched as `PHUser1` (`PHProcSafe5`); `LockedProc` has inheritance disabled and `Users` (`*S-1-5-32-545`) RX only |
| `phnative.dll` | A real System32 DLL (copy of `winhttp.dll`) staged in **both** dirs; the stub `LoadLibrary`s it — the **overwrite** target (writable in `WritableProc`, read-only in `LockedProc`) |
| Scan execution | `SharpPriv.exe -M Processes -OutputPath privhound.json -NoCredTest` run as `PHUser1` via `PHLabRun5` scheduled task |

Each stub calls `LoadLibrary("winhttp.dll")` (a non-`KnownDLLs` DLL that resolves
to System32 and is absent from the app dir → **shadow** target) and
`LoadLibrary(<dir>\phnative.dll)` (resident in the app dir → **overwrite** target).
In `WritableProc` both are hijackable by `PHUser1`; in the locked `LockedProc` the
base dir is not writable and `phnative.dll` is read-only, so neither fires.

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
| `VulnProc_ShadowMethod` | `True` (`winhttp.dll`) | Yes |
| `VulnProc_OverwriteMethod` | `True` (`phnative.dll`) | Yes |
| `VulnProc_OwnerAttributed` | `True` (owner SID + `runs_as_current_user`) | Yes |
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
  VulnProc_ShadowMethod        = True
  VulnProc_OverwriteMethod     = True
  VulnProc_OwnerAttributed     = True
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
- `VulnProc_SingleNode = True` confirms one `PHProcess` node per vulnerable
  process; all hijackable DLLs for that process are listed in `hijackable_dlls` /
  `hijackable_dll_count` on that single node (the old one-finding-per-process
  `break` was removed).
- `VulnProc_ShadowMethod` + `VulnProc_OverwriteMethod` confirm both vectors fire:
  the System32-resolved `winhttp.dll` is now detected as a shadow target (the old
  collector wrongly **excluded** every System32-loaded module), and the resident
  writable `phnative.dll` is detected as an overwrite target.
- `VulnProc_OwnerAttributed` confirms the owner SID is read and the process is
  classified `runs_as_current_user=true` (self-owned, so severity `LOW` — no
  privilege boundary crossed).
- `TotalProcessNodes = 2` is now deterministic: `ph_vulnproc.exe` plus
  `SharpPriv.exe` itself (staged in the `PHUser1`-writable `C:\PHLab5`). The
  previous non-deterministic "one other process" was an `TestWritableAcl`
  false positive, removed by switching to the SID-based writability check.
- Teardown runs inside `try { ... } finally { ... }` in `Run-Scenario.ps1` so lab
  state is cleaned up even if verification fails.
