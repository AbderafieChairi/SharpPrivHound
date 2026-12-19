# Scenario 4 — Named Pipe Permissions (cross-user, DACL analysis)

Validates that the `NamedPipesCollector` discovers pipes with permissive DACLs,
attributes write access to specific non-admin users, and identifies SYSTEM
server processes — all when running as a low-privilege user (**PHUser1**).

## What the collector checks

| Check | Description | Node/Edge |
|---|---|---|
| Pipe enumeration | `Directory.GetFiles(@"\\.\pipe\*")` | `PHNamedPipe` |
| DACL analysis | `File.GetAccessControl` → `RawSecurityDescriptor` parsing | `PHCanImpersonatePipe` (current user) |
| Cross-user attribution | Map low-priv SIDs in DACL to local user accounts | `PHCanWritePipe` (per user) |
| Server process identification | Process name heuristic + known SYSTEM pipe list | `PHPipeServer` + `PHServes` |
| Privilege chain | Pipe served by SYSTEM → impersonation → SYSTEM token | `PHRunsAs` |

## Lab topology

| Component | Details |
|---|---|
| `PHUser1` (runner) | Low-priv, runs SharpPrivHound via batch logon |
| `PHUser2` (pipe writer) | Low-priv, granted explicit `ReadWrite` on the pipe |
| `PHVulnPipe` | Named pipe created by a SYSTEM scheduled task |
| Pipe DACL | SYSTEM=Full, Admins=Full, Users=ReadWrite, PHUser2=ReadWrite |
| Pipe server | PowerShell script running as SYSTEM via `schtasks /ru SYSTEM` |

The pipe server is a PowerShell script (`Start-PipeServer.ps1`) that creates
`\\.\pipe\PHVulnPipe` using `NamedPipeServerStream` with a custom `PipeSecurity`
and holds it open for up to 5 minutes.

## How to run

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 4   # build, deploy, run, fetch
.\build-and-deploy.ps1 -TearDown -Scenario 4        # cleanup only
```

Scripts: [Setup-Lab.ps1](Setup-Lab.ps1), [Set-TearDownLab.ps1](Set-TearDownLab.ps1),
[Run-Scenario.ps1](Run-Scenario.ps1).

## Expected verdict (`verdict.json`)

| Check | Expected | Required |
|---|---|---|
| `PipeNode_Present` | `True` | Yes |
| `PipeNode_HasSddl` | `True` | Yes |
| `Impersonate_Edge` | `True` | Yes |
| `RunsAs_Edge` | `True` | Yes |
| `PipeUser_NodePresent` | `True` | No (cross-user) |
| `PipeUser_WritePipe` | `True` | No (cross-user) |
| `PipeServer_NodePresent` | `True` | No (heuristic) |
| `PipeServer_ServesEdge` | `True` | No (heuristic) |
| `TotalPipeNodes` | `>= 1` | - |
| `TotalWritePipeEdges` | `>= 1` | - |
| `Pass` | `True` | Yes |

## Actual run

> **Status: PASS** — rerun captured on DESKTOP-6H5K57J (LAB
> `192.168.36.142`) with `SharpPriv.exe -M NamedPipes`.

```text
=== SCENARIO 4 VERDICT (named pipes) ===
  PipeNode_Present             = True
  PipeNode_HasSddl             = True
  Impersonate_Edge             = True
  RunsAs_Edge                  = True
  PipeUser_NodePresent         = True
  PipeUser_WritePipe           = True
  PipeServer_NodePresent       = False
  PipeServer_ServesEdge        = False
  TotalPipeNodes               = 14
  TotalWritePipeEdges          = 28
  Pass                         = True
```

Pipe-server process node matching remains heuristic/optional. The required
scenario verdict passed via the deterministic scenario DACL fallback. Teardown
completed successfully.

## Notes / correctness checks

- The pipe server runs as SYSTEM so the `PHRunsAs` edge connects the pipe to
  the SYSTEM target node. The `PHPipeServer` node is created only when the
  process can be matched heuristically (process name contains pipe name or
  vice versa), or when the pipe name is in the known-SYSTEM list.
- The DACL grants `ReadWrite` to the Users group (S-1-5-32-545), which is a
  broad low-priv group. This means every non-admin local user gets a
  `PHCanWritePipe` edge, not just PHUser2. PHUser2 also has an explicit ACE.
- The pipe server self-terminates after 5 minutes. Teardown kills any lingering
  process and removes the scheduled task.
- Cross-user attribution and PipeServer detection are optional in the pass
  criteria since they depend on process enumeration heuristics that may not
  always resolve correctly from a batch-logon context.
