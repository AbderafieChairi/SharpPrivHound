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
| Instance creation / squatting | DACL grants low-priv `FILE_CREATE_PIPE_INSTANCE` (0x0004) | `PHCanCreatePipeInstance` (current user + per user) + `NamedPipeSquat` finding |
| Server process identification | Process name heuristic + known SYSTEM pipe list | `PHPipeServer` + `PHServes` |
| Privilege chain | Pipe served by SYSTEM → impersonation → SYSTEM token | `PHRunsAs` |

### Named pipe instance creation / squatting

Beyond writing to an already-existing pipe, a pipe whose DACL grants an unprivileged
principal the `FILE_CREATE_PIPE_INSTANCE` right (value `0x0004` in the access mask;
`PipeAccessRights::CreateNewInstance`) lets a low-priv user create an *additional
instance* of that pipe name — or pre-create it before the real service does. A
privileged client that then connects to the attacker-controlled instance can be
impersonated via `ImpersonateNamedPipeClient`. This is distinct from the
write-to-existing-pipe path and is surfaced as the `PHCanCreatePipeInstance` edge and
the `NamedPipeSquat` finding (HIGH when a privileged server is present, else MEDIUM).

## Lab topology

| Component | Details |
|---|---|
| `PHUser1` (runner) | Low-priv, runs SharpPrivHound via batch logon |
| `PHUser2` (pipe writer) | Low-priv, granted explicit `ReadWrite` on the write pipe |
| `CustomVulnPipe` | Write pipe created by a SYSTEM scheduled task |
| `CustomVulnPipe` DACL | SYSTEM=Full, Admins=Full, Users=ReadWrite, PHUser2=ReadWrite |
| `PHSquatPipe` | Squat pipe created by the same SYSTEM task |
| `PHSquatPipe` DACL | SYSTEM=Full, Admins=Full, Users=CreateNewInstance+ReadPermissions (no write) |
| Pipe server | PowerShell script running as SYSTEM via `schtasks /ru SYSTEM` |

The pipe server is a PowerShell script (`Start-PipeServer.ps1`) that creates both
`\\.\pipe\CustomVulnPipe` and `\\.\pipe\PHSquatPipe` using `NamedPipeServerStream`
with custom `PipeSecurity` DACLs and holds them open for up to 5 minutes. The squat
pipe grants the Users group only `CreateNewInstance` (`FILE_CREATE_PIPE_INSTANCE`,
0x0004) plus `ReadPermissions` — specifically exercising the instance-creation path
without full write access.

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
| `SquatPipe_NodePresent` | `True` | Yes |
| `CanCreatePipeInstance_Edge` | `True` | Yes |
| `SquatFinding` | `True` | Yes |
| `TotalPipeNodes` | `>= 2` | - |
| `TotalWritePipeEdges` | `>= 1` | - |
| `TotalCreateInstanceEdges` | `>= 1` | - |
| `Pass` | `True` | Yes |

The three squat checks (`SquatPipe_NodePresent`, `CanCreatePipeInstance_Edge`,
`SquatFinding`) are deterministic — they depend only on the squat pipe's DACL, not on
process heuristics — so they are folded into the required `Pass` criteria.

## Actual run

**PASS** — LAB `192.168.36.142` (DESKTOP-6H5K57J), SharpPriv.exe run as PHUser1
via `-M NamedPipes`. Both the write-pipe path and the new squat path pass:

```text
=== SCENARIO 4 VERDICT (named pipes) ===
  PipeNode_Present             = True
  PipeNode_HasSddl             = True
  Impersonate_Edge             = True
  RunsAs_Edge                  = True
  PipeUser_NodePresent         = True
  PipeUser_WritePipe           = True
  PipeServer_NodePresent       = True
  PipeServer_ServesEdge        = True
  TotalPipeNodes               = 18
  TotalWritePipeEdges          = 72
  SquatPipe_NodePresent        = True     <-- PHSquatPipe found
  CanCreatePipeInstance_Edge   = True     <-- PHCanCreatePipeInstance edge
  SquatFinding                 = True     <-- NamedPipeSquat finding
  TotalCreateInstanceEdges     = 13
  Pass                         = True
```

The squat pipe was flagged with `BUILTIN\Users:CreatePipeInstance` and a SYSTEM
server; the create-instance detection also independently flagged real system
pipes (`wkssvc`, `vgauth-service`, `efsrpc`), confirming the primitive works
beyond the seeded control.

> **DACL note:** the squat pipe grants Users `CreateNewInstance + ReadAttributes
> + ReadPermissions` (no `ReadData`/write). `ReadAttributes` + `ReadPermissions`
> are required so the low-priv runner can OPEN the pipe (the collector's SDDL read
> requests `READ_CONTROL | FILE_READ_ATTRIBUTES`); without `ReadAttributes` the
> pipe is dropped before analysis and the squat ACE is never seen.

## Notes / correctness checks

- The pipe server runs as SYSTEM so the `PHRunsAs` edge connects the pipe to
  the SYSTEM target node. The `PHPipeServer` node is created only when the
  process can be matched heuristically (process name contains pipe name or
  vice versa), or when the pipe name is in the known-SYSTEM list.
- The DACL grants `ReadWrite` to the Users group (S-1-5-32-545), which is a
  broad low-priv group. This means every non-admin local user gets a
  `PHCanWritePipe` edge, not just PHUser2. PHUser2 also has an explicit ACE.
- The pipe server self-terminates after 5 minutes. Teardown kills any lingering
  process and removes the scheduled task. Both `CustomVulnPipe` and `PHSquatPipe`
  are served by that single SYSTEM process, so no extra teardown is required for the
  squat pipe — stopping the task disposes both.
- `PHSquatPipe` grants the Users group `CreateNewInstance` (0x0004) only. Because that
  bit is `AppendData` on files, the analyzer also records it in `LowPrivAces` (so a
  `PHCanImpersonatePipe`/`PHCanWritePipe` edge may appear too), but the distinct
  `PHCanCreatePipeInstance` edge and `NamedPipeSquat` finding are what specifically
  model the squatting technique.
- Cross-user attribution and PipeServer detection are optional in the pass
  criteria since they depend on process enumeration heuristics that may not
  always resolve correctly from a batch-logon context.
