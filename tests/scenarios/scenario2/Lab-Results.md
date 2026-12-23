# Scenario 2 — Weak Scheduled-Task Permissions (cross-user, granular)

Validates that SharpPrivHound, run as **PHUser1**, attributes each distinct task
right to the correct non-admin user, using explicit edge kinds.

## Why the rights map this way

A scheduled task's **RunAs, Actions and Settings all live in one definition
file**, so anyone who can *write that file's contents* can change all three —
they can't be separated by an ACL. Only three task rights are genuinely distinct:

| NTFS right | Capability | Edge(s) emitted |
|---|---|---|
| write content (`WriteData`/Modify) | rewrite RunAs + Actions + Settings | `PHCanChangeTaskRunAs`, `PHCanChangeTaskActions`, `PHCanChangeTaskSettings` |
| `WRITE_DAC` (ChangePermissions) | change the task ACL | `PHCanChangeTaskACL` |
| `WRITE_OWNER` (TakeOwnership) | take ownership | `PHCanTakeTaskOwnership` |
| write the task **binary** | replace the executable | `PHCanWriteTaskBinary` |
| write a `ComHandler` action's **server module** | replace/plant the COM DLL | `PHCanWriteTaskComHandler`, `PHCanPlantTaskComHandler` |
| write the `ComHandler` **CLSID registry key** | repoint the COM server | `PHCanHijackTaskComHandler` |

The collector audits a task whenever it runs as **any privileged principal**, not
only SYSTEM: `LOCAL`/`NETWORK SERVICE`, `Administrators`, or any local admin
account all qualify. A non-SYSTEM privileged RunAs gets its own target node and a
`PHRunsAs` edge to it (SYSTEM still maps to the shared `SYSTEM` target node).

## Lab topology

| User | Right granted | Expected edge(s) |
|---|---|---|
| `PHUser1` (runner) | `WRITE_OWNER` on task file | `PHCanTakeTaskOwnership` |
| `PHUser2` | `Modify` (content) on task file | `PHCanChangeTaskRunAs` + `…Actions` + `…Settings` |
| `PHUser3` | `Modify` on task **binary** (of both `PHVulnTask` and `PHVulnTaskAdmin`) | `PHCanWriteTaskBinary` |
| `PHUser4` | `WRITE_DAC` on task file | `PHCanChangeTaskACL` |
| `PHUser1` | `SetValue`/`CreateSubKey` on the ComHandler CLSID key | `PHCanHijackTaskComHandler` |
| `PHUser1` | `Modify` on `C:\PHLab2` (the missing COM DLL's parent) | `PHCanPlantTaskComHandler` |

Tasks exercised:

- `PHVulnTask` — runs as **SYSTEM**, `Exec` action, `/sc ONCE` (never triggered).
  Binary `C:\PHLab2\vulntask.exe` (a `cmd.exe` stub).
- `PHVulnTaskAdmin` — runs as **`PHAdmin`, a local admin (non-SYSTEM)**, `Exec`
  action. Binary `C:\PHLab2\vulntask_admin.exe`, writable by `PHUser3`. Proves
  that privileged-but-not-SYSTEM tasks are audited and get a distinct run-as node.
- `PHVulnTaskCom` — runs as **SYSTEM**, `ComHandler` action referencing CLSID
  `{b7a9f3e1-…}`. Its `InprocServer32` points at `C:\PHLab2\phcom.dll`, which is
  **missing** (plantable) and whose CLSID key is **writable by `PHUser1`**
  (hijackable).
- Task files, binaries and the Tasks dir also grant Users `RX` so the batch-logon
  runner can read their ACLs / XML.

> Note: per the chosen "distinct-right" model, `PHUser2` (content write) is what
> demonstrates the RunAs/Actions/Settings edges together — the file ACL cannot
> grant "change Actions only" vs "change RunAs only". `PHUser4` demonstrates the
> separable `WRITE_DAC` path, and `PHUser1` the `WRITE_OWNER` path.

## How to run

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 2   # build, deploy, run, fetch
.\build-and-deploy.ps1 -TearDown -Scenario 2        # cleanup only
```

Scripts: [Setup-Lab.ps1](Setup-Lab.ps1), [Set-TearDownLab.ps1](Set-TearDownLab.ps1),
[Run-Scenario.ps1](Run-Scenario.ps1).

## Expected verdict (`verdict.json`)

| Check | Expected |
|---|---|
| `TaskNodePresent` | `True` |
| `PHUser2_ChangeRunAs` | `True` |
| `PHUser2_ChangeActions` | `True` |
| `PHUser2_ChangeSettings` | `True` |
| `PHUser4_ChangeTaskACL` | `True` |
| `PHUser1_TakeTaskOwnership` | `True` |
| `PHUser3_WriteTaskBinary` | `True` |
| `RunsAsSystemEdge` | `True` |
| `AdminTaskNodePresent` | `True` |
| `PHUser3_WriteAdminTaskBin` | `True` |
| `AdminTaskRunsAsNonSystem` | `True` |
| `AdminTaskRunsAsEdge` | `True` |
| `ComTaskNodePresent` | `True` |
| `PHUser1_PlantComHandler` | `True` |
| `PHUser1_HijackComHandler` | `True` |
| `Pass` | `True` |

## Actual run

> **Status: PASS** — rerun captured on DESKTOP-6H5K57J (LAB
> `192.168.36.142`) with `SharpPriv.exe -M ScheduledTasks`. The task
> collector's supplementary on-disk scan supplied the lab tasks because the LAB
> runner could not be granted visibility through the task COM SDDL setter.
> 56 findings over 157 tasks / 83 targets — no cap hit, no System32 false
> positives.

```text
=== SCENARIO 2 VERDICT (scheduled task, cross-user) ===
  TaskNodePresent           = True
  PHUser2_ChangeRunAs       = True
  PHUser2_ChangeActions     = True
  PHUser2_ChangeSettings    = True
  PHUser4_ChangeTaskACL     = True
  PHUser1_TakeTaskOwnership = True
  PHUser3_WriteTaskBinary   = True
  RunsAsSystemEdge          = True
  AdminTaskNodePresent      = True
  PHUser3_WriteAdminTaskBin = True
  AdminTaskRunsAsNonSystem  = True
  AdminTaskRunsAsEdge       = True
  ComTaskNodePresent        = True
  PHUser1_PlantComHandler   = True
  PHUser1_HijackComHandler  = True
  Pass                      = True
```

## Notes / correctness checks

- Edges map to atomic NTFS rights in `AclHelpers.GetNonAdminWriteKinds`
  (`WriteData`→Content, `ChangePermissions`→Dacl, `TakeOwnership`→Owner), so a
  read-only ACE never produces a `PHCanChange*` edge.
- `PHUser1` (the runner) intentionally *does* hold a task right here
  (`WRITE_OWNER`) — unlike scenario 1, there is no "runner has no access" check.
- `PHVulnTask` uses `/sc ONCE /st 23:59` and is never triggered; the stub is a
  harmless `cmd.exe` copy.
- The ComHandler audit uses the SID-based `GetWritableTargetReason` /
  `GetUnprivWritableClsidKey`, **not** the token-based `TestWritableAcl` — the
  latter counts deny-only/Administrators ACEs on a filtered-admin token and so
  false-flags every System32 binary. The CLSID-key write mask deliberately omits
  `RegistryRights.WriteKey` because its `READ_CONTROL` bit (0x20000) is also set
  in `KEY_READ`, which would match read-only ACEs.
- Teardown removes all five users (incl. `PHAdmin`, first demoted from
  Administrators) and the ComHandler CLSID key.
