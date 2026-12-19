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

## Lab topology

| User | Right granted | Expected edge(s) |
|---|---|---|
| `PHUser1` (runner) | `WRITE_OWNER` on task file | `PHCanTakeTaskOwnership` |
| `PHUser2` | `Modify` (content) on task file | `PHCanChangeTaskRunAs` + `…Actions` + `…Settings` |
| `PHUser3` | `Modify` on task **binary** | `PHCanWriteTaskBinary` |
| `PHUser4` | `WRITE_DAC` on task file | `PHCanChangeTaskACL` |

- Task: `PHVulnTask`, runs as **SYSTEM**, `/sc ONCE` (never triggered).
- Binary: `C:\PHLab2\vulntask.exe` (a `cmd.exe` stub).
- Task file + binary also grant Users `RX` so the batch-logon runner can read
  their ACLs.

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
| `Pass` | `True` |

## Actual run

> **Status: PASS** — rerun captured on DESKTOP-6H5K57J (LAB
> `192.168.36.142`) with `SharpPriv.exe -M ScheduledTasks`. The task
> collector's supplementary on-disk scan supplied the task because the LAB
> runner could not be granted visibility through the task COM SDDL setter.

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
- Teardown always runs, removing all four users.
