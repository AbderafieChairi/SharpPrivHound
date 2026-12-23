# Scenario 2 - Scheduled Task Permissions

Validates atomic task-file ACL rights, task binary writability, and SYSTEM
task attribution.

## LAB setup

The setup script must be run with elevated privileges. It is idempotent and
creates a low-privilege local account for each test identity:

| Identity | Password in the harness | LAB access |
|---|---|---|
| `PHUser1` | `PHl@b-9f3K-2025!` | Scan runner; batch-logon right; task-file read and `WRITE_OWNER` |
| `PHUser2` | `PHl@b-7h2M-2025!` | `Modify`/content write on the task definition |
| `PHUser3` | `PHl@b-5k8Q-2025!` | `Modify` on the task executable |
| `PHUser4` | `PHl@b-3w6N-2025!` | `WRITE_DAC` on the task definition |

Setup creates `C:\PHLab2` and stages the SharpPrivHound output there. The
directory grants `PHUser1` Modify for output and the built-in Users group
Read+Execute.

The harness then creates `C:\PHLab2\vulntask.exe` from `cmd.exe` and applies
a deterministic ACL:

- SYSTEM: Full Control
- Administrators: Full Control
- BUILTIN\Users: Read and Execute
- `PHUser3`: Modify

The executable is a harmless `cmd.exe` copy. It is not triggered during the
scenario.

The `PHVulnTask` scheduled task is created with `schtasks /create` as:

- Run level: HIGHEST
- Principal: `SYSTEM`
- Schedule: one run at `23:59`
- Trigger: never reached during the scenario
- Action: `C:\PHLab2\vulntask.exe`

The task-definition file is
`C:\Windows\System32\Tasks\PHVulnTask`. Setup makes the Tasks folder and task
file readable to BUILTIN\Users, then assigns the scenario rights:

| Identity | Task-file right | Graph result |
|---|---|---|
| `PHUser1` | Read + `WRITE_OWNER` | `PHCanTakeTaskOwnership` |
| `PHUser2` | Modify/content write | RunAs, Actions, and Settings change edges |
| `PHUser4` | `WRITE_DAC` | `PHCanChangeTaskACL` |

It also attempts to grant `PHUser1` read access through the Task Scheduler COM
security descriptor. The task file is additionally read by SharpPrivHound's
on-disk fallback.

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario2\Setup-Lab.ps1
```

The setup must print `SETUP_OK` with all four SIDs and the task name.

## Run SharpPrivHound

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 2
.\build-and-deploy.ps1 -RunAsScenario -Scenario 2 -SkipTeardown   # leave the lab standing
```

Manual LAB run:

```powershell
SharpPriv.exe -M ScheduledTasks -OutputPath privhound.json -NoCredTest
```

## Findings

- Content write produces RunAs, Actions, and Settings change edges.
- `WRITE_DAC` produces `PHCanChangeTaskACL`.
- `WRITE_OWNER` produces `PHCanTakeTaskOwnership`.
- Writable task binaries produce `PHCanWriteTaskBinary`.
- The task has a `PHRunsAs` relationship to SYSTEM.

Artifacts: `tests/scenarios/scenario2/Setup-Lab.ps1`,
`Run-Scenario.ps1`, `Set-TearDownLab.ps1`, and `Lab-Results.md`.
