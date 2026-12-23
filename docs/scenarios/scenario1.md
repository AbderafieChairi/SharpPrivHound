# Scenario 1 - Weak Service Permissions

Validates cross-user service DACL attribution and writable service binaries.

## LAB setup

The setup script must be run with elevated privileges. It is idempotent and
creates a standard local account for each test identity:

| Identity | Password in the harness | LAB access |
|---|---|---|
| `PHUser1` | `PHl@b-9f3K-2025!` | Scan runner; batch-logon right; no direct service/binary access |
| `PHUser2` | `PHl@b-7h2M-2025!` | Start, stop, and change-config rights on `PHVulnSvc` |
| `PHUser3` | `PHl@b-5k8Q-2025!` | Modify on the `PHVulnSvc` service executable |

Setup creates `C:\PHLab` and grants `PHUser1` Modify for JSON/log output while
BUILTIN\Users receives Read+Execute.

The `C:\PHLab\vulnsvc.exe` stub is a copy of `cmd.exe`. Its ACL is deterministic:

- SYSTEM: Full Control
- Administrators: Full Control
- BUILTIN\Users: Read and Execute
- `PHUser3`: Modify
- `PHUser1`: no write access

The service is recreated with:

```text
Name:     PHVulnSvc
Binary:   C:\PHLab\vulnsvc.exe
Account:  LocalSystem
Start:    Demand
```

The service SDDL grants `PHUser2` `RPWPDC` (start, stop, and change-config),
and grants Authenticated Users a read-only ACE. Read access is intentionally not
treated as takeover access.

| Path | Granted right | Result |
|---|---|---|
| `PHUser2 -> PHVulnSvc` | `RPWPDC` | Change-config, start, and stop edges |
| `PHUser3 -> service binary` | Modify | `PHCanWriteServiceBinary` |
| `PHVulnSvc -> SYSTEM` | `LocalSystem` principal | `PHRunsAs` edge |

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario1\Setup-Lab.ps1
```

The setup must print `SETUP_OK` with `runner`, `privowner`, and `service`.

## Run SharpPrivHound

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 1
.\build-and-deploy.ps1 -RunAsScenario -Scenario 1 -SkipTeardown   # leave the lab standing
```

Manual LAB run:

```powershell
SharpPriv.exe -M Services -OutputPath privhound.json -NoCredTest
```

## Findings

- `PHUser2 -> PHCanChangeServiceConf -> PHVulnSvc`
- `PHUser2 -> PHCanStartService -> PHVulnSvc`
- `PHUser2 -> PHCanStopService -> PHVulnSvc`
- `PHUser3 -> PHCanWriteServiceBinary -> PHVulnSvc`
- `PHVulnSvc -> PHRunsAs -> NT AUTHORITY\SYSTEM`
- No direct escalation edge from `PHUser1`

Artifacts: `tests/scenarios/scenario1/Run-Scenario.ps1`,
`Setup-Lab.ps1`, `Set-TearDownLab.ps1`, and `Lab-Results.md`.
