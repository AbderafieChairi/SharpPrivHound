# Scenario 4 - Named Pipe Permissions

Validates permissive named-pipe DACLs and SYSTEM server attribution.

## LAB setup

The setup script must be run with elevated privileges. It creates two standard
accounts:

| Identity | Password in the harness | LAB access |
|---|---|---|
| `PHUser1` | `PHl@b-9f3K-2025!` | Scan runner; batch-logon right |
| `PHUser2` | `PHl@b-7h2M-2025!` | Explicit ReadWrite access to `CustomVulnPipe` |

Setup creates `C:\PHLab4`, grants `PHUser1` Modify for output, and writes
`Start-PipeServer.ps1`.

It creates five concurrent `NamedPipeServerStream` instances named
`\\.\pipe\CustomVulnPipe` with this DACL:

| Principal | Pipe rights |
|---|---|
| SYSTEM | FullControl |
| Administrators | FullControl |
| BUILTIN\Users | ReadWrite + ReadPermissions |
| `PHUser2` SID | ReadWrite + ReadPermissions |

The pipe server runs for up to 300 seconds through the `PHPipeServer4`
scheduled task with a SYSTEM/HIGHEST principal. Setup writes
`C:\PHLab4\pipe_ready.txt` once listening instances are available.

The pipe is considered ready only after setup observes `READY` or verifies
`\\.\pipe\CustomVulnPipe`. A missing pipe or server error is printed explicitly
but does not prevent the script from continuing.

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario4\Setup-Lab.ps1
```

The setup must print `SETUP_OK runner=<SID> pipeuser=<SID> pipe=CustomVulnPipe`.

## Run SharpPrivHound

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 4
.\build-and-deploy.ps1 -RunAsScenario -Scenario 4 -SkipTeardown   # leave the lab standing
```

Manual LAB run:

```powershell
SharpPriv.exe -M NamedPipes -f console
```

## Findings

- `PHNamedPipe` nodes with SDDL and write/impersonation evidence.
- Cross-user `PHCanWritePipe` edges.
- `PHRunsAs` relationship for pipes attributed to SYSTEM.
- Optional `PHPipeServer` process attribution.

Artifacts: `tests/scenarios/scenario4/Setup-Lab.ps1`,
`Run-Scenario.ps1`, `Set-TearDownLab.ps1`, and `Lab-Results.md`.
