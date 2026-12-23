# Scenario 6 - PEASS File Analysis

Validates sensitive-file catalog matching and secret regex scanning.

## LAB setup

The setup script must be run with elevated privileges. It creates one standard
runner and removes/recreates `C:\ProgramData\PHLab6`:

| Identity | Password in the harness | LAB access |
|---|---|---|
| `PHUser1` | `PHl@b-9f3K-2025!` | Batch logon; Read/Execute on the readable test directory |

Setup creates the following files:

| Artifact | Location | Seeded evidence | Expected |
|---|---|---|---|
| Catalog control | `Readable\.pgpass` | `localhost:5432:phlabdb:phlabuser:phlabpass` | `PHSensitiveFile` catalog match |
| Regex control | `Readable\ph_secrets.env` | AWS client ID and Basic Auth values | `PHSensitiveFile` secret matches |
| Benign control | `Readable\ph_benign.txt` | Text with no sensitive filename or secret pattern | No finding |
| Locked control | `Locked\ph_locked.env` | AWS-style key value | No finding for `PHUser1` |

The top-level scan directory, readable directory, and readable files inherit
deterministic ACLs:

- SYSTEM: Full Control
- Administrators: Full Control
- BUILTIN\Users: Read and Execute
- `PHUser1`: Read and Execute

The locked directory disables inheritance and grants only SYSTEM and
Administrators Full Control. `PHUser1` must be denied effective read access.
This distinction is required for the benign and locked negative controls.

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario6\Setup-Lab.ps1
```

The setup must print `SETUP_OK` with the catalog, regex, benign, and locked paths.

## Run SharpPrivHound

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 6
.\build-and-deploy.ps1 -RunAsScenario -Scenario 6 -SkipTeardown   # leave the lab standing
```

Manual LAB run:

```powershell
SharpPriv.exe -f console -M FileAnalysis -e ROOT_DIR=C:\ProgramData
```

## Findings

- `PHSensitiveFile` nodes for catalog and regex matches.
- `PHCanReadSensitiveFile` edges.
- `PHContainsSecret` edges with matched patterns and line context.
- No finding for the benign readable control.
- No finding for the ACL-locked control.

Artifacts: `tests/scenarios/scenario6/Setup-Lab.ps1`,
`Run-Scenario.ps1`, `Set-TearDownLab.ps1`, and `Lab-Results.md`.
