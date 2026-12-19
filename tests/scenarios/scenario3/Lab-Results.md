# Scenario 3 — Interesting Files (GPP, Unattended, Hive Backups, Recycle Bin)

Validates that the three InterestingFiles collectors detect planted artifacts
when running as a low-privilege user (**PHUser1**).

## What each collector checks

| Collector | Planted artifact | Expected node | Expected edge(s) |
|---|---|---|---|
| `GPPCollector` | `Groups.xml` with `cpassword` in GPO cache | `PHGPPPassword` | `PHCanReadGPPPassword` |
| `UnattendedCollector` | `Unattend.xml` with `<Password>` in `%windir%\Panther` | `PHUnattendedFile` | `PHCanReadUnattended` + `PHContainsCredentials` |
| `InterestingFilesCollector` | `SAM` stub in `RegBack` (readable by Users) | `PHRegistryHiveBackup` | `PHCanReadHiveBackup` + `PHContainsCredentials` |
| `InterestingFilesCollector` | `.kdbx` file moved to recycle bin | `PHRecycledFile` (optional) | `PHCanRecover` (optional) |
| `InterestingFilesCollector` | WSL/bash if present | `PHLinuxShell` (informational) | `PHCanExecute` |

## Lab topology

- **PHUser1** (runner): low-priv, runs SharpPrivHound via batch logon.
- **GPP**: fake `Groups.xml` planted under `%ALLUSERSPROFILE%\Microsoft\Group Policy\History\PHLabGPO\`.
  Contains a `cpassword` attribute that decrypts with the MS-published AES key.
- **Unattend**: `%windir%\Panther\Unattend.xml` with two `<Password>` elements
  (one base64, one plaintext). Only created if the file doesn't already exist.
- **SAM backup**: `%SystemRoot%\System32\config\RegBack\SAM` — a 4-byte stub
  with `regf` magic. Only created if the file doesn't already exist. Made
  readable by the Users group.
- **Recycle bin**: `credentials.kdbx` deleted via `Shell.Application` COM.
  Optional — COM recycle bin access may not work from a batch-logon context.

## How to run

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 3   # build, deploy, run, fetch
.\build-and-deploy.ps1 -TearDown -Scenario 3        # cleanup only
```

Scripts: [Setup-Lab.ps1](Setup-Lab.ps1), [Set-TearDownLab.ps1](Set-TearDownLab.ps1),
[Run-Scenario.ps1](Run-Scenario.ps1).

## Expected verdict (`verdict.json`)

| Check | Expected | Required |
|---|---|---|
| `GPP_NodePresent` | `True` | Yes |
| `GPP_HasUsername` | `True` | Yes |
| `GPP_ReadEdge` | `True` | Yes |
| `GPP_ExtractedCred` | `True` | Yes |
| `Unattend_NodePresent` | `True` | Yes |
| `Unattend_HasPasswords` | `True` | Yes |
| `Unattend_ReadEdge` | `True` | Yes |
| `Unattend_CredEdge` | `True` | - |
| `Unattend_ExtractedCred` | `True` | - |
| `HiveBackup_NodePresent` | `True` | Yes |
| `HiveBackup_ReadEdge` | `True` | Yes |
| `HiveBackup_CredEdge` | `True` | - |
| `RecycleBin_NodePresent` | `True` | No (env-dependent) |
| `RecycleBin_RecoverEdge` | `True` | No (env-dependent) |
| `LinuxShell_NodePresent` | varies | No (informational) |
| `Pass` | `True` | Yes |

## Actual run

> **Status: PASS** — rerun captured on DESKTOP-6H5K57J (LAB
> `192.168.36.142`) with `SharpPriv.exe -M GPPPasswords,UnattendedInstall,InterestingFiles`.

```text
=== SCENARIO 3 VERDICT (interesting files) ===
  GPP_NodePresent       = True
  GPP_HasUsername       = True
  GPP_ReadEdge          = True
  GPP_ExtractedCred     = True
  Unattend_NodePresent  = True
  Unattend_HasPasswords = True
  Unattend_ReadEdge     = True
  Unattend_CredEdge     = True
  Unattend_ExtractedCred = True
  HiveBackup_NodePresent = True
  HiveBackup_ReadEdge    = True
  HiveBackup_CredEdge    = True
  RecycleBin_NodePresent = False
  RecycleBin_RecoverEdge = False
  LinuxShell_NodePresent = True
  Pass                  = True
```

Recycle-bin nodes/edges were environment-dependent and are non-required. Teardown
completed successfully.

## Notes / correctness checks

- Setup is **non-destructive**: `Unattend.xml` and the `SAM` backup are only
  planted if they don't already exist. Teardown only removes files it created
  (tracked in `lab_state.json`).
- The GPP cpassword decryption uses the well-known Microsoft-published AES-256
  key (MS14-025). The test value is a known-good encrypted string.
- RecycleBin detection requires `Shell.Application` COM, which may not be
  available from a non-interactive batch-logon session — hence it is optional
  in the pass criteria.
- LinuxShell detection depends on whether WSL/bash is installed on the test
  machine — purely informational.
