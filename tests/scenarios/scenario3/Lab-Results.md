# Scenario 3 — Interesting Files (GPP, Unattended, Hive Backups, Recycle Bin)

Validates that the three InterestingFiles collectors detect planted artifacts
when running as a low-privilege user (**PHUser1**).

## What each collector checks

| Collector | Planted artifact | Expected node | Expected edge(s) |
|---|---|---|---|
| `GPPCollector` | `Groups.xml` with **two** `<User>` entries, each with its own `cpassword`, in GPO cache | `PHGPPPassword` (one per user) | `PHCanReadGPPPassword` (one per user) |
| `UnattendedCollector` | `Unattend.xml` with `<Password>` in `%windir%\Panther` | `PHUnattendedFile` | `PHCanReadUnattended` + `PHContainsCredentials` |
| `UnattendedCollector` | `sysprep.inf` (INI) with `AdminPassword=` in `%windir%\sysprep` | `PHUnattendedFile` | `PHCanReadUnattended` + `PHContainsCredentials` |
| `InterestingFilesCollector` | `SAM` stub in `RegBack` (readable by Users) | `PHRegistryHiveBackup` | `PHCanReadHiveBackup` + `PHContainsCredentials` |
| `InterestingFilesCollector` | `.kdbx` file moved to recycle bin | `PHRecycledFile` (optional) | `PHCanRecover` (optional) |
| `InterestingFilesCollector` | WSL/bash if present | `PHLinuxShell` (informational) | `PHCanExecute` |

## Lab topology

- **PHUser1** (runner): low-priv, runs SharpPrivHound via batch logon.
- **GPP**: fake `Groups.xml` planted under `%ALLUSERSPROFILE%\Microsoft\Group Policy\History\PHLabGPO\`.
  Contains **two** `<User>` entries — `PHLabAdmin` and `PHLabSvc` — each with its own
  `cpassword` attribute that decrypts with the MS-published AES key. This exercises the
  collector's multi-entry parsing (`SelectNodes` over `/Groups/User`); a regression to
  `SelectSingleNode` would surface only the first user and fail `GPP_MultiEntry`.
- **Unattend (XML)**: `%windir%\Panther\Unattend.xml` with two `<Password>` elements
  (one base64, one plaintext). Only created if the file doesn't already exist.
- **Unattend (INI/.inf)**: `%windir%\sysprep\sysprep.inf` with an `AdminPassword=PHLab-InfSecret123`
  line (plaintext). Exercises the INI-style key=value credential extraction added to
  `UnattendedCollector` (keys: `AdminPassword`, `Password`, `DomainAdminPassword`,
  `DomainAdmin`, `ProductKey`). Only created if the file doesn't already exist; removed
  by teardown only when this lab created it (tracked via `CreatedSysprepInf` in `lab_state.json`).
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
| `GPP_MultiEntry` | `True` | Yes |
| `Unattend_InfPassword` | `True` | Yes |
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

**PASS** — LAB `192.168.36.142` (DESKTOP-6H5K57J), SharpPriv.exe run as PHUser1.

All required verdict checks `True`, including the two new ones:

```
GPP_NodePresent=True  GPP_HasUsername=True  GPP_ReadEdge=True  GPP_ExtractedCred=True
GPP_MultiEntry=True        <-- 2 GPP users parsed (PHLabAdmin, PHLabSvc)
Unattend_NodePresent=True  Unattend_HasPasswords=True  Unattend_ReadEdge=True
Unattend_CredEdge=True  Unattend_ExtractedCred=True
Unattend_InfPassword=True  <-- INI sysprep.inf AdminPassword= extracted
HiveBackup_NodePresent=True  HiveBackup_ReadEdge=True  HiveBackup_CredEdge=True
LinuxShell_NodePresent=True
Pass=True
```

Log: `[f] Found 2 cached GPP password(s)` and `[f] Found 2 unattended install file(s)`.

`RecycleBin_NodePresent` is `False` (the collector found 0 sensitive files in the
recycle bin at run time) — environment-dependent and **not** in the required
`Pass` set.

## Notes / correctness checks

- Setup is **non-destructive**: `Unattend.xml` and the `SAM` backup are only
  planted if they don't already exist. Teardown only removes files it created
  (tracked in `lab_state.json`).
- The GPP cpassword decryption uses the well-known Microsoft-published AES-256
  key (MS14-025). The test value is a known-good encrypted string (reused for both
  `<User>` entries — the point of the second entry is to prove multi-entry parsing,
  not a distinct secret).
- RecycleBin detection requires `Shell.Application` COM, which may not be
  available from a non-interactive batch-logon session — hence it is optional
  in the pass criteria.
- LinuxShell detection depends on whether WSL/bash is installed on the test
  machine — purely informational.
