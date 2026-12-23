# Scenario 3 - Interesting Files

Validates GPP passwords, unattended credentials, registry hive backups,
Recycle Bin evidence, and WSL inventory.

## LAB setup

The setup script must be run with elevated privileges. It creates one standard
runner:

| Identity | Password in the harness | LAB access |
|---|---|---|
| `PHUser1` | `PHl@b-9f3K-2025!` | Batch-logon runner; Read access to planted artifacts |

Setup grants `SeBatchLogonRight` to `PHUser1` and creates `C:\PHLab3` with
Modify access for `PHUser1`. It then plants the following positive controls:

| Artifact | Location | Seeded evidence |
|---|---|---|
| GPP `Groups.xml` | `%ALLUSERSPROFILE%\Microsoft\Group Policy\History\PHLabGPO\Machine\Preferences\Groups` | `cpassword` decryptable with the Microsoft GPP test key; username `PHLabAdmin` |
| Unattended XML | `%SystemRoot%\Panther\Unattend.xml` | Base64/administrator and plaintext/local-account password elements |
| SAM backup stub | `%SystemRoot%\System32\config\RegBack\SAM` | 4-byte `regf` file readable by BUILTIN\Users |
| Recycle Bin file | `C:\PHLab3\credentials.kdbx` moved via `Shell.Application` | Sensitive `.kdbx` filename and dummy KeePass content |

The GPP and Unattend directories/files are made readable to BUILTIN\Users.
Existing real `Unattend.xml` and SAM hive files are not overwritten: setup
records only whether it created each one for teardown.

Recycle Bin seeding is environment-dependent and may fail under batch-logon COM
context. Its node and edge are therefore optional verdict checks.

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario3\Setup-Lab.ps1
```

The setup must print `SETUP_OK runner=<PHUser1 SID>` and create
`C:\PHLab3\lab_state.json`.

## Run SharpPrivHound

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 3
.\build-and-deploy.ps1 -RunAsScenario -Scenario 3 -SkipTeardown   # leave the lab standing
```

Manual LAB run:

```powershell
SharpPriv.exe -M GPPPasswords,UnattendedInstall,InterestingFiles -f console
```

## Findings

- `PHCredential` with read and extracted-credential evidence (the GPP `cpassword`).
- `PHUnattendedFile` with password elements.
- `PHRegistryHiveBackup` for readable `SAM`/`SYSTEM`/`SECURITY` data.
- Optional `PHRecycledFile` evidence, which depends on batch-logon COM access.
- Optional Linux-shell inventory when WSL or `bash.exe` is present.

Artifacts: `tests/scenarios/scenario3/Setup-Lab.ps1`,
`Run-Scenario.ps1`, `Set-TearDownLab.ps1`, and `Lab-Results.md`.
