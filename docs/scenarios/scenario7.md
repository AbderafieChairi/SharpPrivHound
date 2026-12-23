# Scenario 7 - COM Object Hijacking

Validates positive and negative COM CLSID controls.

## LAB setup

The setup script must be run with elevated privileges. It creates one standard
runner:

| Identity | Password in the harness | LAB access |
|---|---|---|
| `PHUser1` | `PHl@b-9f3K-2025!` | Batch-logon limited runner; owns the seeded HKCU registry state |

Setup creates `C:\PHLab7`, grants `PHUser1` Modify, and configures two CLSIDs:

| CLSID | Registry location | InprocServer32 | Expected |
|---|---|---|---|
| `{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}` | HKLM | `C:\Windows\System32\taskschd.dll` | Positive control |
| `{4590F811-1D3A-11D0-891F-00AA004B2E24}` | HKLM + HKCU override | `C:\Windows\System32\wbem\wbemprox.dll` | Negative control |

The setup only seeds a missing HKLM CLSID; existing OS values are preserved.
The positive CLSID is explicitly removed from `PHUser1`'s HKCU hive.

The negative CLSID is created in `PHUser1`'s HKCU
`Software\Classes\CLSID` hive by a Limited scheduled task. Setup waits up to 30
seconds for that initialization task and fails if it returns a non-zero result.
It removes the setup task afterward.

The state file `C:\PHLab7\lab_state.json` records the runner SID, CLSIDs, and
whether each HKLM key was created by setup.

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario7\Setup-Lab.ps1
```

The setup must print `SETUP_OK` with the positive and negative CLSIDs.

## Run SharpPrivHound

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 7
.\build-and-deploy.ps1 -RunAsScenario -Scenario 7 -SkipTeardown   # leave the lab standing
```

Manual LAB run:

```powershell
SharpPriv.exe -M COMHijacking -OutputPath privhound.json -NoCredTest
```

## Findings

- `PHCOMHijack` node for the positive HKLM CLSID.
- `PHCanHijackCOM` edge with MITRE `T1546.015`.
- `PHExecutesAs` relationship toward the local administrator target.
- `COMHijack` finding for the positive control.
- No node or finding for the negative-control CLSID with an HKCU override.

Runner artifacts: `tests/scenarios/scenario7/Setup-Lab.ps1`,
`Run-Scenario.ps1`, and `Set-TearDownLab.ps1`.
