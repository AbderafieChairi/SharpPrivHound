# LAB Scenarios

The repository includes Windows LAB harnesses that seed a vulnerability or
controlled artifact, run SharpPrivHound from a low-privilege account, verify
the JSON graph, and tear down the LAB state.

Run a scenario from the repository host:

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 1
```

Leave the lab standing after the run (skip teardown) for manual inspection:

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 1 -SkipTeardown
```

Tear down a scenario explicitly:

```powershell
.\build-and-deploy.ps1 -TearDown -Scenario 1
```

`-SkipTeardown` forwards to the scenario harness (`Run-Scenario.ps1`), so the
seeded users, services, tasks, and files remain until you run `-TearDown`.

| Scenario | Module | Tested finding |
|---|---|---|
| [1 - Weak service permissions](scenario1.md) | `Services`, `CrossUserPrivileges` | SYSTEM service DACL and writable-binary paths |
| [2 - Scheduled task permissions](scenario2.md) | `ScheduledTasks` | Writable task definitions, ACL rights, and binaries |
| [3 - Interesting files](scenario3.md) | `GPPPasswords`, `UnattendedInstall`, `InterestingFiles` | GPP, unattend, hive, recycle-bin and WSL evidence |
| [4 - Named pipe permissions](scenario4.md) | `NamedPipes` | Permissive pipe DACLs served by SYSTEM |
| [5 - Process DLL sideloading](scenario5.md) | `Processes` | Writable process directory and missing loaded DLL |
| [6 - PEASS file analysis](scenario6.md) | `FileAnalysis` | Sensitive catalog and secret-regex matches |
| [7 - COM object hijacking](scenario7.md) | `COMHijacking` | Positive and negative CLSID controls |

!!! warning
    Run these harnesses only in an isolated Windows LAB you own or are
    authorized to test. Setup and teardown scripts create users, tasks,
    services, registry entries, and files.
