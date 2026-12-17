# Scenario Tests

Run the existing scenario harnesses with:

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 1
.\build-and-deploy.ps1 -RunAsScenario -Scenario 2
.\build-and-deploy.ps1 -RunAsScenario -Scenario 3
.\build-and-deploy.ps1 -RunAsScenario -Scenario 4
.\build-and-deploy.ps1 -RunAsScenario -Scenario 5
```

The lab scripts require elevation and are idempotent. Scenario teardown removes created users, services, tasks, registry entries, files, and scheduled lab state.

## Coverage Matrix

| Scenario | Collector(s) | Checks |
|---|---|---|
| 1 | `Services`, `CrossUserPrivileges` | Weak DACLs; start/stop/change-config rights; writable service binary; unquoted path; PATH DLL hijacking; recovery actions; cross-user service attribution |
| 2 | `ScheduledTasks`, `CrossUserPrivileges` | SYSTEM scheduled task; writable task definition and binary; task ACL; ownership; RunAs/actions/settings changes; cross-user task attribution |
| 3 | `GPPPasswords`, `UnattendedInstall`, `InterestingFiles` | GPP `Groups.xml` cpassword; unattend passwords; SAM hive backup; recycle-bin sensitive files |
| 4 | `NamedPipes` | SYSTEM named-pipe server; pipe DACL write access; pipe owner/process attribution |
| 5–40 | One scenario per remaining README check | [scenario-manifest.json](scenario-manifest.json) maps each scenario to a collector and expected node kinds/findings |

## Per-Check Scenarios

- 5: Process DLL sideloading
- 6: AlwaysInstallElevated
- 7: Autorun executables
- 8: Writable service registry keys
- 9: UAC bypass configuration
- 10: HTTP WSUS
- 11: Dangerous token privileges
- 12: Stored credentials
- 13: GPP cached passwords
- 14: Unattended-install credentials
- 15: PowerShell history/transcripts
- 16: Sensitive files
- 17: Writable Program Files directories
- 18: Cross-user profile access
- 19: Shadow-copy exposure
- 20: JIT admin tools
- 21: Print Spooler
- 22: SCCM NAA credentials
- 23: COM object hijacking
- 24: Cached credentials
- 25: WMI event subscriptions
- 26: WebClient relay
- 27: Application credentials
- 28: Network audit
- 29: Security audit
- 30: Windows credential sources
- 31: System defense inventory
- 32: Events and cloud files
- 33: IIS AppCmd/security packages
- 34: PEASS sensitive-file catalog
- 35: PEASS secret regex
- 36: Local users/profiles/groups/password policy
- 37: Credential login validation
- 38: Cross-user privilege analysis
- 39: User activity
- 40: Combined registry/system security configuration

For scenarios 5–40, `Run-CoverageScenario.ps1` reads the manifest, seeds the declared check, runs only the matching collector modules, writes `verdict.json`, and always tears down lab state.

Excluded from scenario seeding:

- `DeepAD`
- `PatchCVE`
- `NetworkAndAD`
- All Active Directory-dependent checks
