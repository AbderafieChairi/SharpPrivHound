# SharpPrivHound vs. the winPEAS C# Version — Confirmed Comparison

**Status:** confirmed by source-code review  
**Update:** includes the newly implemented SharpPrivHound PEASS file-analysis collector
**Compared sources:**
- SharpPrivHound implementation: source tree reviewed after adding `FileAnalysisCollector`
- SharpPrivHound base revision: `f597288902bd597efbbff7bdcfaf5ec4fbb7232a`
- winPEAS C# source: local copy at `winPEAS/winPEASexe/winPEAS/`, obtained from the upstream `master` tree
- PEASS build lists: local copy at `build_lists/`, obtained from the upstream `master` tree

This report distinguishes implemented behavior from design claims. It does not infer a feature merely because a product advertises a similar category. “Overlap” means both source trees contain code for the same general check.

## Build lists

The upstream `build_lists/` directory is important to winPEAS coverage and is separate from the C# source tree:

- [regexes.yaml](build_lists/regexes.yaml) supplies secret/credential/format regular expressions used by file analysis.
- [sensitive_files.yaml](build_lists/sensitive_files.yaml) supplies the Windows-sensitive-file search catalog and path rules. This workspace copy was filtered to remove Linux-only top-level PEASS sections and Linux absolute-path selectors; Linux-oriented build-template fields were also removed.
- [windows_version_exploits.json](build_lists/windows_version_exploits.json) supplies product/CVE/KB data for Windows-version vulnerability checks.
- The remaining Python/PowerShell files maintain or validate the generated Windows-version definitions.

The winPEAS project explicitly embeds the three YAML/JSON data files as assembly resources. For example, [winPEAS.csproj](winPEAS/winPEASexe/winPEAS/winPEAS.csproj) links them from `build_lists/`; [YamlConfigHelper.cs](winPEAS/winPEASexe/winPEAS/Helpers/YamlConfig/YamlConfigHelper.cs) loads the YAML resources, and [WindowsVersionVulns.cs](winPEAS/winPEASexe/winPEAS/Info/SystemInfo/WindowsVersionVulns.cs) loads the JSON resource.

## Summary

| Area | SharpPrivHound | winPEAS C# | Result |
|---|---|---|---|
| Primary output | BloodHound OpenGraph JSON, nodes and edges | Human-readable console/text report | Confirmed architectural difference |
| Registered collectors/check modules | 31 collector registrations in [Program.cs](Program.cs) | 15 top-level check modules in [Checks.cs](winPEAS/winPEASexe/winPEAS/Checks/Checks.cs) | Different scope and granularity |
| Live credential validation | `LogonUser` validates extracted passwords against enabled local users | winPEAS is primarily enumeration/reporting; no equivalent live `LogonUser` graph step was found | SharpPrivHound-only capability |
| Cross-user graph chaining | Uses validated credentials to test service/task/PATH/autorun/Program Files access | No equivalent graph/validated-credential chaining was found | SharpPrivHound-only capability |
| Privilege-escalation breadth | Graph-oriented local-privesc and selected credential checks | Broad system, user, network, AD, cloud, file, event, credential, and browser inventory | winPEAS is materially broader |
| Graph model | Core nodes for user, SYSTEM, local admin, and computer; cross-edge output | No OpenGraph attack-path model found | SharpPrivHound-only capability |

## 1. Confirmed overlap

| Check area | SharpPrivHound evidence | winPEAS C# evidence | Confirmation level |
|---|---|---|---|
| Weak services and service binaries | [ServiceCollector.cs](Collectors/ServiceCollector.cs) enumerates SDDL rights and writable service binaries | [ServicesInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/ServicesInfo.cs) and `Info/ServicesInfo/` contain service ACL and binary checks | Direct overlap |
| Unquoted service paths | `ServiceCollector` | Service module | Direct overlap |
| Writable PATH/DLL-hijack directories | `ServiceCollector` and `CrossUserPrivilegeCollector` | Applications/system and service permission code | Partial/general overlap |
| Autoruns | `RegistryCollector` and cross-user check | [AutoRuns.cs](winPEAS/winPEASexe/winPEAS/Info/ApplicationInfo/AutoRuns.cs) | Direct overlap |
| Scheduled tasks | [TaskCollector.cs](Collectors/TaskCollector.cs), including COM and XML enumeration | [PrivilegedScheduledTasks.cs](winPEAS/winPEASexe/winPEAS/Info/ApplicationInfo/PrivilegedScheduledTasks.cs) | Direct overlap |
| AlwaysInstallElevated | [RegistryCollector.cs](Collectors/RegistryCollector.cs) | [SystemInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/SystemInfo.cs) has explicit status assessment | Direct overlap |
| Point-and-Print / Print Spooler | [JITAndMiscCollector.cs](Collectors/JITAndMiscCollector.cs) | [SystemInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/SystemInfo.cs) and print-spooler modules | Direct overlap; SharpPrivHound specifically builds on policy values |
| WMI event subscriptions | [AdvancedTechCollector.cs](Collectors/AdvancedTechCollector.cs) checks consumer paths | [PrivilegedWmiEventConsumers.cs](winPEAS/winPEASexe/winPEAS/Info/ApplicationInfo/PrivilegedWmiEventConsumers.cs) enumerates bound consumers and writable targets | Direct overlap |
| Named pipes | [NamedPipesCollector.cs](Collectors/NamedPipes/NamedPipesCollector.cs) | [NamedPipes.cs](winPEAS/winPEASexe/winPEAS/Info/SystemInfo/NamedPipes/NamedPipes.cs) | Direct overlap |
| GPP passwords | [GPPCollector.cs](Collectors/InterestingFiles/GPPCollector.cs) | [GPP.cs](winPEAS/winPEASexe/winPEAS/InterestingFiles/GPP.cs) | Direct overlap |
| Unattend/sysprep files | [UnattendedCollector.cs](Collectors/InterestingFiles/UnattendedCollector.cs) | [Unattended.cs](winPEAS/winPEASexe/winPEAS/InterestingFiles/Unattended.cs) | Direct overlap |
| AutoLogon | [CredentialCollector.cs](Collectors/CredentialCollector.cs) reads Winlogon values | Winlogon/autologon checks exist in system credential modules | Direct overlap |
| PowerShell history/transcripts | [CredentialCollector.cs](Collectors/CredentialCollector.cs) | [FilesInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/FilesInfo.cs) and transcript checks | Direct overlap |
| Token privileges | [TokenPrivilegeCollector.cs](Collectors/TokenPrivilegeCollector.cs) | `Info/UserInfo/Token/` and system/user checks | Direct overlap |
| Credential Guard / LSA protection / UAC | [SecurityAuditCollector.cs](Collectors/SecurityAuditCollector.cs) | [SystemInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/SystemInfo.cs) | Direct overlap |
| WiFi, WinSCP, FileZilla, PuTTY | [CachedCredsCollector.cs](Collectors/CachedCredsCollector.cs) | [WindowsCreds.cs](winPEAS/winPEASexe/winPEAS/Checks/WindowsCreds.cs), the Putty/KnownFileCreds modules, and WiFi code | Direct overlap, but implementations differ |
| SCCM/MECM credentials | [JITAndMiscCollector.cs](Collectors/JITAndMiscCollector.cs) | [WindowsCreds.cs](winPEAS/winPEASexe/winPEAS/Checks/WindowsCreds.cs) prints SCCM-related findings | Direct overlap |
| RDCMan | [AppCredentialCollector.cs](Collectors/AppCredentialCollector.cs) flags settings files | [WindowsCreds.cs](winPEAS/winPEASexe/winPEAS/Checks/WindowsCreds.cs) inventories RDCMan files | Direct overlap |
| TCP listeners, ARP, DNS cache | [NetworkAuditCollector.cs](Collectors/NetworkAuditCollector.cs) | [NetworkInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/NetworkInfo.cs) | Direct overlap |
| Sensitive-file catalog | [FileAnalysisCollector.cs](Collectors/FileAnalysisCollector.cs) embeds and parses `sensitive_files.yaml` | winPEAS file-analysis code loads the same catalog in [YamlConfigHelper.cs](winPEAS/winPEASexe/winPEAS/Helpers/YamlConfig/YamlConfigHelper.cs) and applies it in [FileAnalysis.cs](winPEAS/winPEASexe/winPEAS/Checks/FileAnalysis.cs) | Direct data-source overlap; implementation subset |
| Secret-regex file scanning | [FileAnalysisCollector.cs](Collectors/FileAnalysisCollector.cs) embeds and applies `regexes.yaml` | winPEAS file-analysis loads the regex catalog and scans text files | Direct data-source overlap; SharpPrivHound is bounded and omits secret values from graph findings |
| Windows Credential Manager, UWP vault, and Windows Vault | [WindowsCredentialCollector.cs](Collectors/WindowsCredentialCollector.cs) enumerates readable credentials and feeds recovered secrets into `LoginPathCollector` | winPEAS [WindowsCreds.cs](winPEAS/winPEASexe/winPEAS/Checks/WindowsCreds.cs) prints Credential Manager, UWP vault, and Vault data | Direct overlap; SharpPrivHound feeds credentials to live validation |
| DPAPI artifacts, browser credentials, saved RDP | [DpapiBrowserCollector.cs](Collectors/DpapiBrowserCollector.cs) inventories master keys, extracts Chromium and Firefox saved logins, and reads RDP server entries | winPEAS [WindowsCreds.cs](winPEAS/winPEASexe/winPEAS/Checks/WindowsCreds.cs) and [BrowserInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/BrowserInfo.cs) inventory/decrypt equivalent artifacts | Direct overlap; Firefox/Chromium paths differ and require Windows NSS/DPAPI context |
| UDP, firewall, shares, hosts, and AD inventory | [NetworkActiveDirectoryCollector.cs](Collectors/NetworkActiveDirectoryCollector.cs) adds UDP, firewall, share, hosts, MAQ, and ADCS candidates | winPEAS [NetworkInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/NetworkInfo.cs) and [ActiveDirectoryInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/ActiveDirectoryInfo.cs) cover the same areas | Direct overlap; AD/ACL depth differs |
| Audit, NTLM, PowerShell, Defender, Sysmon, environment, apps, printers, and drivers | [SystemDefenseCollector.cs](Collectors/SystemDefenseCollector.cs) inventories these configuration areas | winPEAS [SystemInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/SystemInfo.cs) and [ApplicationsInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/ApplicationsInfo.cs) implement comparable checks | Direct inventory overlap; winPEAS has deeper vulnerability analysis |
| Event log, cloud credential, WSL, and certificate inventory | [EventCloudFileCollector.cs](Collectors/EventCloudFileCollector.cs) adds bounded event, cloud, WSL, and certificate candidates | winPEAS [EventsInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/EventsInfo.cs), [CloudInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/CloudInfo.cs), and [FilesInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/FilesInfo.cs) cover the categories | Direct overlap; SharpPrivHound is bounded and graph-oriented |
| IIS/AppCmd and security packages | [AppCmdSecurityCollector.cs](Collectors/AppCmdSecurityCollector.cs) recovers IIS application-pool and virtual-directory credentials and inventories SSPI packages | winPEAS [WindowsCreds.cs](winPEAS/winPEASexe/winPEAS/Checks/WindowsCreds.cs) and [SecurityPackages.cs](winPEAS/winPEASexe/winPEAS/KnownFileCreds/SecurityPackages/SecurityPackages.cs) cover AppCmd and NTLM package mechanics | Direct overlap for AppCmd and package inventory; full NTLMv1/v2 hash extraction is not implemented |
| Deep AD candidates | [DeepAdCollector.cs](Collectors/DeepAdCollector.cs) adds delegation, SPN, gMSA, RBCD, script, adminCount, and current-SID ACL-write candidates | winPEAS [ActiveDirectoryInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/ActiveDirectoryInfo.cs) contains deeper AD/ACL and certificate-template analysis | Partial overlap; verification of ACL GUID/rights remains incomplete |
| Patch/CVE candidates | [PatchCveCollector.cs](Collectors/PatchCveCollector.cs) embeds the PEASS JSON definitions and filters entries against WMI hotfixes | winPEAS [WindowsVersionVulns.cs](winPEAS/winPEASexe/winPEAS/Info/SystemInfo/WindowsVersionVulns.cs) applies product/build/supersession logic | Direct data-source overlap; implementation subset |
| Events and user inventory | [EventsUserCollector.cs](Collectors/EventsUserCollector.cs) adds power/process/logon/script-block events, local users/profiles, WTS/RDP/logon sessions, groups, password/LSA policy, hive exposure, and profile/hive graph nodes | winPEAS [EventsInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/EventsInfo.cs) and [UserInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/UserInfo.cs) cover equivalent inventory | Direct overlap; script content is intentionally summarized |

## 2. Confirmed winPEAS C# capabilities not implemented in SharpPrivHound

These entries are based on explicit C# modules, not PS1 or documentation-only claims.

### Credential and browser inventory

- App-bound Chromium key handling and Chromium v20+ cookie/token decryption remain unimplemented.
- Firefox NSS runtime validation is implemented only as a decryption path; it still requires Windows-host verification.
- Advanced NTLMv1/v2 hash extraction and the full SSPI response parser are not implemented.
- Kerberos TGT/ticket inventory and ticket extraction remain unimplemented.
- Firefox, Opera, Brave, Chrome, and Edge browser **history/cookie extraction** remains partial or inventory-only.
- Internet Explorer saved-logon decryption remains unimplemented.
- DPAPI credential-file extraction and decryption remain inventory-only.
- Full security-package credential recovery remains unimplemented.

Source: [WindowsCreds.cs](winPEAS/winPEASexe/winPEAS/Checks/WindowsCreds.cs), [BrowserInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/BrowserInfo.cs), and `KnownFileCreds/`.

### System and defense inventory

- Complete KB supersedence, fixed-build-indicator, and Windows-package vulnerability matching remains partial.
- Internet settings, proxy settings, browser zones, and internet-connectivity checks remain unimplemented.
- Defender ASR-rule inventory, exclusions in all policy stores, and Defender protection-status detail remain partial.
- Sysmon process-creation log and rule-detail mining remain partial.
- PowerShell v2 availability, module/script-block policy, and session-state inventory remain unimplemented or partial.
- Complete local audit-policy and advanced audit-policy detail remains partial.
- NTLM signing/settings, Schannel, SMB signing, and LDAP policy inventory remain partial.
- Kernel/legacy-signature driver review and DMA protection remain unimplemented or partial.
- Local/system shutdown time and tenant/AAD `DsRegCmd` status remain unimplemented.
- Recall-policy exposure and the full set of winPEAS vendor/CVE indicators remain unimplemented.
- System and installed-app inventory is present, but does not yet include the full winPEAS version-risk database or package-vulnerability workflow.

Primary evidence: [SystemInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/SystemInfo.cs), [ApplicationsInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/ApplicationsInfo.cs), and `Info/SystemInfo/`.

### Events and user inventory

- Power on/off, 4688 process creation, 4104 script-block summaries, Security logon events, and explicit-credential events are implemented.
- Logged-in and ever-logged user profiles, local users, WTS/RDP sessions, Win32 logon sessions, local groups, password/LSA policy, readable registry hives, and home-folder exposure are implemented.
- Detailed event correlation, source/destination fields, process parentage, and password aging/lockout timing remain partial.
- Raw PowerShell script-block content remains intentionally omitted.

Primary evidence: [EventsInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/EventsInfo.cs) and [UserInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/UserInfo.cs).

### Network and Active Directory

- Interface masks, gateways, known-host detail, DNS-cache detail, and host-resolution checks remain partial.
- WMI-mapped drives, hosts-file diffing, and optional network scanning remain unimplemented or partial.
- Full AD object ACL analysis remains unimplemented.
- ADCS ESC1-ESC16 template ACL and enrollment-right analysis remains partial.
- gMSA reader-right validation remains partial.
- Full unconstrained/constrained delegation, RBCD, SPN-write, membership-write, UPN/key-link/AltSecId/script-path write-right, and OU-ACL analysis remain unimplemented or partial.
- Kerberoastable-account and AS-REP-roastable-account risk candidates remain unimplemented.
- Unconstrained delegation and cross-domain trust inventory remain unimplemented or partial.

Primary evidence: [NetworkInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/NetworkInfo.cs), [ActiveDirectoryInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/ActiveDirectoryInfo.cs), and [CloudInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/CloudInfo.cs).

### Files and cloud

- Azure/GCP/Workspace token validation and tenant correlation remain unimplemented; only file candidates are inventoried.
- Bash history and WSL filesystem credential discovery remain partial.
- Office recent files, Outlook/OneDrive artifacts, document search, hidden-file search, and full Recycle Bin analysis remain partial.
- McAfee `SiteList.xml`, Oracle SQL Developer, SSClient, Slack, and many application-specific credential stores remain unimplemented.
- Full IIS served-root/backup, HMail, Exchange, TeamCity, Gitea, and application-config review remains partial.
- Registry-hive exposure, backup, and certificate/private-key extraction remain partial.
- Full LOLBAS executable/search and AppLocker/WDAC inventory remain unimplemented.
- Broad program-file ACL and executable write-candidate analysis remains less complete than winPEAS.

### PEASS file-analysis implementation status

[FileAnalysisCollector.cs](Collectors/FileAnalysisCollector.cs) implements the Windows portion of the upstream PEASS file-analysis data:

- [sensitive_files.yaml](build_lists/sensitive_files.yaml) is embedded and parsed for sensitive-file search entries.
- [regexes.yaml](build_lists/regexes.yaml) is embedded and parsed for secret/credential/format patterns.
- Catalog matches and regex matches create `PHSensitiveFile` nodes, graph edges, and findings.
- Search entries support filename wildcards, nested `files` selectors, `type=f`/`type=d`, `check_extra_path`, `bad_regex`, `very_bad_regex`, `good_regex`, `line_grep`, `only_bad_lines`, `remove_empty_lines`, `remove_regex`, `remove_path`, `just_list_file`, and platform `disable` values.
- Text-line analysis is applied to catalog file matches, including bad-line filtering and remove/grep rules.
- Regex entries support case-insensitive matching and `extra_grep` exclusions.
- Windows traversal includes current and other user profiles, roaming/local application data, Program Files, ProgramData, and Windows roots.
- Recycle Bin and `$Recycle.Bin` paths are explicitly excluded.
- Linux-only catalog sections, Linux absolute-path selectors, linPEAS build-template fields, `config.auto_check`, `config.exec`, and Linux-only entry fields are excluded or ignored.
- The implementation remains bounded for safety at 16 roots, depth 8, 10,000 directories, 20,000 files, 10 MB text files, 5,000 catalog matches, and 2,000 regex matches.
- Sensitive filenames and categories are recorded; discovered secret values are not copied into findings or graph properties.

This achieves Windows catalog/file-analysis parity for the catalog semantics and traversal scope. Remaining differences are:

- Runtime Windows validation is required for path-normalization, ACL accessibility, and profile traversal behavior.
- WinPEAS-specific text formatting is intentionally not reproduced because SharpPrivHound emits graph findings.
- Dedicated Recycle Bin, registry-hive, SAM/SYSTEM, and already graph-specific credential collectors remain separate where they add graph actions beyond a catalog path match.

Primary evidence: [FilesInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/FilesInfo.cs), [CloudInfo.cs](winPEAS/winPEASexe/winPEAS/Checks/CloudInfo.cs), and `InterestingFiles/`.

## 3. SharpPrivHound capabilities not confirmed in the winPEAS C# source

These are real SharpPrivHound capabilities. “Not confirmed” means no matching winPEAS C# implementation was found in the reviewed modules.

- BloodHound OpenGraph JSON output and custom node/query integration.
- Live password validation via `LogonUser` in [LoginPathCollector.cs](Collectors/LoginPathCollector.cs).
- Cross-user `WindowsIdentity` validation and recursive access checks in [CrossUserPrivilegeCollector.cs](Collectors/CrossUserPrivilegeCollector.cs).
- Explicit graph edges for cross-user service, task, PATH, autorun, and Program Files access.
- Git credential extraction and cross-user profile mining in [FileSystemCollector.cs](Collectors/FileSystemCollector.cs).
- Graph modeling of JIT admin tools in [JITAndMiscCollector.cs](Collectors/JITAndMiscCollector.cs).
- Shadow-copy/SAM-access graph findings in [FileSystemCollector.cs](Collectors/FileSystemCollector.cs).
- HKCU COM CLSID override checks in [COMHijackingCollector.cs](Collectors/COMHijackingCollector.cs).
- WebClient relay-surface modeling in [AdvancedTechCollector.cs](Collectors/AdvancedTechCollector.cs).

Some of these categories are adjacent to winPEAS functionality:

- winPEAS has privileged WMI event-consumer checks, but SharpPrivHound does a separate consumer-path check.
- winPEAS has broad named-pipe and COM-related inventory/CVE code, but the specific fixed-HKCU-CLSID override graph check is not confirmed.
- winPEAS has NTLM/LDAP policy inventory, but the specific WebClient relay chain modeled by SharpPrivHound is not confirmed.
- winPEAS has broad application and cloud inventory, but it is not equivalent to JIT-admin-tool graph nodes or live credential chaining.

## 4. Partial or misleading draft claims corrected

The earlier draft overstated or could not confirm several statements:

1. **“WinPEAS does not have WMI event subscriptions.”**  
   Incorrect. It has [PrivilegedWmiEventConsumers.cs](winPEAS/winPEASexe/winPEAS/Info/ApplicationInfo/PrivilegedWmiEventConsumers.cs).

2. **“WinPEAS does not have full Credential Manager/Vault support.”**  
   Incorrect. The C# source contains Vault and Credential Manager implementations.

3. **“WinPEAS does not have DPAPI or RDP inventory.”**  
   Incorrect. `WindowsCreds.cs` explicitly contains DPAPI master keys, DPAPI credential files, and saved-RDP checks.

4. **“WinPEAS does not have Kerberos tickets.”**  
   Incorrect. `WindowsCreds.cs` contains a Kerberos ticket check.

5. **“WinPEAS does not have UDP/firewall/share coverage.”**  
   Incorrect. `NetworkInfo.cs` includes UDP listeners, firewall rules, network shares, and mapped drives.

6. **“WinPEAS retrieves Edge saved credentials.”**  
   Not confirmed. The current Edge implementation inventories fixed `Login Data` and `Local State` paths and explicitly says file contents are not read.

7. **“SharpPrivHound has 17 collectors.”**  
   The report should count registration lines. [Program.cs](Program.cs) currently registers 31 collector instances.

8. **“SharpPrivHound can extract SCCM creds directly.”**  
   Not confirmed as a general implementation detail. SharpPrivHound currently adds an SCCM/NAA finding and references external extraction tools; it does not demonstrate a complete in-process secret-decryption pipeline.

## 5. Highest-value confirmed gaps

The following additions have the strongest evidence and fit the graph model well:

1. Chromium app-bound key (v20+) and cookie/token decryption.
2. Advanced SCCM credential extraction and full Windows security-package NTLMv1/v2 hash parsing.
3. Detailed event correlation across account, process parentage, source/destination, and credential-use chains.
4. Full ADCS ESC template and exact ACL-right/owner analysis.
5. GMSA reader, delegation, RBCD, OU, membership, UPN, and exact-attribute write depth.
6. Build/supersession-aware patch/CVE analysis, including KB supersedence and fixed-build indicators.
7. Full PEASS catalog fidelity: nested/directory entries, catalog options, and complete Windows path normalization.
8. Runtime Windows validation of NSS, DPAPI, BouncyCastle, SQLite, P/Invoke, SSPI, and ADSI collectors.

## 6. Scope limitations

- The comparison is source-based, not a runtime test on a Windows host.
- winPEAS and SharpPrivHound may implement a feature differently: extraction, inventory-only, policy-only, and graph-confirmed are not equivalent.
- The SharpPrivHound base was reviewed at revision `f597288902bd597efbbff7bdcfaf5ec4fbb7232a`; the file-analysis implementation and report update are newer workspace changes. The winPEAS folder was cloned from `master`, but its upstream commit was not preserved in the copied folder.
- [sensitive_files.yaml](build_lists/sensitive_files.yaml) is a Windows-filtered workspace copy. Linux-only top-level sections, Linux absolute-path selectors, and linPEAS build-template fields were removed.
- A feature with a similar name may be a candidate or risk indicator rather than a confirmed exploit. This report does not treat such findings as equivalent.
