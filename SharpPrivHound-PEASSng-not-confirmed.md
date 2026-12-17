# SharpPrivHound vs. winPEAS (PEASS-ng) — Check Coverage Comparison

Scope: Windows local privilege-escalation checks. Compares the 17 collectors in
`Collectors/` against the winPEAS .NET modules in
`PEASS-ng/winPEAS/winPEASexe/winPEAS/`.

> The two tools have different goals. winPEAS is a broad **enumeration/triage**
> scanner that dumps everything interesting. SharpPrivHound is an **attack-path
> graph builder** (BloodHound OpenGraph): it enumerates less breadth but adds
> live credential validation and cross-user chaining that winPEAS does not do.
> So "missing" below often means "intentionally out of scope," not a defect.

---

## 1. Implemented in SharpPrivHound

| Collector | Checks |
|---|---|
| ServiceCollector | Modifiable service config, writable service binary, unquoted service paths, writable PATH dirs (DLL hijack), service recovery commands, service registry DACL (WP/DC/WD/CC) |
| ProcessCollector | Process DLL-hijack (PowerUp-style), process owner |
| RegistryCollector | AlwaysInstallElevated, autoruns, service registry keys, UAC-bypass detection, WSUS-over-HTTP |
| TokenPrivilegeCollector | Token privileges (`whoami /priv`) |
| TaskCollector | Scheduled tasks with writable binaries |
| CredentialCollector | cmdkey stored creds, AutoLogon, GPP cached passwords, Unattend files, PowerShell history/transcripts |
| FileSystemCollector | Writable Program Files, cross-user profile access + sensitive files, git-credentials mining, shadow-copy SAM |
| JITAndMiscCollector | JIT admin tools (MakeMeAdmin/CyberArk EPM/BeyondTrust/Delinea/Admin By Request), Print Spooler PrintNightmare (Point&Print), WSUS, SCCM/MECM NAA creds via WMI |
| AdvancedTechCollector | Named-pipe permissions, WMI event subscriptions, WebClient→NTLM relay (+domain join, LDAP signing) |
| CachedCredsCollector | WiFi passwords, WinSCP, FileZilla, PuTTY |
| COMHijackingCollector | COM hijacking via writable HKCU CLSID override |
| LoginPathCollector | **Live credential validation (LogonUser)**, local user enumeration |
| CrossUserPrivilegeCollector | **Cross-user escalation chaining** (validated cred → service/task write) |
| SecurityAuditCollector | LSA Protection, Credential Guard, WDigest `UseLogonCredential`, LAPS presence, UAC config |
| UserActivityCollector | Clipboard contents, user-hive activity, idle time |
| AppCredentialCollector | RDCMan, WinVNC, TightVNC, SNMP community strings, OpenVPN |
| NetworkAuditCollector | TCP listeners, ARP table, DNS cache |

---

## 2. In winPEAS but NOT in SharpPrivHound

### System / configuration
- OS version, hotfixes & **missing-patch / package-vulnerability** analysis; "all Microsoft updates" list
- **Audit policy** settings (classic & advanced)
- **LSA settings** / auth & security packages enumeration
- **NTLM settings** (signing, levels)
- **PowerShell settings**: v2 availability, transcription, module logging, **script-block logging**, default-transcript history, PS session settings
- **AMSI** registered providers
- **Windows Defender** config & exclusions; **Sysmon** config and process-creation logs
- System & user **environment variables**
- Installed **.NET versions**
- **Internet settings** / proxy / zones (HKLM & HKCU)
- **Printers** enumeration, **device drivers (non-MS)**, **kernel drivers with weak/legacy signatures**
- **Local Group Policy** settings; applied-GPO abuse vectors
- Last-shutdown time, DsRegCmd **tenant/AAD** status
- Fork-specific CVE probes: CrossDevice COM LPE (CVE-2026-66804), CLFS, KrbRelayUp, Storage VSP (CVE-2025-59517/64673), Spooler GooseEgg (CVE-2022-38028), Recall exposure

### Events (log mining)
- Logon events (4624), **explicit-credential events (4648)**, **process-creation 4688** scanned for secrets, **PowerShell script-block 4104** scanned for secrets, power on/off events

### Users
- Group membership, **RDP sessions**, logged / ever-logged users, **logon sessions**, **password policies**, exposed SAM/SECURITY/SYSTEM registry hives, home folders
- (SharpPrivHound only lists token privileges; winPEAS flags the *exploitable* ones)

### Network
- **UDP** listening ports (SharpPrivHound covers TCP only), **firewall rules**, **network shares**, WMI mapped drives, interfaces/known hosts, **hosts file**, **network scanner**, internet-connectivity / host-resolution checks

### Active Directory
- Domain info, **LAPS password readable from AD**, **Kerberoasting** / service-ticket risk, **Kerberos TGT/ticket** harvesting, **AD CS ESC** misconfigs, GPO abuse

### Cloud
- **Cloud credentials** (AWS/Azure/GCP), Office365/OneDrive endpoints, tenant info

### Browsers
- **Browser enumeration** (Chrome/Firefox/IE): saved credentials, history, bookmarks, cookies

### Files / known credential stores
- **Windows Vault / Credential Manager** (full; SharpPrivHound only does `cmdkey /list`)
- **DPAPI master keys**, saved **RDP connections**, **AppCmd.exe (IIS)** creds, SSClient/SCCM client binary, **McAfee SiteList.xml**, Outlook files, **Oracle SQL Developer** config, certificate files, **Recycle Bin** creds, Office recent files, document/hidden-file search, **LOLBAS** hunting, **WSL/bash** detection, SAM creds in registry (`CurrentPass`)

---

## 3. In SharpPrivHound but NOT in winPEAS

These are SharpPrivHound's differentiators — mostly the graph/attack-path model:

- **BloodHound OpenGraph output** — attack paths as nodes/edges, not a text dump (core architecture, not a single check)
- **Live credential validation** via `LogonUser` (LoginPathCollector) — confirms harvested creds actually work
- **Cross-user privilege-escalation chaining** (CrossUserPrivilegeCollector) — pivots a validated cred into another user's writable service/task
- **COM hijacking** HKCU-override writability check
- **WMI event-subscription** writable-consumer check
- **WebClient → NTLM-relay** surface modeling (service + domain-join + LDAP-signing → RBCD/Shadow-Creds path)
- **JIT admin-tool** detection (MakeMeAdmin, CyberArk EPM, BeyondTrust, Delinea, Admin By Request)
- **git-credentials** mining across other user profiles

> Caveats: winPEAS *does* touch SCCM/SSClient, VNC/RDCMan/SNMP creds, WiFi,
> AutoLogon, GPP, PrintNightmare and named pipes in its creds/services modules,
> so those overlap — SharpPrivHound's versions are narrower but graph-aware.

---

## 4. Highest-value gaps to consider adding

If the goal is to close breadth without abandoning the graph model, the biggest
wins (common, high-signal, graph-friendly) are:

1. **Windows Vault / Credential Manager** full enumeration (beyond `cmdkey`)
2. **DPAPI master keys** + **browser-saved credentials** (Chrome/Edge/Firefox)
3. **Saved RDP connections** and **AppCmd.exe (IIS)** application-pool creds
4. **Kerberos ticket** enumeration & **Kerberoasting** flags (domain graphs)
5. **UDP ports + firewall rules + network shares** (round out NetworkAudit)
6. **Missing-patch / kernel-exploit** surface (maps cleanly to a graph edge)
7. **RDP / logon sessions** of other users (feeds cross-user chaining already present)
