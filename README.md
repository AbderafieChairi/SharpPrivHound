# SharpPrivHound

**Local Privilege Escalation, as a Graph.**

> [!NOTE]
> This repository is a native C# port of the original [PrivHound](https://github.com/dazzyddos/PrivHound) by dazzyddos. The screenshots and graphical assets used in this documentation are also from the original repository.

A native C# BloodHound OpenGraph collector that models Windows local privilege escalation as interconnected attack paths, not a wall of text.

Full project documentation is maintained under [`docs/`](docs/) and can be built locally with MkDocs.

---

## The Problem

For a long time, BloodHound has proven that attackers think in graphs, transforming Active Directory misconfigurations from static checklists into explorable attack paths. Yet when it comes to local privilege escalation, the industry is still stuck in 2015: run a tool, read a wall of text, and manually connect the dots.

WinPEAS, PowerUp, and Seatbelt are excellent at finding individual misconfigurations, but they cannot answer mult-hop questions like:

- *"Does this writable Program Files directory actually lead to SYSTEM because a service runs a binary from it?"*
- *"Does this PowerShell history file contain credentials that are valid for a local admin?"*
- *"Can I read another user's profile, find their stored credentials, log in as them, and exploit a service they have write access to?"*

These tools report findings in isolation. In reality, privilege escalation is a **multi-step chain** where one finding feeds into another. SharpPrivHound changes this by modeling local privilege escalation as a graph.

## The Solution

**SharpPrivHound** is a high-performance C# port of `PrivHound.ps1`. Built on BloodHound's OpenGraph framework, it enumerates **40+ categories** of Windows privilege escalation vectors—from weak service permissions and COM hijacking to WebClient relay—and outputs them as interconnected nodes and edges.

As a native binary, it offers several advantages over the PowerShell original:
- **Zero Dependencies**: Relying exclusively on Windows API and P/Invoke.
- **Improved Performance**: Faster enumeration and credential validation.
- **Stealth**: Avoids PowerShell's heavy logging (Script Block Logging, AMSI) where possible.

The result: multi-hop escalation chains become **visible**, **queryable with Cypher**, and **overlayable on top of existing Active Directory attack paths**.

> **Example:** Current user can read the profile of `UserA`. `UserA`'s profile contains credentials for `UserB`. `UserB` has write permission to a service binary running as `SYSTEM`. SharpPrivHound connects these dots automatically.

```
CurrentUser ─PHCanAccessProfile─→ UserA's Profile
  ─PHProfileContains─→ .git-credentials ─PHContainsCreds─→ ...
    ─PHCanLoginAs─→ UserB ─PHCanWriteServiceBinary─→ VulnService ─PHRunsAs─→ SYSTEM
```

![](./assets/privesc2.png)

---

## What It Checks

| # | Check | Technique | MITRE |
|---|-------|-----------|-------|
| 1 | **Weak Service Permissions** | Modifiable services running as SYSTEM | T1574.011 |
| 2 | **Writable Service Binaries** | Replace service .exe with payload | T1574.010 |
| 3 | **Unquoted Service Paths** | Path hijacking via writable intermediate dirs | T1574.009 |
| 4 | **DLL Hijacking (PATH)** | Writable directories in system PATH | T1574.001 |
| 5 | **AlwaysInstallElevated** | Install malicious MSI as SYSTEM | T1548.002 |
| 6 | **Token Privileges** | SeImpersonate, SeDebug, SeBackup, etc. | T1134.001 |
| 7 | **Scheduled Tasks** | Writable binaries for SYSTEM tasks | T1053.005 |
| 8 | **Autorun Executables** | Writable binaries in Run/RunOnce keys | T1547.001 |
| 9 | **Registry Service Keys** | Writable service ImagePath in HKLM | T1574.011 |
| 10 | **Stored Credentials** | Credential Manager, AutoLogon passwords | T1552.001 |
| 11 | **GPP Cached Passwords** | Group Policy Preferences cpassword | T1552.006 |
| 12 | **Unattended Install Files** | Credentials in unattend/sysprep XML | T1552.001 |
| 13 | **PowerShell History** | PSReadLine history and transcripts | T1552.001 |
| 14 | **Sensitive Files** | SAM backups, .kdbx, .rdg, git-credentials | T1552.001 |
| 15 | **UAC Bypass Options** | UAC misconfig or admin-not-elevated | T1548.002 |
| 16 | **Writable Program Dirs** | Writable dirs in Program Files | T1574.010 |
| 17 | **Cross-User Profiles** | Readable profiles with sensitive files | T1552.001 |
| 18 | **Credential Login Paths** | Validate extracted creds against local users | T1078.003 |
| 19 | **Cross-User Privesc** | Analyze what discovered users can access | T1078.003 |
| 20 | **JIT Admin Tools** | MakeMeAdmin, CyberArk EPM, Admin By Request | T1548 |
| 21 | **Print Spooler (Nightmare)** | Vulnerable Point and Print configuration | T1068 |
| 22 | **WSUS HTTP (non-SSL)** | WSUS MITM for SYSTEM code execution | T1557 |
| 23 | **SCCM/MECM NAA Creds** | Network Access Account DPAPI extraction | T1552.001 |
| 24 | **COM Object Hijacking** | HKCU CLSID hijack for SYSTEM DLL load | T1546.015 |
| 25 | **Named Pipe Permissions** | Permissive SYSTEM pipe ACLs → impersonation | T1134.001 |
| 26 | **Cached Credentials** | WiFi, WinSCP, FileZilla, PuTTY creds | T1552.001 |
| 27 | **WMI Event Subscriptions** | Writable WMI consumer binaries/scripts | T1546.003 |
| 28 | **WebClient Relay** | NTLM relay via WebClient to DC LDAP → SYSTEM | T1187 |
| 29 | **Service Recovery Actions** | Writable failure recovery command binaries | T1574.010 |
| 30 | **Shadow Copy Files** | SAM/SYSTEM hives accessible in VSS snapshots | T1003.002 |
| 31 | **PEASS File Analysis** | Sensitive-file catalog and secret regex scans from `build_lists/` | T1552/T1555 |
| 32 | **Windows Credential Sources** | Credential Manager, UWP PasswordVault, and Windows Vault credential discovery | T1555.004 |
| 34 | **Network and AD Inventory** | UDP, firewall, shares, hosts, MAQ, and ADCS candidates | T1016/T1482 |
| 35 | **System and Defense Inventory** | Audit, NTLM, PowerShell, Defender, Sysmon, apps, printers, and drivers | T1082/T1562 |
| 36 | **Event and Cloud Inventory** | Security/PowerShell events, cloud credentials, WSL, and certificates | T1056/T1552 |
| 37 | **IIS/AppCmd and Security Packages** | IIS application-pool/virtual-directory credentials and SSPI package inventory | T1552.001 |
| 38 | **Deep AD Candidates** | Delegation, SPNs, gMSA, RBCD, script paths, admin count, and current-SID ACL writes | T1482/T1558 |
| 39 | **Patch and CVE Candidates** | Installed hotfix filtering and Windows build/CVE candidate graph nodes | T1068 |
| 40 | **Events and User Inventory** | Power/process/logon/script-block events, users, sessions, groups, password policy, hives, and profiles | T1033/T1087 |

---

## Multi-Hop Attack Paths

This is what separates SharpPrivHound from traditional tools. Instead of listing findings in isolation, it connects them into exploitable chains:

| Chain | Path |
|-------|------|
| **Credential pipeline** | `User → PSHistory → PHContainsCreds → PHCanLoginAs → LocalUser → Admin` |
| **Writable dir → service** | `User → WritableProgramDir → PHHostsBinaryFor → Service → SYSTEM` |
| **Cross-user profile** | `User → Profile → SensitiveFile → PHCanLoginAs → LocalUser → Admin` |
| **SeBackup sub-chain** | `User → SeBackup → PHCanReadProtected → SAM → PHCanExtractHashes → Admin` |
| **COM hijack** | `User → COMHijack → PHExecutesAs → SYSTEM` |
| **Named pipe** | `User → NamedPipe → PHRunsAs → SYSTEM` |

---

## Quick Start

### 1. Run SharpPrivHound on target

```powershell
# List every module
.\SharpPrivHound.exe -L

# Execute only selected modules
.\SharpPrivHound.exe -M ScheduledTasks,Services

# Print winPEAS-style colored console output
.\SharpPrivHound.exe -f console

# Basic collection (outputs JSON)
.\SharpPrivHound.exe

# Custom JSON output filename
.\SharpPrivHound.exe -f json -o C:\Temp\out.json

# Skip specific modules
.\SharpPrivHound.exe -SkipChecks "ScheduledTasks","Registry"

# Skip credential validation (no logon attempts)
.\SharpPrivHound.exe -NoCredTest
```

### 2. Output Formats

```powershell
# Basic JSON output (default)
.\SharpPriv.exe

# Compressed ZIP output (zips both results and custom nodes)
.\SharpPriv.exe -OutputFormat Zip
```

### 3. Upload and Query

- Navigate to **Administration → File Ingest** in BloodHound.
- Drag and drop the generated `.json` file.
- Use the **Cypher tab** to query the graph:

```cypher
// All privesc paths to SYSTEM
MATCH p=(u:PHUser)-[*1..5]->(t:PHPrivTarget)
WHERE t.account = "NT AUTHORITY\\SYSTEM"
RETURN p

// Full SharpPrivHound graph
MATCH p=()-[r]->() WHERE type(r) STARTS WITH "PH"
RETURN p
```

---


## Sample Output

![](./assets/privesc1.png)

![](./assets/privesc3.png)

![](./assets/privesc4.png)

---

## Tested LABs

The repository includes end-to-end Windows LAB scenarios with positive controls,
negative controls where applicable, and JSON verdict validation.

| Scenario | Target module | What was tested | Result |
|---|---|---|---|
| [1 — Weak service permissions](docs/scenarios/scenario1.md) | `Services`, `CrossUserPrivileges` | Cross-user service DACL and writable-binary attribution to SYSTEM | PASS |
| [2 — Scheduled task permissions](docs/scenarios/scenario2.md) | `ScheduledTasks` | Writable task definitions, atomic ACL rights, and SYSTEM task binaries | PASS |
| [3 — Interesting files](docs/scenarios/scenario3.md) | `GPPPasswords`, `UnattendedInstall`, `InterestingFiles` | GPP passwords, unattended credentials, hive backups, recycle-bin and WSL evidence | PASS |
| [4 — Named pipe permissions](docs/scenarios/scenario4.md) | `NamedPipes` | SYSTEM pipe servers and permissive pipe DACL attribution | PASS |
| [5 — Process DLL sideloading](docs/scenarios/scenario5.md) | `Processes` | Writable process directories and missing loaded-DLL side-load candidates | PASS |
| [6 — PEASS file analysis](docs/scenarios/scenario6.md) | `FileAnalysis` | Sensitive-file catalog and secret regex findings with negative controls | PASS |
| [7 — COM object hijacking](docs/scenarios/scenario7.md) | `COMHijacking` | Positive and negative HKLM/HKCU CLSID controls | PASS |

Run all hosts and scenarios from the repository host:

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 1
.\build-and-deploy.ps1 -RunAsScenario -Scenario 7
.\build-and-deploy.ps1 -TearDown -Scenario 7
```

See [the LAB scenarios index](docs/scenarios/index.md) for setup, SharpPrivHound
commands, expected nodes/findings, verdicts, and teardown instructions.

---

## Project Structure

```
SharpPrivHound/
├── Collectors/        # Implementation of the 29+ check modules
├── Engine/            # Core graph building and execution logic
├── Models/            # OpenGraph node and edge definitions
├── Utils/             # Win32 API wrappers and helper functions
├── SharpPrivHound.sln  # Visual Studio Solution
└── README.md
```

## Extending SharpPrivHound

To add a new check, create a class implementing the `ICollector` interface:

```csharp
public class MyNewCollector : ICollector
{
    public void Collect(GraphBuilder gb)
    {
        // 1. Logic to find misconfiguration
        // 2. Add nodes
        var nodeId = gb.AddNode("PHNewVector", new Dictionary<string, object> { ... });
        
        // 3. Add edges
        gb.AddEdge(gb.CurrentUserId, nodeId, "PHCanExploit");
        gb.AddEdge(nodeId, gb.SystemNodeId, "PHEscalatesTo");
    }
}
```

---

## ⚠️ Disclaimer

This tool is intended for legal security research, education, and authorized penetration testing only. Do not use this tool on systems you do not own or have explicit permission to test.
