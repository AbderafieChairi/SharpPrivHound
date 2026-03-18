# SharpPrivHound

**SharpPrivHound** is a C# port of the complete local privilege escalation collector `PrivHound.ps1` (v1.4.0) designed for BloodHound OpenGraph. It rapidly enumerates local privilege escalation vectors on Windows systems, identifies multi-hop attack paths, and produces structured OpenGraph JSON output that can be directly imported into BloodHound.

By modeling relationships instead of basic text findings, SharpPrivHound makes it easy to visualize and exploit privilege chains like: 
`Windows PowerShell History → Stored Credential → Valid Local Login → Writable Service Executable → SYSTEM`

---

## 🚀 Key Features

* **BloodHound OpenGraph Ready**: All output is pre-formatted as valid OpenGraph JSON.
* **Multi-hop Path Discovery**: Discovers cross-user privilege escalation via credential extraction + validation (P/Invoke).
* **29+ Local PE Checks**: Extensively covers configurations and exploits (Unquoted Service Paths, File permissions, Token Privileges, UAC Bypasses, etc.).
* **Deduplicated Output**: Automatically deduplicates identical nodes and edges.
* **Zero Dependencies**: Native C# application relying exclusively on the Windows API and P/Invoke (`advapi32.dll`, `kernel32.dll`).

---

## 🛠️ Usage

Use SharpPrivHound.exe directly on your target:

```powershell
.\SharpPrivHound.exe [-OutputPath <path>] [-OutputFormat <format>] [-SkipChecks <checks>] [-NoCredTest]
```

### Parameters

* `-OutputPath <string>`  
  Designates the output JSON file.  
  *Default: `.\privhound_<HOST>_<timestamp>.json`*

* `-OutputFormat <string>`  
  Options: `All`, `BloodHound`, or `BloodHound-customnodes`. Use `BloodHound-customnodes` to generate the custom icons definition file.  
  *Default: `All`*

* `-SkipChecks <string[]>`  
  Comma-separated list of check numbers or names to skip during execution.

* `-NoCredTest <switch>`  
  If specified, bypasses LogonUser credential validation checks (skips creating `PHCanLoginAs` edges).

---

## 🔍 Built-in Collectors

The C# port includes full coverage for the following 29 enumeration modules from PrivHound:

1. **Weak Service Permissions** (`ServiceCollector`)
2. **Unquoted Service Paths** (`ServiceCollector`)
3. **DLL Hijacking via PATH** (`ServiceCollector`)
4. **AlwaysInstallElevated** (`RegistryCollector`)
5. **Token Privileges** (`TokenPrivilegeCollector`)
6. **Scheduled Tasks** (`TaskCollector`)
7. **Autorun Executables** (`RegistryCollector`)
8. **Service Registry Keys** (`RegistryCollector`)
9. **Stored Credentials** (`CredentialCollector`)
10. **GPP Cached Passwords** (`CredentialCollector`)
11. **Unattended Install Files** (`CredentialCollector`)
12. **PowerShell History & Transcription** (`CredentialCollector`)
13. **Sensitive Files** (`FileSystemCollector`)
14. **UAC Bypass** (`RegistryCollector`)
15. **Writable Program Directories** (`FileSystemCollector`)
16. **Cross-User Profiles** (`FileSystemCollector`)
17. **Credential Login Paths** (`LoginPathCollector`)
18. **Cross-User Priv Escalation** (`CrossUserPrivilegeCollector`)
19. **JIT Admin Tools** (`JITAndMiscCollector`)
20. **Print Spooler (Nightmare)** (`JITAndMiscCollector`)
21. **WSUS HTTP Config** (`RegistryCollector`)
22. **SCCM/MECM NAA Credentials** (`JITAndMiscCollector`)
23. **COM Object Hijacking** (`COMHijackingCollector`)
24. **Named Pipe Permissions** (`AdvancedTechCollector`)
25. **Cached Credentials** (`CachedCredsCollector`)
26. **WMI Event Subscriptions** (`AdvancedTechCollector`)
27. **WebClient Relay** (`AdvancedTechCollector`)
28. **Service Recovery Actions** (`ServiceCollector`)
29. **Shadow Copy Sensitive Files** (`FileSystemCollector`)

---

## 📦 Compilation & Setup

1. Open `SharpPrivHound.sln` in Visual Studio or build with command-line MSBuild.
2. Build in **Release** mode to minimize size and optimize for the target system.
3. Import the output `privhound_<HOST>_<timestamp>.json` directly into the BloodHound GUI.
4. Ensure you also upload the `privhound_customnodes.json` configuration file (`-OutputFormat BloodHound-customnodes`) if using the 29 custom node icons.

---

## ⚠️ Disclaimer

This tool is intended for legal security research, education, and authorized penetration testing only. Do not use this tool on systems you do not own or have explicit permission to test.
