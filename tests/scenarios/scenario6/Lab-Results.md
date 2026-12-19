# Scenario 6 — PEASS File Analysis (FileAnalysis Collector)

Validates that `FileAnalysisCollector` (`-M FileAnalysis`) detects readable
sensitive catalog files and secret-bearing text files as a low-privilege user
(**PHUser1**), prints matched pattern details in `-f console` mode, and scopes
traversal when `-e ROOT_DIR=<path>` is provided, while **not** flagging a
readable benign file or an ACL-locked file.

## What the collector checks

| Check | Description | Node/Edge/Finding |
|---|---|---|
| Bounded filesystem walk | Enumerates directories/files under `GetRoots()` (or solely `-e ROOT_DIR=<path>` when supplied) | Skips inaccessible/pruned directories |
| PEASS catalog match | Matches paths/contents against embedded `sensitive_files.yaml` | `PHSensitiveFile` + `PHCanReadSensitiveFile` (`FileAnalysisCatalog`, `MEDIUM`) |
| PEASS regex secret scan | Scans `AllowedTextExtensions` files (`<= 2 MB`) against embedded `regexes.yaml` | `PHSensitiveFile` + `PHContainsSecret` (`FileAnalysisRegex`, `HIGH`) |
| Console pattern reporting | In `-f console` mode, prints `Pattern`, `Match`, and `Line` details under each finding | `FileAnalysisCollector.PrintConsole` |

## Lab topology

| Component | Details |
|---|---|
| `PHUser1` (runner) | Low-priv local user granted `SeBatchLogonRight`, runs in `Limited` context |
| `C:\ProgramData\PHLab6\Readable\.pgpass` | Catalog-matched file (`PostgreSQL`); contains `localhost:5432:phlabdb:phlabuser:phlabpass` |
| `C:\ProgramData\PHLab6\Readable\ph_secrets.env` | Regex-matched file (`APIs/AWS Client ID` and `APIs/Basic Auth Credentials`) |
| `C:\ProgramData\PHLab6\Readable\ph_benign.txt` | Readable negative control without sensitive filename or secret content |
| `C:\ProgramData\PHLab6\Locked\ph_locked.env` | ACL-restricted negative control (`SYSTEM` and `Administrators` Full only; `PHUser1` denied) |

## How to run

From the **host**:

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario 6   # build, deploy, run, fetch
.\build-and-deploy.ps1 -TearDown -Scenario 6        # cleanup only
```

Or on the **LAB** (elevated for setup/teardown, and as `PHUser1` for manual console verification):

```powershell
powershell -ExecutionPolicy Bypass -File .\Setup-Lab.ps1
SharpPriv.exe -f console -M FileAnalysis -e ROOT_DIR=C:\ProgramData
powershell -ExecutionPolicy Bypass -File .\Set-TearDownLab.ps1
```

Scripts: [Setup-Lab.ps1](Setup-Lab.ps1), [Set-TearDownLab.ps1](Set-TearDownLab.ps1),
[Run-Scenario.ps1](Run-Scenario.ps1).

## Expected verdict (`verdict.json`)

| Check | Expected | Required |
|---|---|---|
| `CatalogFile_Seeded` | `True` | Yes |
| `RegexFile_Seeded` | `True` | Yes |
| `BenignFile_Seeded` | `True` | Yes |
| `LockedFile_Seeded` | `True` | Yes |
| `Runner_NodePresent` | `True` | Yes |
| `CatalogFile_NodePresent` | `True` | Yes |
| `CatalogFile_HasCategory` | `True` | Yes |
| `CatalogFile_ReadEdge` | `True` | Yes |
| `CatalogFile_Finding` | `True` | Yes |
| `RegexFile_NodePresent` | `True` | Yes |
| `RegexFile_SecretEdge` | `True` | Yes |
| `RegexFile_Finding` | `True` | Yes |
| `BenignFile_NotFlagged` | `True` | Yes |
| `LockedFile_NotFlagged` | `True` | Yes |
| `TotalSensitiveFileNodes` | `>= 2` | - |
| `TotalReadSensitiveEdges` | `>= 1` | - |
| `TotalContainsSecretEdges` | `>= 1` | - |
| `Pass` | `True` | Yes |

## Actual run

> **Status: PASS (interactive console verification)** — captured on `DESKTOP-6H5K57J`
> as `desktop-6h5k57j\phuser1` with
> `SharpPriv.exe -f console -M FileAnalysis -e ROOT_DIR=C:\ProgramData`
> (`SharpPrivHound v1.4.0 (C# Port)`).

```text
C:\Users\Public>SharpPriv.exe -f console -M FileAnalysis -e ROOT_DIR=C:\ProgramData

  SharpPrivHound v1.4.0 (C# Port) - Windows PrivEsc -> BloodHound OpenGraph
  Target: DESKTOP-6H5K57J | User: DESKTOP-6H5K57J\PHUser1

  [i] Creating core nodes...
  [i] Running bounded PEASS file analysis...
  [i] Restricting FileAnalysis scan to ROOT_DIR: C:\ProgramData
  [f] Sensitive file match: Database -> C:\ProgramData\USOPrivate\UpdateStore\store.db
  [f] Sensitive file match: PostgreSQL -> C:\ProgramData\PHLab6\Readable\.pgpass
  [f] Sensitive file match: Database -> C:\ProgramData\Microsoft\Windows\Caches\cversions.2.db
  [f] Sensitive file match: Database -> C:\ProgramData\Microsoft\Windows\Caches\{6AF0698E-D558-4F6E-9B3C-3716689AF493}.2.ver0x0000000000000001.db
  [f] Sensitive file match: Database -> C:\ProgramData\Microsoft\Windows\Caches\{DDF571F2-BE98-426D-8288-1A9A39C3FDA2}.2.ver0x0000000000000001.db
  [f] Sensitive file match: Password Files -> C:\ProgramData\Microsoft\UEV\InboxTemplates\RoamingCredentialSettings.xml
  [f] Secret pattern match: APIs/AWS Client ID -> C:\ProgramData\PHLab6\Readable\ph_secrets.env
  [f] Secret pattern match: APIs/Basic Auth Credentials -> C:\ProgramData\PHLab6\Readable\ph_secrets.env
  [f] File analysis found 6 catalog match(es) and 2 regex match(es)

========== FILEANALYSIS ==========
  [MEDIUM] FileAnalysisCatalog: PEASS sensitive-file catalog matched 'Database' at C:\ProgramData\USOPrivate\UpdateStore\store.db
    Pattern: *.db
  [MEDIUM] FileAnalysisCatalog: PEASS sensitive-file catalog matched 'PostgreSQL' at C:\ProgramData\PHLab6\Readable\.pgpass
    Pattern: .pgpass
    Match (line 1, regex '.*'): localhost:5432:phlabdb:phlabuser:phlabpass
  [MEDIUM] FileAnalysisCatalog: PEASS sensitive-file catalog matched 'Database' at C:\ProgramData\Microsoft\Windows\Caches\cversions.2.db
    Pattern: *.db
  [MEDIUM] FileAnalysisCatalog: PEASS sensitive-file catalog matched 'Database' at C:\ProgramData\Microsoft\Windows\Caches\{6AF0698E-D558-4F6E-9B3C-3716689AF493}.2.ver0x0000000000000001.db
    Pattern: *.db
  [MEDIUM] FileAnalysisCatalog: PEASS sensitive-file catalog matched 'Database' at C:\ProgramData\Microsoft\Windows\Caches\{DDF571F2-BE98-426D-8288-1A9A39C3FDA2}.2.ver0x0000000000000001.db
    Pattern: *.db
  [MEDIUM] FileAnalysisCatalog: PEASS sensitive-file catalog matched 'Password Files' at C:\ProgramData\Microsoft\UEV\InboxTemplates\RoamingCredentialSettings.xml
    Pattern: *credential*
  [HIGH] FileAnalysisRegex: PEASS regex matched secret category 'APIs/AWS Client ID' in C:\ProgramData\PHLab6\Readable\ph_secrets.env
    Pattern: (A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}
    Match (line 1): AKIAIOSFODNN7EXAMPLE
    Line: AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
  [HIGH] FileAnalysisRegex: PEASS regex matched secret category 'APIs/Basic Auth Credentials' in C:\ProgramData\PHLab6\Readable\ph_secrets.env
    Pattern: ://[a-zA-Z0-9]+:[a-zA-Z0-9]+@[a-zA-Z0-9]+\.[a-zA-Z]+
    Match (line 2): ://phuser:phsecret99@example.invalid
    Line: API_URL=https://phuser:phsecret99@example.invalid/v1

  === CONSOLE COLLECTION COMPLETE ===
```

## Notes / correctness checks

- `-e ROOT_DIR=C:\ProgramData` restricted traversal exclusively to `C:\ProgramData` (all 6 catalog matches and 2 regex matches fell under `C:\ProgramData`).
- `C:\ProgramData\PHLab6\Readable\.pgpass` matched `PostgreSQL` (`.pgpass`) with the matched line `localhost:5432:phlabdb:phlabuser:phlabpass` printed under the finding.
- `C:\ProgramData\PHLab6\Readable\ph_secrets.env` triggered both `APIs/AWS Client ID` (`AKIAIOSFODNN7EXAMPLE`) and `APIs/Basic Auth Credentials` (`://phuser:phsecret99@example.invalid`) with exact `Pattern`, `Match`, and `Line` output.
- Both negative controls — `C:\ProgramData\PHLab6\Readable\ph_benign.txt` and ACL-locked `C:\ProgramData\PHLab6\Locked\ph_locked.env` — produced zero matches and zero findings.
