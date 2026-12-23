# Scenario 8 — Cached Credential Harvesting (`CachedCreds` collector)

MITRE **T1552.001** — Unsecured Credentials: Credentials In Files / stores.

## Purpose

Verify that `CachedCredsCollector` harvests cached credentials that an
unprivileged user can read from their own per-user context, with no special
privilege required. The collector reads every source from
`Registry.CurrentUser` and `Environment.SpecialFolder.ApplicationData`, so the
lab seeds and the scan both run as PHUser1.

Three sources are exercised (WiFi is intentionally omitted — it is not
deterministic on a headless VM; the collector simply finds none):

| Source | Severity | Location (PHUser1 context) |
|---|---|---|
| WinSCP saved session | MEDIUM | `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions\PHLabSite` (HostName/UserName/Password) |
| PuTTY inline password | HIGH | A value `PHLabPlink` on `HKCU\Software\SimonTatham\PuTTY\Sessions` = `plink -ssh -pw S3cr3tPlink1 phadmin@10.10.0.5` (password has no `@`, so the collector's `user@host` regex resolves user=`phadmin`) |
| FileZilla recentservers | HIGH | `%APPDATA%\FileZilla\recentservers.xml` with a `<Pass encoding="base64">` element |

All seeds live inside PHUser1's own hive/profile, so the lab is
**non-destructive** (no HKLM/system changes) and is fully removed when teardown
deletes PHUser1 and its profile.

## Graph output

| Element | Kind / check | Notes |
|---|---|---|
| Runner node | `PHUser` | PHUser1 |
| Cached-cred node | `PHCachedCreds` | `source` (WinSCP/PuTTY/FileZilla), `session`, `host`, `username`, `file_path` |
| Edge | `PHHasCachedCreds` | PHUser1 → node, `mitre = T1552.001` |
| Finding | `CachedCreds` | MEDIUM (WinSCP) / HIGH (PuTTY, FileZilla) |
| Extracted cred | `extracted_credentials[]` | `source` WinSCP (user phsvc) and PuTTY (user phadmin) |

## Verdict checks (Run-Scenario.ps1)

| Check | Required | Meaning |
|---|---|---|
| `Runner_NodePresent` | Yes | PHUser1 node emitted |
| `WinSCP_NodePresent` | Yes | `PHCachedCreds` source=WinSCP, session=PHLabSite |
| `WinSCP_Edge` | Yes | `PHHasCachedCreds` → WinSCP node, mitre T1552.001 |
| `WinSCP_Finding` | Yes | `CachedCreds` finding naming the session |
| `PuTTY_NodePresent` | Yes | `PHCachedCreds` source=PuTTY, session=PHLabPlink |
| `PuTTY_Edge` | Yes | `PHHasCachedCreds` → PuTTY node, mitre T1552.001 |
| `PuTTY_Finding` | Yes | HIGH `CachedCreds` finding naming the value |
| `PuTTY_ExtractedCred` | Yes | extracted cred source=PuTTY, user=phadmin |
| `FileZilla_NodePresent` | Yes | `PHCachedCreds` source=FileZilla |
| `FileZilla_Finding` | Yes | HIGH `CachedCreds` finding mentioning FileZilla |
| `TotalCachedCredsNodes` / `*Edges` / `*Findings` | info | counts |

`Pass` is the AND of all Required checks.

## Harness note

`build-and-deploy.ps1` routes `-Scenario 8` through this hand-written per-check
harness (the `[int]$Scenario -le 8` gate), not the manifest-driven coverage
harness.

## Actual run

**PASS** — LAB `192.168.36.142` (DESKTOP-6H5K57J), SharpPriv.exe run as PHUser1
via `-M CachedCreds`.

All 10 required verdict checks `True`:

```
Runner_NodePresent=True
WinSCP_NodePresent=True   WinSCP_Edge=True   WinSCP_Finding=True
PuTTY_NodePresent=True    PuTTY_Edge=True    PuTTY_Finding=True   PuTTY_ExtractedCred=True
FileZilla_NodePresent=True  FileZilla_Finding=True
Pass=True
TotalCachedCredsNodes=3  TotalHasCachedEdges=3  TotalCachedFindings=3
```

Log highlights:

```
[f] WinSCP session: PHLabSite
[f] FileZilla credentials: ...\AppData\Roaming\FileZilla\recentservers.xml
[f] PuTTY inline creds: PHLabPlink -> phadmin@10.10.0.5
[f] Found 3 cached credential source(s)
```

Note (regression guard): the PuTTY seed password must contain no `@` — the
collector's `user@host` regex matches the first `@` in the value string, so an
`@` in the password would be parsed as the username and `PuTTY_ExtractedCred`
would fail. The seed uses `S3cr3tPlink1`.
