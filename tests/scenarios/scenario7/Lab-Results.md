# Scenario 7 — COM Object Hijacking (`COMHijacking` collector)

MITRE **T1546.015** — Component Object Model Hijacking.

## Purpose

Verify that `COMHijackingCollector` surfaces every unprivileged-exploitable COM
hijack primitive, not just the per-user-shadow case against a hardcoded CLSID
list. The collector now audits two complementary vectors.

### Vector A — Per-user shadow (HKCU override)

For a curated set of CLSIDs that privileged processes load (Task Scheduler,
Event Viewer, Explorer SysTray/TaskBand, WBEM, DeviceAssociation), a low-priv
user can create `HKCU\Software\Classes\CLSID\{clsid}` to shadow the HKLM/HKCR
registration — no ACL weakness required. Flagged only when **no** HKCU override
already exists for the running user. `InprocServer32` **and** `LocalServer32`
are both resolved.

### Vector B — Server-module weakness (bounded HKLM CLSID enumeration)

The collector enumerates `HKLM\SOFTWARE\Classes\CLSID` (both registry views,
bounded to 12000 keys / 60 findings) and flags any CLSID whose
`InprocServer32`/`LocalServer32` module is:

- **Phantom / orphaned** — the module file is **missing** and the low-priv user
  can create it (e.g. parent dir writable, or a bare name resolvable from a
  writable search location). This is the "orphaned COM after uninstall" case
  (nccgroup acCOMplice) the old implementation could not see.
- **Writable (overwrite)** — the module file is **resident** but unprivileged-
  writable.

Writability is decided by the SID-based `AclHelpers.GetWritableTargetReason`
over `BuildUnprivilegedSids()` (same correct path used by Task/Process
collectors), so non-writable System32 servers do **not** false-positive under a
filtered-admin token.

## Graph output

| Element | Kind / check | Notes |
|---|---|---|
| Runner node | `PHUser` | PHUser1 (low-priv) |
| Admin target node | `PHPrivTarget` | `account = BUILTIN\Administrators` — now materialized by the collector so `PHExecutesAs` has a real endpoint on a `-M COMHijacking`-only run |
| Hijack node | `PHCOMHijack` | `clsid`, `original_dll`, `method` (`hkcu_shadow` / `phantom_server` / `writable_server`), `server_type` |
| Edge | `PHCanHijackCOM` | PHUser1 → PHCOMHijack, `mitre = T1546.015` |
| Edge | `PHExecutesAs` | PHCOMHijack → admin target |
| Finding (A) | `COMHijack` MEDIUM | per-user shadow |
| Finding (B) | `COMHijackPhantom` HIGH | missing, plantable server |
| Finding (B) | `COMHijackWritable` HIGH | resident, overwritable server |

## Lab topology (Setup-Lab.ps1)

| Control | CLSID | Condition | Expected |
|---|---|---|---|
| Positive (A) | `{0f87369f-a4e5-4cfc-bd3e-73e6154572dd}` | HKLM InprocServer32 present, **no** HKCU override | **flagged** (`COMHijack`) |
| Negative (A) | `{4590F811-1D3A-11D0-891F-00AA004B2E24}` | HKCU override seeded for PHUser1 | **not flagged** |
| Positive (B) phantom | `{b7c8d9e0-1a2b-3c4d-5e6f-708192a3b4c5}` | HKLM InprocServer32 → `C:\PHLab7\phantomcom.dll` (**missing**; dir writable by PHUser1) | **flagged** (`COMHijackPhantom`, `method=phantom_server`) |
| Positive (B) writable | `{c8d9e0f1-2b3c-4d5e-6f70-8192a3b4c5d6}` | HKLM InprocServer32 → `C:\PHLab7\writablecom.dll` (**resident**, overwritable by PHUser1) | **flagged** (`COMHijackWritable`, `method=writable_server`) |

The negative control's server (`wbemprox.dll` in System32) exists and is not
writable, so Vector B also leaves it alone — it stays unflagged by both vectors.

## Verdict checks (Run-Scenario.ps1)

| Check | Required | Meaning |
|---|---|---|
| `PosClsid_HklmPresent` | Yes | positive-control HKLM key exists |
| `Runner_NodePresent` | Yes | PHUser1 node emitted |
| `AdminTarget_NodePresent` | Yes | admin `PHPrivTarget` node emitted |
| `PosClsid_NodePresent` | Yes | Vector A node for positive control |
| `PosClsid_HasOriginalDll` | Yes | node carries resolved server path |
| `CanHijackCOM_Edge` | Yes | PHUser1 → node edge |
| `CanHijackCOM_MitreValid` | Yes | edge `mitre = T1546.015` |
| `ExecutesAs_Edge` | Yes | node → admin target edge |
| `Finding_COMHijack` | Yes | Vector A finding for positive control |
| `NegClsid_NotFlagged` | Yes | negative control absent from nodes + findings |
| `Phantom_NodePresent` | Yes | Vector B phantom node present |
| `Phantom_Method` | Yes | node `method = phantom_server` |
| `Phantom_Finding` | Yes | `COMHijackPhantom` finding for phantom CLSID |
| `Writable_NodePresent` | Yes | Vector B writable node present |
| `Writable_Method` | Yes | node `method = writable_server` |
| `Writable_Finding` | Yes | `COMHijackWritable` finding for writable CLSID |
| `TotalCOMHijackNodes` / `*Edges` | info | counts |

`Pass` is the AND of all Required checks.

## Actual run

**PASS** — LAB `192.168.36.142`, SharpPriv.exe run as PHUser1 via `-M COMHijacking`.

All 16 required verdict checks `True`:

```
PosClsid_HklmPresent=True  Runner_NodePresent=True  AdminTarget_NodePresent=True
PosClsid_NodePresent=True  PosClsid_HasOriginalDll=True  CanHijackCOM_Edge=True
CanHijackCOM_MitreValid=True  ExecutesAs_Edge=True  Finding_COMHijack=True
NegClsid_NotFlagged=True
Phantom_NodePresent=True  Phantom_Method=True  Phantom_Finding=True
Writable_NodePresent=True  Writable_Method=True  Writable_Finding=True
Pass=True
TotalCOMHijackNodes=6  TotalCanHijackCOMEdges=6  TotalExecutesAsEdges=6
```

Log highlights:

```
[f] Found hijackable COM object (HKCU shadow): Scheduled Task Handler
[f] Found hijackable COM object (HKCU shadow): TaskBand Shell
[f] Found hijackable COM object (HKCU shadow): SysTray
[f] Found hijackable COM server (phantom_server): {b7c8d9e0-...} -> C:\PHLab7\phantomcom.dll
[f] Found hijackable COM server (writable_server): {c8d9e0f1-...} -> C:\PHLab7\writablecom.dll
[f] Found 6 hijackable COM object(s)
```

Vector B also independently caught a real residual phantom CLSID left by a prior
lab (`-> C:\PHLab2\phcom.dll`), confirming the enumeration flags orphaned COM
servers beyond the seeded controls.
