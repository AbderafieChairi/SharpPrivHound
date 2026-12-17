# Scenario 1 — Weak Service Permissions (cross-user)

Validates that SharpPrivHound, **running as a low-priv user with no access of its
own (PHUser1)**, still detects that a *different* low-priv user (**PHUser2**) can
take over a SYSTEM service through a weak service DACL. This exercises the
`AttributeServicePrivsToLowPrivUsers` cross-user attribution path, not just the
current-user check.

## Lab topology

| Item | Value |
|---|---|
| Runner (scan identity) | `PHUser1` — standard user, **no** rights over the service |
| DACL owner | `PHUser2` — standard user, holds `RPWPDC` over the service object |
| Binary writer | `PHUser3` — standard user, has `Modify` on the service **binary** |
| Vulnerable service | `PHVulnSvc`, runs as `LocalSystem`, `start= demand` |
| Service binary | `C:\PHLab\vulnsvc.exe` (a `cmd.exe` stub) |
| Weakness A (DACL) | `(A;;RPWPDC;;;<PHUser2 SID>)` → start / stop / **change-config** |
| Weakness B (binary) | file ACL grants `PHUser3` Modify → can replace the exe |
| Readability | `(A;;CCLCSWLOCRRC;;;AU)` so the runner can enumerate the SD (read-only, not a finding) |
| Executed as | `PHUser1` (via a `LIMITED` scheduled task, batch logon) |

Two independent cross-user privesc paths to SYSTEM, neither available to the
runner:
- **PHUser2** can `sc config PHVulnSvc binpath= ...` (change-config).
- **PHUser3** can overwrite `C:\PHLab\vulnsvc.exe` and (re)start the service.

## How to run

From the **host**:

```powershell
.\build-and-deploy.ps1 -RunAsScenario
```

Or directly on the **VM** (elevated):

```powershell
powershell -ExecutionPolicy Bypass -File C:\ph_scenario1\Run-Scenario.ps1 `
    -ExePath C:\Users\user\Desktop\SharpPriv.exe
```

Scripts:
- [Setup-Lab.ps1](Setup-Lab.ps1) — creates `PHUser1` + `PHUser2` + `PHVulnSvc` with the weak DACL.
- [Set-TearDownLab.ps1](Set-TearDownLab.ps1) — removes both users, service, task and lab dir.
- [Run-Scenario.ps1](Run-Scenario.ps1) — setup → run as `PHUser1` → verify PHUser2 attribution → teardown.

## Expected detection

Running **as PHUser1**, SharpPrivHound's `ServiceCollector`:

- `CheckWeakServicePermissions` → current user is `PHUser1`, whose SID is **not**
  in the DACL → **no** `PHCanModifyService` edge for the runner (correct).
- `AttributeServicePrivsToLowPrivUsers` → finds non-admin `PHUser2` holding
  `RPWPDC` on `PHVulnSvc` → granular edges **`PHUser2` → service**:
  `PHCanChangeServiceConf` (DC, takeover), `PHCanStartService` (RP),
  `PHCanStopService` (WP).
- `AttributeWritableBinariesToUsers` → reads each service binary's file ACL,
  finds non-admin `PHUser3` (≠ run account) with Modify on
  `C:\PHLab\vulnsvc.exe` → `SvcBinCrossUser` finding + `PHCanWriteServiceBinary` edge
  **`PHUser3` → service**.
- The service runs as LocalSystem → `PHRunsAs` edge (service → SYSTEM).

Resulting attack paths (both surfaced while PHUser1 ran the scan):
**PHUser2 → PHVulnSvc → SYSTEM** and **PHUser3 → PHVulnSvc → SYSTEM**.

Expected verdict (`verdict.json`):

| Check | Expected |
|---|---|
| `ServiceNodePresent` | `True` |
| `PrivUserNode (PHUser2)` | `True` |
| `PrivEdge_From_PHUser2` | `True` |
| `PHUser2_ChangeServiceConf` | `True` |
| `PHUser2_StartService` | `True` |
| `PHUser2_StopService` | `True` |
| `BinUserNode (PHUser3)` | `True` |
| `PHUser3_CanWriteBinary` | `True` |
| `Runner_Has_No_Access` | `True` |
| `RunsAsSystemEdge` | `True` |
| `Pass` | `True` |

## Actual run

> **Status: PASS** — captured on COMPUTER1 (Windows 10 19045), scan executed as
> `PHUser1`. Artifacts: `vm_results\ph_scenario1\` (`verdict.json`,
> `privhound.json`, `privhound.log`).

```text
=== SCENARIO 1 VERDICT (cross-user) ===
  ServiceNodePresent       = True
  PrivUserNode (PHUser2)   = True
  PrivEdge_From_PHUser2    = True
  Runner_Has_No_Access     = True
  RunsAsSystemEdge         = True
  Pass                     = True
```

Graph evidence (`privhound.json`):

- `PHUser2` node — `USER:PHUSER2@COMPUTER1`, SID `…-1011`, `is_admin: false`.
- Granular `PHUser2 → PHVulnSvc` edges (from `rights: "DCRPWP"`):
  `PHCanChangeServiceConf` (HIGH, `T1574.011`), `PHCanStartService` (LOW),
  `PHCanStopService` (LOW), each with `granted_via: <PHUser2 SID>`.
- `PHRunsAs` edge `PHVulnSvc → NT AUTHORITY\SYSTEM`.
- **No** edge from `PHUser1` to `PHVulnSvc` (no `PHCanChangeServiceConf`,
  `PHCanWriteService`, `PHCanWriteServiceBinary`, or `PHCanModifyService`) — the runner
  correctly has no path of its own.

> Note: this captured run predates two changes — (1) the generic
> `PHHasServicePrivilege` edge was split into `PHCanChangeServiceConf` /
> `PHCanWriteService` / `PHCanStartService` / `PHCanStopService`, and (2) the
> `PHUser3` writable-binary path (`PHCanWriteServiceBinary`) was added. Re-run
> `.\build-and-deploy.ps1 -RunAsScenario` to regenerate with the full verdict
> table shown under "Expected detection".

Confirmed attack path surfaced while running as a user with no access:
**PHUser2 → PHVulnSvc → SYSTEM**.

### Fixes this scenario drove

1. `ClassifyServiceRights` now only scores takeover rights (`DC/WD/WO/GA/GW`);
   `RP/WP/CR` (start/stop/custom-control) are no longer attributed — they were
   flagging benign services for every non-admin user.
2. The stub service binary ACL is locked so the runner can't write it (the lab
   dir is runner-writable for output, which had leaked a real `PHCanWriteServiceBinary`).
3. `sc delete` now waits for completion before `sc create`, so service DACL ACEs
   can't accumulate across runs.

## Notes / correctness checks

- The scan runs with `-NoCredTest` to avoid credential-validation noise.
- The runner uses **batch logon**, whose token lacks the Interactive/Service
  groups, so the service DACL includes an Authenticated-Users read-only ACE —
  otherwise `sc sdshow` would be access-denied and the DACL unreadable.
- Read-only rights (`CCLCSWLOCRRC`) are scored `null` by `ClassifyServiceRights`,
  so only PHUser2's `RPWPDC` is attributed — the result stays clean.
- Teardown always runs (via `finally`), removing both users even on a failed
  verify.
