---
name: create-collector
description: Create a new SharpPrivHound ICollector module with graph nodes and edges, evidence properties, bounded execution, diagnostics, console output, registration, documentation, and lab coverage.
---

# Create Collector

Use this skill when asked to add a collector module to SharpPrivHound.

## Start by mapping the collector

Before editing:

1. Identify the requested Windows surface and MITRE techniques.
2. Find existing overlapping collectors and reusable helpers.
3. Confirm whether the check is:
   - confirmed exploitation evidence
   - an attack-path candidate
   - inventory evidence
   - runtime/ACL state that is not yet confirmed
4. List the exact graph node kinds, edge kinds, findings, properties, and limits.
5. Inspect [ICollector.cs](/workspaces/SharpPrivHound/Interfaces/ICollector.cs),
   [PrivHoundEngine.cs](/workspaces/SharpPrivHound/Engine/PrivHoundEngine.cs),
   [GraphBuilder.cs](/workspaces/SharpPrivHound/Utils/GraphBuilder.cs), and
   [Program.cs](/workspaces/SharpPrivHound/Program.cs).

Do not duplicate a module when an existing collector should be extended.
Keep credential-bearing logic in the credential pipeline unless there is a
clear collector-specific source.

## Implementation checklist

Create the implementation under `Collectors/`. Put reusable native structures,
P/Invoke code, parsers, and safe platform helpers under `Utils/`.

Every collector must:

```csharp
public class ExampleCollector : ICollector
{
    public string Name => "Example";

    public void Execute(GraphBuilder graph)
    {
    }

    public void PrintConsole(GraphBuilder graph)
    {
        CollectorConsole.PrintSection(graph, Name);
    }
}
```

For complex collectors, keep `Execute` orchestrating focused private methods
instead of putting the full implementation in one method.

## Graph model

Use `GraphBuilder.NewId()` for stable node IDs and include `hostname` on nodes.

Use existing kinds and edges when possible. For a new kind:

- Add it to custom-node documentation/export output if it will be visible in
  BloodHound.
- Make node names stable and uppercase where the existing graph convention
  requires it.
- Use current-user, target, and service nodes already created by
  `PrivHoundEngine.InitializeCoreNodes()`.
- Never create duplicate nodes or edges for the same source, target, kind,
  and object.

Register edges only when their preconditions are supported by evidence.
Do not turn inventory into an exploitation claim. Finding descriptions must
separate:

- what was observed
- what remains unverified
- the authorized follow-up or abuse condition

## Evidence properties

Use [EvidenceProperties.cs](/workspaces/SharpPrivHound/Utils/EvidenceProperties.cs)
for applicable inventory or configuration nodes:

- `readable`
- `enabled`
- `executable`
- `writable`
- `runtime_state_unknown`

Also add evidence when useful:

- `matching_allow`
- `matching_deny`
- `acl_reason`
- `reparse_point`
- `confidence`
- `runtime_state`
- `scope`

Do not report `enabled=true` as credential recovery or confirmed exploitation.
For example, `AutoAdminLogon=1` alone does not prove that a plaintext password
is readable.

## Bounded execution

Every filesystem, registry, COM, WMI, event-log, or network enumeration must
have limits suitable for the collector:

- maximum result count
- maximum directory depth
- maximum visited directories/files
- maximum elapsed time
- maximum bytes or records per artifact
- skip reparse points and symlinks unless intentionally traversed safely
- stop and report limit reached instead of continuing indefinitely

For user profiles and recent-file scans, prefer a bounded depth-first walk over
unbounded `SearchOption.AllDirectories` recursion.

## Diagnostics

Never use an empty `catch {}`.

Catch and report meaningful exceptions with:

```csharp
graph.AddDiagnostic(Name, "OperationName",
    Logger.ClassifyException(ex),
    ex is UnauthorizedAccessException ? "WARN" : "ERROR",
    Logger.SafeExceptionMessage(ex), path);
```

Use diagnostics for:

- access denied
- missing or inaccessible registry keys
- unsupported OS features
- unavailable COM/WMI objects
- malformed XML, JSON, YAML, or native structures
- P/Invoke failures
- scan limits
- reparse-point skips
- runtime state uncertainty

For warnings that may be expected on systems without the feature, use severity
`WARN` or `INFO` and a specific code. Do not throw for ordinary feature
absence.

## Credential handling

Any extracted secret must use
`GraphBuilder.AddExtractedCredential()` and
`GraphBuilder.AddValidatedCredential()` rather than directly mutating
`ExtractedCreds` or `ValidatedCreds`.

Do not place plaintext passwords in:

- graph node properties
- findings
- console output
- abuse instructions
- exception messages

Graph nodes may contain source, username, target, evidence state, and
`credentials_recovered=true`, but not the plaintext secret.
Use `-IncludeSecrets` or `INCLUDE_SECRETS=TRUE` only for explicit JSON export
that has already been requested.

Redact or avoid secret values in logs and console output.

## Console output

Add a `PrintConsole` implementation.

- Default to `CollectorConsole.PrintSection(graph, Name)` unless the collector
  needs structured winPEAS-style detail.
- Print a clear no-findings result.
- Print only metadata and evidence, never plaintext credentials or ticket
  material.
- Cap console item counts.

## Registration

Register the collector in [Program.cs](/workspaces/SharpPrivHound/Program.cs):

```csharp
new SharpPrivHound.Collectors.ExampleCollector(options.ExtraOptions)
```

If no options are needed, use the parameterless constructor.

Update `-L`, module filtering, and module-skipping behavior automatically use
the `ICollector.Name` value. Verify exact-name behavior with `-M`.

## Documentation and LAB coverage

For a user-visible collector:

1. Update the **What It Checks** table in [README.md](/workspaces/SharpPrivHound/README.md).
2. Update [docs/collectors.md](/workspaces/SharpPrivHound/docs/collectors.md).
3. Add or update relevant LAB scenario pages under `docs/scenarios/`.
4. Add the scenario module and evidence to
   [tests/scenarios/scenario-manifest.json](/workspaces/SharpPrivHound/tests/scenarios/scenario-manifest.json)
   only when a harness exists.
5. Add an isolated setup/positive control and a negative control when possible.

Do not claim a finding was LAB-tested unless the harness verdict passed and
artifacts were captured.

## Validation

Run the smallest relevant checks:

```powershell
dotnet build SharpPrivHound.sln --configuration Release --no-restore
SharpPriv.exe -L
SharpPriv.exe -M Example -f console
SharpPriv.exe -M Example -f json -o example.json
```

Verify:

- no duplicate nodes or edges
- no plaintext secret in graph nodes or console output
- denied or unavailable checks produce diagnostics
- no reparse-point traversal
- result limits are enforced
- no finding is emitted merely from unknown/unreadable state
- `-NoCredTest` skips credential validation as configured
- JSON validation succeeds

For lab changes, run the smallest matching scenario and verify
`verdict.json`:

```powershell
.\build-and-deploy.ps1 -RunAsScenario -Scenario <id>
.\build-and-deploy.ps1 -TearDown -Scenario <id>
```

Only report success after the build, console/JSON smoke test, and relevant lab
verdict pass.
