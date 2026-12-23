# Collectors

Collectors implement `ICollector` and expose a stable module name.

```csharp
public interface ICollector
{
    string Name { get; }
    void Execute(GraphBuilder graph);
    void PrintConsole(GraphBuilder graph);
}
```

The current implementation registers around 30 collectors in `Program.cs`. See
[catalog.md](catalog.md) for the full list of checks and the techniques they map to.

## Major Areas

The current implementation includes modules for:

- Services and scheduled tasks
- Registry and autorun configuration
- Token privileges and UAC
- Credential stores and login validation
- GPP and unattend files
- File and sensitive-data analysis
- COM and named-pipe permissions
- Network and Active Directory inventory
- System defense configuration
- Event and cloud inventory
- IIS/AppCmd
- Windows patch and CVE candidates

## Module Selection

Use `-L` (or `-ListModules`) to display available names. Names are passed to
`-M` / `-Modules` to run only those collectors, or to `-SkipChecks` to exclude
them, as comma-separated values.

## Diagnostics Convention

A collector should let an unexpected exception propagate so the engine can
record a classified diagnostic (see [Architecture](architecture.md)). When a
collector performs several independent probes and should keep running past a
single failure, it emits its own per-check diagnostic via `graph.AddDiagnostic`
instead, so one denied probe does not skip the collector's remaining checks.
