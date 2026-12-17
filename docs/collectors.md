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

Use `-L` to display available names. Names are passed to `-M` or `-SkipChecks` as comma-separated values.
