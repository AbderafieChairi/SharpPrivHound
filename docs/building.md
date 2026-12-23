# Building

## Requirements

- .NET SDK with .NET Framework 4.6.1 reference assemblies
- Windows or a compatible build environment
- Python 3.12 for catalog tooling

## Build

```powershell
dotnet restore SharpPrivHound.csproj
dotnet build SharpPrivHound.sln -c Release
```

The executable is written to:

```text
bin/Release/SharpPriv.exe
```

## Target Framework

The project targets **.NET Framework 4.6.1** (`net461`) and builds an x64 image
(`PlatformTarget=x64`, `Prefer32Bit=false`). This is deliberate: 4.6.1 is present
by default on supported Windows versions, so the binary runs without pulling in a
.NET runtime, and the x64 target avoids WOW64 file-system redirection
(`System32` -> `SysWOW64`) that would otherwise hide real `System32` paths from
the collectors. The trade-off is that newer C#/runtime and tooling features are
not available.

Dependencies are merged into the single `SharpPriv.exe` via Costura.Fody, so
there are no sidecar DLLs to deploy.

## Validate the Catalog

```powershell
python build_lists/validate_windows_version_defs.py `
  build_lists/windows_version_exploits.json.gz `
  --max-gzip-bytes 50000
```

## Run Catalog Unit Tests

```powershell
python -m unittest build_lists/test_update_windows_version_defs.py
```
