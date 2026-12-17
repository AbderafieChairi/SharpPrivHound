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
