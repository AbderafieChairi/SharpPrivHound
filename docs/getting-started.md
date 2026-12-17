# Quick Start

## Requirements

- Windows x64
- .NET Framework 4.6.1 or later
- BloodHound with OpenGraph ingestion support for graph use

## Download

Download `SharpPriv.exe` from the latest GitHub release or build it locally.

The executable is designed to run without companion DLLs.

## Run a Collection

```powershell
.\SharpPriv.exe
```

This writes a timestamped JSON file in the current directory.

To specify a filename:

```powershell
.\SharpPriv.exe -o C:\Temp\privhound.json
```

To list modules:

```powershell
.\SharpPriv.exe -L
```

To run selected modules:

```powershell
.\SharpPriv.exe -M Services,ScheduledTasks,Registry
```

To use console output:

```powershell
.\SharpPriv.exe -f console
```

To skip credential-validation modules:

```powershell
.\SharpPriv.exe -NoCredTest
```
