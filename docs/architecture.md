# Architecture

SharpPrivHound is organized into three main layers:

1. **Engine** initializes core graph nodes and executes collectors.
2. **Collectors** inspect Windows configuration and permissions.
3. **Graph utilities** create nodes, edges, findings, diagnostics, and export JSON.

## Execution Flow

```text
Program
  -> Parse options
  -> Initialize PrivHoundEngine
  -> Register collectors
  -> Apply module selection
  -> Execute collectors
  -> Validate graph
  -> Export OpenGraph JSON
```

## Core Nodes

The engine creates core nodes for:

- Current user
- Computer
- Local Administrators target
- `NT AUTHORITY\SYSTEM`

Collectors add configuration objects and relationship edges.

## Error Handling and Diagnostics

Each collector runs inside a `try/catch` in the engine. If a collector throws,
the engine classifies the exception with `Logger.ClassifyException` into one of:

- `ACCESS_DENIED`
- `RESOURCE_NOT_FOUND`
- `FEATURE_UNAVAILABLE`
- `TIMEOUT`
- `INVALID_ARGUMENT`
- `UNEXPECTED_ERROR`

The code is recorded on the graph via `AddDiagnostic` with severity `WARN` for
access-denied conditions and `ERROR` otherwise, so coverage gaps are visible in
the exported graph rather than silently dropped.

> **Note:** an unhandled exception aborts the remainder of that collector's
> checks. Collectors that need to survive a single failed probe and continue
> with their other checks emit their own per-check diagnostics instead of
> letting the exception propagate to the engine.
