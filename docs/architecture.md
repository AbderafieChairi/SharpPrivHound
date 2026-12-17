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
