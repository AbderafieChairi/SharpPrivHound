# Output Format

SharpPrivHound writes a generic OpenGraph JSON document:

```json
{
  "metadata": {
    "source_kind": ""
  },
  "graph": {
    "nodes": [],
    "edges": []
  },
  "extracted_credentials": [],
  "validated_credentials": [],
  "findings": [],
  "diagnostics": []
}
```

## Nodes and Edges

Nodes contain an ID, kinds, and properties. Edges contain:

- Start endpoint
- End endpoint
- Relationship kind
- Optional edge properties

The graph is validated before writing. Node IDs must be unique, edge endpoints must reference existing nodes, and edge IDs must be unique.

## Diagnostics

Collector failures are represented as structured diagnostics with:

- Collector name
- Operation
- Error code
- Severity
- Message
- Optional path
- Exception type
