# Architecture

```mermaid
flowchart LR
  A[Sample events / JSON API] --> B[Flask ingestion]
  B --> C[(SQLite event store)]
  C --> D[Rule engine]
  D --> E[(Alert store)]
  E --> F[Analyst dashboard]
  F --> G[Incident register]
```

The first release is intentionally local-first and lightweight. It stores event fields, evaluates deterministic rules, then persists alerts and incident records in SQLite. It does not automatically collect endpoint telemetry.
