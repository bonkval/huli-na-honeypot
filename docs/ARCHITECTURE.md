# Architecture

```mermaid
flowchart LR
  A[Remote client] --> B[Connection guard]
  B --> C[AsyncSSH or banner decoy]
  B --> D[Async HTTP decoy]
  C --> E[Threat analyzer]
  D --> E
  E --> F[(SQLite event store)]
  E --> G[Rotating JSONL audit stream]
  F --> H[Search and analytics]
  F --> I[CSV JSON PDF reports]
  E --> J[Optional asynchronous enrichment]
  J --> F
  E --> K[Severity threshold]
  K --> L[Windows and Discord alerts]
  L --> M[(Delivery history)]
  H --> N[Huli na! GUI]
  M --> N
```

## Boundaries

- Network handlers never execute submitted commands.
- SSH authentication always returns failure.
- Password values are measured only for length and immediately discarded.
- HTTP bodies are not read into the event model.
- SQLite is the query/analytics source of truth; JSONL is a rotating audit and
  interoperability stream.
- External reputation lookup is opt-in and runs away from the socket path.
- The GUI communicates with the asyncio service through a thread-safe queue.
- Source runs store state beside the project for easy development. Packaged builds
  store settings, keys, logs, and SQLite data under `%LOCALAPPDATA%\Huli na!`
  rather than PyInstaller's temporary extraction directory.

## Degraded modes

- Without AsyncSSH, the SSH port uses the dependency-free banner decoy.
- Without ReportLab, CSV/JSON export remains available.
- Without GeoIP databases or geoip2, scope classification still works.
- Without a webhook, Windows alerts and local event storage continue.
