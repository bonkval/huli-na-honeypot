# Portfolio presentation

## Suggested project summary

Huli na! is a Windows-friendly SSH/HTTP behavioral decoy built with Python,
asyncio, Tkinter, SQLite, and optional AsyncSSH. It turns unwanted contact into
searchable telemetry, severity-aware alerts, enrichment, analytics, and incident
reports while deliberately refusing access and minimizing collected secrets.

## Technical talking points

- Async network listeners and clean shutdown across a GUI/background-loop boundary
- Evidence-based classification with explicit false-positive language
- WAL-mode SQLite repository, indexes, migration, retention, and exports
- Real SSH authentication rejection without storing passwords
- Backpressure and rate limits at multiple scopes
- Optional dependencies and graceful degraded modes
- DPAPI secret protection and opt-in third-party enrichment
- Cross-platform CI and integration/concurrency tests

## Included portfolio media

1. `screenshots/overview.png` with synthetic severity variety and traffic graph
2. `screenshots/activity.png` with score reasons in the event inspector
3. `screenshots/analytics.png` with sources, paths, and alert delivery
4. `screenshots/settings.png` with safe defaults and privacy controls
5. `Huli_na_demo.mp4`, a short synthetic walk-through
6. `../output/pdf/Huli_na_sample_incident_report.pdf`, a rendered report

Use `generate_demo_data.py` to create synthetic TEST-NET data. Never publish real
source IPs, webhook values, database files, or live event logs.

`tools/capture_portfolio.py` enables a dedicated demo mode which masks the LAN
address and clears integration secrets before capturing any frame.
