# Huli na!

> You touched the decoy. We noticed.

![Huli na! security overview](docs/screenshots/overview.png)

Huli na! is a GUI-first SSH and HTTP behavioral decoy for systems and networks
you are authorized to monitor. It records connection metadata, scores observed
behavior, enriches source addresses when explicitly enabled, and sends
severity-aware alerts without retaining passwords or HTTP request bodies.

## Start

Double-click `Huli na!.bat`, select **Start monitoring**, and use **Run listener
self-test**. Normal operation, event inspection, analytics, exports, and alert
tests are all available in the GUI; PowerShell is not required.

Defaults:

- Bind mode: `0.0.0.0` (all local interfaces)
- SSH decoy: port `2222`
- HTTP decoy: port `8080`
- Database: `huli_na.db`
- Retention: 30 days / 100,000 events
- Alerts: suspicious and above

## Capabilities

- Full SSHv2 negotiation through AsyncSSH with a banner-only fallback
- HTTP management-console decoy
- Trusted IPv4/IPv6 addresses and CIDR ranges
- Behavioral scores and Trusted/Informational/Suspicious/High/Critical labels
- Scanner, automation, exploit-path, burst, login, and cross-service signals
- SQLite search, retention, indexes, analytics, and alert-delivery history
- Rotating JSONL compatibility log
- CSV, JSON, and designed PDF incident reports
- Windows and Discord notifications with delivery/failure tracking
- Windows DPAPI encrypted webhook storage
- Optional offline GeoLite2 City/ASN enrichment
- Opt-in AbuseIPDB reputation checks for public IP addresses
- Global, per-IP, and per-minute connection safety limits
- One-click listener and Discord self-tests

## Install from source

```text
python -m pip install -r requirements.txt
python honeypot_gui.py
```

The application continues to run without optional packages: AsyncSSH falls back
to the banner decoy, GeoIP fields remain empty, and PDF export explains which
dependency is missing.

## Enrichment privacy

Offline scope detection is always local. GeoLite2 lookups remain local when the
user supplies database files. AbuseIPDB is disabled by default; when explicitly
enabled, public source IPs are sent to its official `check` endpoint using an
API key entered in Settings and optionally protected with Windows DPAPI. The
`ABUSEIPDB_API_KEY` environment variable remains a deployment alternative. Private, loopback, multicast, and
reserved addresses are never submitted.

## Build a Windows release

Double-click `build_release.bat`. It runs the test suite and creates
`dist/Huli na!.exe` with PyInstaller, then builds the installer automatically
when Inno Setup is available. `sign_release.bat` supports Authenticode signing when the owner
provides a valid code-signing certificate thumbprint.

## Test

```text
python -m unittest -v
```

Tests cover scoring, allowlists, enrichment scope, SQLite, retention primitives,
connection limits, 25 concurrent HTTP clients, exploit-path classification, and
real SSH authentication rejection without password retention. GitHub Actions
runs the suite on Windows and Linux with Python 3.11 and 3.13.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security and threat model](docs/SECURITY.md)
- [Privacy](docs/PRIVACY.md)
- [Portfolio presentation](docs/PORTFOLIO.md)
- [Demo recording script](docs/DEMO_SCRIPT.md)
- [Release process](docs/RELEASE.md)

Portfolio media is included in [`docs/screenshots`](docs/screenshots) and the
short [`Huli na! demo video`](docs/Huli_na_demo.mp4) uses synthetic TEST-NET
addresses only.

## Scope

Huli na! is a behavioral decoy and early-warning sensor, not a firewall or full
intrusion-detection system. Scores characterize evidence, not a person's
identity or intent. Internet-facing deployments belong in an isolated VM,
container, or segmented VLAN with no sensitive data.
