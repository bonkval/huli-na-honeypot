# Security and threat model

## Assets protected

- Host availability and disk space
- Discord webhook and API credentials
- Source-IP event history
- Integrity of risk assessments and reports

## Expected threats

- Port scanners and automated enumeration
- High-rate connection floods below network-layer mitigation
- Malformed or oversized HTTP input
- SSH password/public-key attempts
- Notification flooding
- Unbounded log/database growth
- Accidental disclosure of webhooks and enrichment keys

## Controls

- Bounded line/header reads and timeouts
- Global, per-IP concurrent, and per-minute limits
- Alert rate limiting and delivery recording
- SQLite retention by age and maximum event count
- JSONL size rotation with bounded backups
- DPAPI webhook protection for the current Windows account
- No shell, command execution, successful authentication, password storage, or
  HTTP body storage
- Opt-in external enrichment with explicit privacy messaging

## Deployment

Run on infrastructure you own or are authorized to monitor. Use an isolated VM,
container, or segmented VLAN for internet exposure. Do not run beside sensitive
files, production credentials, or privileged internal services. Restrict inbound
firewall scope and outbound access to only required alert/enrichment endpoints.

## Not provided

Huli na! does not block attackers, inspect unrelated traffic, prove attribution,
or replace endpoint protection, a firewall, IDS/IPS, SIEM, or incident response.
