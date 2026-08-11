# Privacy

## Collected

- UTC timestamp, source IP/port, service and event type
- HTTP method, path, user agent, and declared content length
- SSH client version, hashed username, password length, and key algorithm
- Derived risk score, severity, classification, and reasons
- Optional geographic/reputation fields
- Alert channel delivery status and error message

## Never retained

- Password content
- HTTP request bodies or submitted form values
- SSH public-key material
- A reversible username value

## Retention

SQLite events are pruned by configured age and maximum count whenever monitoring
starts. JSONL rotates at approximately 5 MB with three backups. Report exports
are user-directed files and are not automatically deleted.

## External processing

Discord receives alert summaries when configured. AbuseIPDB receives public
source IPs only when the user enables external enrichment and supplies an API
key. GeoLite2 databases are processed locally. Review local law and policy before
collecting IP addresses.
