"""Generate synthetic TEST-NET portfolio data without contacting the network."""

from datetime import datetime, timedelta, timezone
from pathlib import Path

from storage import SQLiteStore
from threat_analyzer import ThreatAnalyzer


def main() -> None:
    output = Path("demo/huli_na_demo.db")
    output.parent.mkdir(parents=True, exist_ok=True)
    store = SQLiteStore(output)
    analyzer = ThreatAnalyzer(["127.0.0.1"])
    scenarios = [
        ("203.0.113.10", "http-decoy", "request", "GET", "/.env", "Nikto/2.5"),
        ("198.51.100.24", "http-decoy", "request", "GET", "/wp-admin", "curl/8.0"),
        ("192.0.2.44", "ssh-decoy", "login_attempt", "", "", ""),
        ("203.0.113.72", "http-decoy", "request", "GET", "/", "Mozilla/5.0"),
    ]
    now = datetime.now(timezone.utc)
    for index in range(48):
        ip, service, name, method, path, agent = scenarios[index % len(scenarios)]
        event = analyzer.analyze({
            "timestamp": (now - timedelta(minutes=(47 - index) * 18)).isoformat(),
            "service": service, "event": name, "ip": ip, "source_port": 40000 + index,
            "method": method, "path": path, "user_agent": agent,
            "credentials_stored": False,
        })
        store.add_event(event)
    print(f"Synthetic demo database: {output.resolve()}")


if __name__ == "__main__":
    main()
