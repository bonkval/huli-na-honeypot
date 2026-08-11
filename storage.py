"""SQLite persistence, retention, analytics, and exports for Huli na!."""

from __future__ import annotations

import csv
import json
import sqlite3
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable


class SQLiteStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=10000")
        return connection

    @contextmanager
    def _database(self) -> Any:
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._database() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    service TEXT,
                    event TEXT,
                    ip TEXT,
                    source_port INTEGER,
                    severity TEXT,
                    risk_score INTEGER DEFAULT 0,
                    classification TEXT,
                    method TEXT,
                    path TEXT,
                    user_agent TEXT,
                    enrichment_json TEXT,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
                CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);
                CREATE TABLE IF NOT EXISTS alert_deliveries (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_id INTEGER,
                    ip TEXT,
                    severity TEXT,
                    channel TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error TEXT,
                    FOREIGN KEY(event_id) REFERENCES events(id)
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alert_deliveries(timestamp DESC);
                """
            )

    def add_event(self, event: dict[str, Any]) -> int:
        payload = json.dumps(event, ensure_ascii=False, separators=(",", ":"))
        with self._database() as db:
            cursor = db.execute(
                """INSERT INTO events
                (timestamp,service,event,ip,source_port,severity,risk_score,classification,method,path,user_agent,payload_json)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    event.get("timestamp"), event.get("service"), event.get("event"), event.get("ip"),
                    event.get("source_port"), event.get("severity"), event.get("risk_score", 0),
                    event.get("classification"), event.get("method"), event.get("path"),
                    event.get("user_agent"), payload,
                ),
            )
            return int(cursor.lastrowid)

    def update_enrichment(self, event_id: int, enrichment: dict[str, Any]) -> None:
        encoded = json.dumps(enrichment, ensure_ascii=False, separators=(",", ":"))
        with self._database() as db:
            row = db.execute("SELECT payload_json FROM events WHERE id=?", (event_id,)).fetchone()
            if not row:
                return
            payload = json.loads(row[0])
            payload["enrichment"] = enrichment
            db.execute(
                "UPDATE events SET enrichment_json=?, payload_json=? WHERE id=?",
                (encoded, json.dumps(payload, ensure_ascii=False, separators=(",", ":")), event_id),
            )

    def add_alert_delivery(self, event: dict[str, Any], result: dict[str, str]) -> None:
        with self._database() as db:
            db.execute(
                "INSERT INTO alert_deliveries(timestamp,event_id,ip,severity,channel,status,error) VALUES(?,?,?,?,?,?,?)",
                (
                    datetime.now(timezone.utc).isoformat(), event.get("storage_id"), event.get("ip"),
                    event.get("severity"), result.get("channel"), result.get("status"), result.get("error"),
                ),
            )

    def query_events(self, limit: int = 1000, search: str = "", severity: str = "all") -> list[dict[str, Any]]:
        clauses: list[str] = []
        parameters: list[Any] = []
        if severity != "all":
            clauses.append("severity=?")
            parameters.append(severity)
        if search:
            clauses.append("(ip LIKE ? OR path LIKE ? OR classification LIKE ? OR event LIKE ?)")
            needle = f"%{search}%"
            parameters.extend((needle, needle, needle, needle))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        parameters.append(max(1, min(limit, 10000)))
        with self._database() as db:
            rows = db.execute(f"SELECT id,payload_json,enrichment_json FROM events{where} ORDER BY id DESC LIMIT ?", parameters).fetchall()
        events: list[dict[str, Any]] = []
        for row in rows:
            event = json.loads(row["payload_json"])
            event["storage_id"] = row["id"]
            if row["enrichment_json"]:
                event["enrichment"] = json.loads(row["enrichment_json"])
            events.append(event)
        return events

    def analytics(self, hours: int = 24) -> dict[str, Any]:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        with self._database() as db:
            rows = db.execute(
                "SELECT timestamp,service,ip,severity,risk_score,path FROM events WHERE timestamp>=? ORDER BY timestamp",
                (cutoff,),
            ).fetchall()
            alerts = db.execute(
                "SELECT channel,status,COUNT(*) AS count FROM alert_deliveries WHERE timestamp>=? GROUP BY channel,status",
                (cutoff,),
            ).fetchall()
        severity = Counter(str(row["severity"] or "informational") for row in rows)
        service = Counter("SSH" if str(row["service"] or "").startswith("ssh") else "HTTP" for row in rows)
        ips = Counter(str(row["ip"] or "unknown") for row in rows)
        paths = Counter(str(row["path"]) for row in rows if row["path"])
        buckets: Counter[str] = Counter()
        for row in rows:
            try:
                stamp = datetime.fromisoformat(str(row["timestamp"]))
                buckets[stamp.strftime("%Y-%m-%d %H:00")] += 1
            except ValueError:
                continue
        return {
            "hours": hours,
            "total": len(rows),
            "unique_ips": len(ips),
            "average_risk": round(sum(int(row["risk_score"] or 0) for row in rows) / max(len(rows), 1), 1),
            "severity": dict(severity),
            "service": dict(service),
            "top_ips": ips.most_common(10),
            "top_paths": paths.most_common(10),
            "timeline": sorted(buckets.items()),
            "alerts": [dict(row) for row in alerts],
        }

    def alert_history(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._database() as db:
            return [dict(row) for row in db.execute("SELECT * FROM alert_deliveries ORDER BY id DESC LIMIT ?", (limit,))]

    def prune(self, retention_days: int = 30, max_events: int = 100000) -> dict[str, int]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))).isoformat()
        with self._database() as db:
            old = db.execute("DELETE FROM events WHERE timestamp < ?", (cutoff,)).rowcount
            excess = db.execute(
                "DELETE FROM events WHERE id NOT IN (SELECT id FROM events ORDER BY id DESC LIMIT ?)",
                (max(100, max_events),),
            ).rowcount
            db.execute("DELETE FROM alert_deliveries WHERE event_id IS NOT NULL AND event_id NOT IN (SELECT id FROM events)")
        return {"expired": max(old, 0), "excess": max(excess, 0)}

    def import_jsonl_if_empty(self, path: Path) -> int:
        with self._database() as db:
            if int(db.execute("SELECT COUNT(*) FROM events").fetchone()[0]) > 0:
                return 0
        if not path.exists():
            return 0
        imported = 0
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                self.add_event(event)
                imported += 1
        return imported

    def export_json(self, path: Path, events: Iterable[dict[str, Any]]) -> None:
        path.write_text(json.dumps(list(events), indent=2, ensure_ascii=False), encoding="utf-8")

    def export_csv(self, path: Path, events: Iterable[dict[str, Any]]) -> None:
        columns = ("timestamp", "severity", "risk_score", "ip", "service", "event", "classification", "method", "path")
        with path.open("w", newline="", encoding="utf-8-sig") as handle:
            writer = csv.DictWriter(handle, fieldnames=columns, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(events)
