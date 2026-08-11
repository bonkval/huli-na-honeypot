import tempfile
import unittest
from pathlib import Path

from storage import SQLiteStore


class SQLiteStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = SQLiteStore(Path(self.temp.name) / "events.db")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_store_query_and_analytics(self) -> None:
        event = {
            "timestamp": "2099-01-01T00:00:00+00:00", "service": "http-decoy", "event": "request",
            "ip": "203.0.113.10", "severity": "high", "risk_score": 50,
            "classification": "Scanner", "method": "GET", "path": "/.env",
        }
        event_id = self.store.add_event(event)
        self.assertGreater(event_id, 0)
        queried = self.store.query_events(search=".env", severity="high")
        self.assertEqual(queried[0]["ip"], "203.0.113.10")
        analytics = self.store.analytics(hours=1000000)
        self.assertEqual(analytics["total"], 1)
        self.assertEqual(analytics["severity"]["high"], 1)

    def test_alert_and_enrichment(self) -> None:
        event = {"timestamp": "2099-01-01T00:00:00+00:00", "ip": "203.0.113.5", "severity": "critical"}
        event["storage_id"] = self.store.add_event(event)
        self.store.update_enrichment(event["storage_id"], {"country": "Example"})
        self.store.add_alert_delivery(event, {"channel": "discord", "status": "delivered", "error": ""})
        self.assertEqual(self.store.query_events()[0]["enrichment"]["country"], "Example")
        self.assertEqual(self.store.alert_history()[0]["status"], "delivered")

    def test_retention_removes_expired_events(self) -> None:
        self.store.add_event({"timestamp": "2000-01-01T00:00:00+00:00", "ip": "192.0.2.1"})
        result = self.store.prune(retention_days=30, max_events=1000)
        self.assertEqual(result["expired"], 1)
        self.assertEqual(self.store.query_events(), [])


if __name__ == "__main__":
    unittest.main()
