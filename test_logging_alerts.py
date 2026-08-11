import tempfile
import unittest
from pathlib import Path

from honeypot import AlertManager, EventLogger


class LoggingAndAlertTests(unittest.IsolatedAsyncioTestCase):
    async def test_json_log_rotation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            logger = EventLogger(path, max_log_bytes=180, log_backups=2)
            for index in range(8):
                await logger.write({"service": "test", "event": "rotation", "ip": "192.0.2.1", "index": index})
            self.assertTrue(path.exists())
            self.assertTrue(Path(str(path) + ".1").exists())
            self.assertFalse(Path(str(path) + ".3").exists())

    async def test_alert_failure_is_returned(self) -> None:
        manager = AlertManager("https://discord.com/api/webhooks/test", False)

        def fail(_title: str, _message: str) -> None:
            raise OSError("delivery unavailable")

        manager._discord = fail  # type: ignore[method-assign]
        results = await manager.send("test", "test", "192.0.2.3")
        self.assertEqual(results[0]["channel"], "discord")
        self.assertEqual(results[0]["status"], "failed")
        self.assertIn("delivery unavailable", results[0]["error"])


if __name__ == "__main__":
    unittest.main()
