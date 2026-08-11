import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from honeypot import ConnectionGuard, EventLogger
from ssh_protocol import asyncssh_available, start_real_ssh


@unittest.skipUnless(asyncssh_available(), "AsyncSSH is not installed")
class SSHProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_ssh_rejects_without_storing_password(self) -> None:
        import asyncssh

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "events.jsonl"
            server = await start_real_ssh(EventLogger(log), ConnectionGuard(), "127.0.0.1", 0, root / "host_key")
            port = server.get_port()
            with self.assertRaises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1", port, username="portfolio-test", password="never-store-this",
                    known_hosts=None, login_timeout=5,
                )
            await asyncio.sleep(0.2)
            server.close()
            await server.wait_closed()
            content = log.read_text(encoding="utf-8")
            self.assertIn('"event":"login_attempt"', content)
            self.assertNotIn("never-store-this", content)


if __name__ == "__main__":
    unittest.main()
