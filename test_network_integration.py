import asyncio
import json
import tempfile
import unittest
from pathlib import Path

from honeypot import AlertManager, ConnectionGuard, EventLogger, Honeypot, MAX_LINE
from threat_analyzer import ThreatAnalyzer


class NetworkIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_http_decoy_and_concurrent_clients(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "events.jsonl"
            logger = EventLogger(path, event_transform=ThreatAnalyzer().analyze)
            app = Honeypot(logger, AlertManager(None, False), ConnectionGuard(100, 100, 1000))
            server = await asyncio.start_server(app.http_client, "127.0.0.1", 0, limit=MAX_LINE)
            port = server.sockets[0].getsockname()[1]

            async def request(target: str) -> bytes:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                writer.write(f"GET {target} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: test\r\n\r\n".encode())
                await writer.drain()
                response = await reader.read()
                writer.close()
                await writer.wait_closed()
                return response

            responses = await asyncio.gather(*(request("/.env" if index == 0 else "/") for index in range(25)))
            self.assertTrue(all(response.startswith(b"HTTP/1.1 200") for response in responses))
            server.close()
            await server.wait_closed()
            events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
            probe = next(event for event in events if event.get("path") == "/.env")
            self.assertIn(probe["severity"], {"high", "critical"})


if __name__ == "__main__":
    unittest.main()
