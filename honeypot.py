"""Small, defensive TCP/HTTP honeypot for a Windows lab machine.

This service records connection metadata, never authenticates a user, and never
stores submitted passwords or HTTP request bodies.
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import hashlib
import json
import os
import platform
import signal
import threading
import time
import urllib.request
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


MAX_LINE = 8_192
READ_TIMEOUT = 12
ALERT_WINDOW_SECONDS = 60
ALERTS_PER_IP_PER_WINDOW = 3


class ConnectionGuard:
    def __init__(self, max_clients: int = 200, per_ip_clients: int = 12, per_ip_per_minute: int = 60) -> None:
        self.max_clients = max_clients
        self.per_ip_clients = per_ip_clients
        self.per_ip_per_minute = per_ip_per_minute
        self.active_total = 0
        self.active_by_ip: dict[str, int] = defaultdict(int)
        self.recent: dict[str, deque[float]] = defaultdict(deque)

    def admit(self, ip: str) -> str | None:
        now = time.monotonic()
        history = self.recent[ip]
        while history and history[0] < now - 60:
            history.popleft()
        if self.active_total >= self.max_clients:
            return "global_concurrency_limit"
        if self.active_by_ip[ip] >= self.per_ip_clients:
            return "per_ip_concurrency_limit"
        if len(history) >= self.per_ip_per_minute:
            return "per_ip_rate_limit"
        history.append(now)
        self.active_total += 1
        self.active_by_ip[ip] += 1
        return None

    def release(self, ip: str) -> None:
        self.active_total = max(0, self.active_total - 1)
        self.active_by_ip[ip] = max(0, self.active_by_ip[ip] - 1)


class EventLogger:
    def __init__(
        self,
        path: Path,
        event_sink: Callable[[dict[str, Any]], None] | None = None,
        event_transform: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        event_store: Any | None = None,
        max_log_bytes: int = 5_000_000,
        log_backups: int = 3,
    ) -> None:
        self.path = path
        self.event_sink = event_sink
        self.event_transform = event_transform
        self.event_store = event_store
        self.max_log_bytes = max_log_bytes
        self.log_backups = log_backups
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = asyncio.Lock()

    async def write(self, event: dict[str, Any]) -> None:
        if self.event_transform:
            event = self.event_transform(event)
        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **event,
        }
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"
        async with self._lock:
            storage_id = await asyncio.to_thread(self._persist, event, line)
        if storage_id is not None:
            event["storage_id"] = storage_id
        if self.event_sink:
            self.event_sink(event)

    def _persist(self, event: dict[str, Any], line: str) -> int | None:
        if self.path.exists() and self.path.stat().st_size + len(line.encode("utf-8")) > self.max_log_bytes:
            self._rotate()
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(line)
            handle.flush()
        if not self.event_store:
            return None
        try:
            return self.event_store.add_event(event)
        except Exception as exc:
            event["storage_error"] = f"{type(exc).__name__}: {exc}"[:500]
            return None

    def _rotate(self) -> None:
        if self.log_backups <= 0:
            self.path.unlink(missing_ok=True)
            return
        oldest = self.path.with_name(f"{self.path.name}.{self.log_backups}")
        oldest.unlink(missing_ok=True)
        for number in range(self.log_backups - 1, 0, -1):
            source = self.path.with_name(f"{self.path.name}.{number}")
            if source.exists():
                source.replace(self.path.with_name(f"{self.path.name}.{number + 1}"))
        if self.path.exists():
            self.path.replace(self.path.with_name(f"{self.path.name}.1"))


class AlertManager:
    def __init__(self, webhook_url: str | None, windows_alerts: bool) -> None:
        self.webhook_url = webhook_url
        self.windows_alerts = windows_alerts and platform.system() == "Windows"
        self._recent: dict[str, deque[float]] = defaultdict(deque)

    def _allowed(self, ip: str) -> bool:
        now = time.monotonic()
        history = self._recent[ip]
        while history and now - history[0] > ALERT_WINDOW_SECONDS:
            history.popleft()
        if len(history) >= ALERTS_PER_IP_PER_WINDOW:
            return False
        history.append(now)
        return True

    async def send(self, title: str, message: str, ip: str) -> list[dict[str, str]]:
        if not self._allowed(ip):
            return [{"channel": "all", "status": "rate_limited", "error": "Per-IP alert limit reached"}]
        jobs: list[tuple[str, Any]] = []
        if self.windows_alerts:
            jobs.append(("windows", asyncio.to_thread(self._windows_message, title, message)))
        if self.webhook_url:
            jobs.append(("discord", asyncio.to_thread(self._discord, title, message)))
        if not jobs:
            return []
        outcomes = await asyncio.gather(*(job for _, job in jobs), return_exceptions=True)
        results: list[dict[str, str]] = []
        for (channel, _), outcome in zip(jobs, outcomes):
            if isinstance(outcome, BaseException):
                results.append({"channel": channel, "status": "failed", "error": str(outcome)[:500]})
            else:
                results.append({"channel": channel, "status": "delivered", "error": ""})
        return results

    async def test_discord(self) -> None:
        if not self.webhook_url:
            raise ValueError("No Discord webhook is configured.")
        await asyncio.to_thread(self._discord, "Huli na! test", "Discord alerts are configured correctly. You knocked. We noticed.")

    @staticmethod
    def _windows_message(title: str, message: str) -> None:
        # Run each MessageBox on a daemon thread so closing the service does not
        # wait for a user to dismiss the notification.
        def show() -> None:
            ctypes.windll.user32.MessageBoxW(0, message, title, 0x00001040)

        threading.Thread(target=show, daemon=True).start()

    def _discord(self, title: str, message: str) -> None:
        assert self.webhook_url is not None
        body = json.dumps(
            {"content": f"**{title}**\n{message}", "allowed_mentions": {"parse": []}}
        ).encode("utf-8")
        request = urllib.request.Request(
            self.webhook_url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "HuliNa-Decoy/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=5):
            pass


def peer_details(writer: asyncio.StreamWriter) -> tuple[str, int | None]:
    peer = writer.get_extra_info("peername")
    if isinstance(peer, tuple) and peer:
        return str(peer[0]), int(peer[1]) if len(peer) > 1 else None
    return "unknown", None


async def read_line(reader: asyncio.StreamReader, timeout: float = READ_TIMEOUT) -> bytes:
    try:
        return await asyncio.wait_for(reader.readline(), timeout=timeout)
    except (asyncio.TimeoutError, asyncio.LimitOverrunError):
        return b""


def safe_text(value: bytes, limit: int = 200) -> str:
    return value.decode("utf-8", errors="replace").strip()[:limit]


class Honeypot:
    def __init__(self, logger: EventLogger, alerts: AlertManager, guard: ConnectionGuard | None = None) -> None:
        self.logger = logger
        self.alerts = alerts
        self.guard = guard or ConnectionGuard()

    async def ssh_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip, source_port = peer_details(writer)
        rejection = self.guard.admit(ip)
        if rejection:
            await self.logger.write({"service": "ssh-decoy", "event": "connection_rejected", "ip": ip, "source_port": source_port, "reason": rejection})
            writer.close()
            await writer.wait_closed()
            return
        await self.logger.write({"service": "ssh-decoy", "event": "connect", "ip": ip, "source_port": source_port})
        await self.alerts.send("SSH decoy connection", f"Connection from {ip}:{source_port}", ip)
        try:
            writer.write(b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n")
            await writer.drain()
            first = await read_line(reader, 3)

            # Real SSH clients send their own SSH banner. We log only the banner,
            # then close because this decoy does not implement cryptography.
            if first.startswith(b"SSH-"):
                await self.logger.write(
                    {"service": "ssh-decoy", "event": "client_banner", "ip": ip, "banner": safe_text(first)}
                )
                return

            # Telnet/netcat-style visitors see a familiar login prompt. Password
            # bytes are consumed and immediately discarded.
            writer.write(b"Unauthorized access prohibited.\r\nlogin: ")
            await writer.drain()
            username_raw = first or await read_line(reader)
            username = safe_text(username_raw, 64)
            writer.write(b"Password: ")
            await writer.drain()
            password_raw = await read_line(reader)
            password_length = len(password_raw.rstrip(b"\r\n"))
            del password_raw
            await self.logger.write(
                {
                    "service": "ssh-decoy",
                    "event": "login_attempt",
                    "ip": ip,
                    "username_sha256": hashlib.sha256(username.encode()).hexdigest() if username else None,
                    "password_length": password_length,
                    "credentials_stored": False,
                }
            )
            await self.alerts.send("SSH login attempt", f"Rejected login attempt from {ip}", ip)
            writer.write(b"Permission denied, please try again.\r\n")
            await writer.drain()
        except (ConnectionError, asyncio.TimeoutError):
            pass
        finally:
            self.guard.release(ip)
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass

    async def http_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ip, source_port = peer_details(writer)
        rejection = self.guard.admit(ip)
        if rejection:
            await self.logger.write({"service": "http-decoy", "event": "connection_rejected", "ip": ip, "source_port": source_port, "reason": rejection})
            writer.close()
            await writer.wait_closed()
            return
        await self.logger.write(
            {"service": "http-decoy", "event": "connect", "ip": ip, "source_port": source_port}
        )
        await self.alerts.send("HTTP decoy connection", f"Connection from {ip}:{source_port}", ip)
        try:
            request_line_raw = await read_line(reader)
            if not request_line_raw:
                return
            request_line = safe_text(request_line_raw, MAX_LINE)
            parts = request_line.split()
            method, target = (parts[0], parts[1]) if len(parts) >= 2 else ("INVALID", "/")
            headers: dict[str, str] = {}
            total = len(request_line_raw)
            while total < 32_768:
                line = await read_line(reader)
                total += len(line)
                if line in (b"", b"\r\n", b"\n"):
                    break
                name, separator, value = safe_text(line, MAX_LINE).partition(":")
                if separator:
                    headers[name.lower().strip()] = value.strip()

            event = {
                "service": "http-decoy",
                "event": "request",
                "ip": ip,
                "source_port": source_port,
                "method": method[:16],
                "path": target.split("?", 1)[0][:512],
                "user_agent": headers.get("user-agent", "")[:300],
                "content_length": headers.get("content-length"),
                "request_body_stored": False,
            }
            await self.logger.write(event)

            body = self._dashboard(method)
            response = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Cache-Control: no-store\r\n"
                "X-Content-Type-Options: nosniff\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii") + body
            writer.write(response)
            await writer.drain()
        except (ConnectionError, asyncio.TimeoutError):
            pass
        finally:
            self.guard.release(ip)
            writer.close()
            try:
                await writer.wait_closed()
            except ConnectionError:
                pass

    @staticmethod
    def _dashboard(method: str) -> bytes:
        notice = "Authentication failed." if method.upper() == "POST" else "System dashboard"
        html = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Operations Console</title>
<style>body{{font:15px Segoe UI;background:#111827;color:#d1d5db;margin:0}}main{{max-width:760px;margin:8vh auto;padding:32px;background:#1f2937;border-radius:8px}}input,button{{box-sizing:border-box;width:100%;margin:7px 0;padding:11px}}button{{background:#2563eb;color:white;border:0}}.warn{{color:#f59e0b}}</style></head>
<body><main><h1>Operations Console</h1><p class="warn">{notice}</p>
<p>Service status: <b>DEGRADED</b></p><form method="post"><label>User</label><input name="username" autocomplete="off">
<label>Password</label><input name="password" type="password"><button>Sign in</button></form></main></body></html>"""
        return html.encode("utf-8")


async def run(args: argparse.Namespace) -> None:
    logger = EventLogger(args.log)
    alerts = AlertManager(os.getenv("DISCORD_WEBHOOK_URL"), not args.no_windows_alerts)
    guard = ConnectionGuard(args.max_clients, args.per_ip_clients, args.per_ip_per_minute)
    app = Honeypot(logger, alerts, guard)
    if args.real_ssh:
        from ssh_protocol import asyncssh_available, start_real_ssh
        if not asyncssh_available():
            raise RuntimeError("--real-ssh requires AsyncSSH: python -m pip install asyncssh")
        ssh_server = await start_real_ssh(logger, guard, args.host, args.ssh_port, Path("data/ssh_host_key"))
    else:
        ssh_server = await asyncio.start_server(app.ssh_client, args.host, args.ssh_port, limit=MAX_LINE)
    http_server = await asyncio.start_server(app.http_client, args.host, args.http_port, limit=MAX_LINE)
    addresses = [str(sock.getsockname()) for server in (ssh_server, http_server) for sock in (server.sockets or [])]
    print("Honeypot listening on " + ", ".join(addresses))
    print(f"Events: {args.log.resolve()}")

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    try:
        await stop.wait()
    except asyncio.CancelledError:
        pass
    finally:
        ssh_server.close()
        http_server.close()
        await asyncio.gather(ssh_server.wait_closed(), http_server.wait_closed())


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Defensive SSH/HTTP connection-attempt honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: all interfaces)")
    parser.add_argument("--ssh-port", type=int, default=22)
    parser.add_argument("--http-port", type=int, default=80)
    parser.add_argument("--log", type=Path, default=Path("events.jsonl"))
    parser.add_argument("--no-windows-alerts", action="store_true")
    parser.add_argument("--real-ssh", action="store_true", help="Use full SSHv2 via optional AsyncSSH")
    parser.add_argument("--max-clients", type=int, default=200)
    parser.add_argument("--per-ip-clients", type=int, default=12)
    parser.add_argument("--per-ip-per-minute", type=int, default=60)
    return parser.parse_args()


if __name__ == "__main__":
    try:
        asyncio.run(run(parse_args()))
    except KeyboardInterrupt:
        pass
