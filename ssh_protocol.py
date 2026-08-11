"""Optional full SSHv2 decoy powered by AsyncSSH.

Authentication is always rejected. Password values and public keys are never
stored. The raw banner decoy remains available when AsyncSSH is not installed.
"""

from __future__ import annotations

import asyncio
import hashlib
from pathlib import Path
from typing import Any

from honeypot import ConnectionGuard, EventLogger


def asyncssh_available() -> bool:
    try:
        import asyncssh  # noqa: F401
    except ImportError:
        return False
    return True


async def start_real_ssh(
    logger: EventLogger,
    guard: ConnectionGuard,
    host: str,
    port: int,
    key_path: Path,
) -> Any:
    import asyncssh

    if not key_path.exists():
        key_path.parent.mkdir(parents=True, exist_ok=True)
        generated = asyncssh.generate_private_key("ssh-ed25519")
        exported = generated.export_private_key()
        key_path.write_bytes(exported if isinstance(exported, bytes) else exported.encode("utf-8"))

    class DecoySSHServer(asyncssh.SSHServer):
        def __init__(self) -> None:
            self.connection: Any | None = None
            self.ip = "unknown"
            self.source_port: int | None = None
            self.admitted = False

        def connection_made(self, connection: Any) -> None:
            self.connection = connection
            peer = connection.get_extra_info("peername")
            if isinstance(peer, tuple) and peer:
                self.ip = str(peer[0])
                self.source_port = int(peer[1]) if len(peer) > 1 else None
            rejection = guard.admit(self.ip)
            if rejection:
                asyncio.create_task(logger.write({
                    "service": "ssh-decoy", "event": "connection_rejected", "ip": self.ip,
                    "source_port": self.source_port, "reason": rejection, "ssh_protocol": "real",
                }))
                connection.abort()
                return
            self.admitted = True
            asyncio.create_task(logger.write({
                "service": "ssh-decoy", "event": "connect", "ip": self.ip,
                "source_port": self.source_port, "ssh_protocol": "real",
            }))

        def connection_lost(self, exc: Exception | None) -> None:
            if self.admitted:
                guard.release(self.ip)
                self.admitted = False

        def begin_auth(self, username: str) -> bool:
            if self.admitted:
                client_version = self.connection.get_extra_info("client_version") if self.connection else None
                asyncio.create_task(logger.write({
                    "service": "ssh-decoy", "event": "auth_start", "ip": self.ip,
                    "username_sha256": hashlib.sha256(username.encode("utf-8", errors="replace")).hexdigest(),
                    "client_version": str(client_version or "")[:200], "ssh_protocol": "real",
                }))
            return True

        def password_auth_supported(self) -> bool:
            return True

        def public_key_auth_supported(self) -> bool:
            return True

        def validate_password(self, username: str, password: str) -> bool:
            asyncio.create_task(logger.write({
                "service": "ssh-decoy", "event": "login_attempt", "ip": self.ip,
                "username_sha256": hashlib.sha256(username.encode("utf-8", errors="replace")).hexdigest(),
                "password_length": len(password), "credentials_stored": False, "ssh_protocol": "real",
            }))
            return False

        def validate_public_key(self, username: str, key: Any) -> bool:
            algorithm = getattr(key, "algorithm", "unknown")
            asyncio.create_task(logger.write({
                "service": "ssh-decoy", "event": "public_key_attempt", "ip": self.ip,
                "username_sha256": hashlib.sha256(username.encode("utf-8", errors="replace")).hexdigest(),
                "key_algorithm": str(algorithm)[:100], "key_stored": False, "ssh_protocol": "real",
            }))
            return False

    return await asyncssh.create_server(
        DecoySSHServer,
        host,
        port,
        server_host_keys=[str(key_path)],
        login_timeout=15,
        allow_pty=False,
        x11_forwarding=False,
        agent_forwarding=False,
        server_version="OpenSSH_9.3p1 Ubuntu-1ubuntu3.6",
    )
