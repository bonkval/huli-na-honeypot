"""Behavior-based classification for Huli na! honeypot events.

Scores describe observed behavior, not a person's identity or intent.
"""

from __future__ import annotations

import ipaddress
import re
import time
from collections import defaultdict, deque
from typing import Any, Iterable


SCANNER_SIGNATURES = {
    "nmap": "Nmap scanner",
    "masscan": "Masscan scanner",
    "zgrab": "ZGrab scanner",
    "nikto": "Nikto web scanner",
    "sqlmap": "SQLMap scanner",
    "gobuster": "Gobuster enumerator",
    "dirbuster": "DirBuster enumerator",
    "ffuf": "Ffuf enumerator",
    "acunetix": "Acunetix scanner",
    "nessus": "Nessus scanner",
}

AUTOMATION_SIGNATURES = (
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "go-http-client",
    "libwww-perl",
    "powershell/",
)

ATTACK_PATHS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?:^|/)\.env(?:$|[/.])", re.I), "Environment-file probe"),
    (re.compile(r"(?:^|/)\.git(?:$|/)", re.I), "Git metadata probe"),
    (re.compile(r"/(?:wp-admin|wp-login\.php|xmlrpc\.php)", re.I), "WordPress probe"),
    (re.compile(r"/(?:phpmyadmin|pma)(?:$|/)", re.I), "Database-console probe"),
    (re.compile(r"/(?:cgi-bin|actuator|vendor/phpunit)(?:$|/)", re.I), "Known service exploit probe"),
    (re.compile(r"(?:\.\./|%2e%2e|%252e)", re.I), "Path-traversal probe"),
    (re.compile(r"(?:etc/passwd|win\.ini|boot\.ini)", re.I), "Sensitive-file probe"),
    (re.compile(r"(?:union(?:%20|\s)+select|<script|%3cscript)", re.I), "Injection probe"),
)


class ThreatAnalyzer:
    """Enrich events using bounded, per-source behavioral history."""

    def __init__(self, trusted_ranges: Iterable[str] = ()) -> None:
        self.trusted_ranges: list[ipaddress._BaseNetwork] = []
        for value in trusted_ranges:
            value = value.strip()
            if not value:
                continue
            try:
                self.trusted_ranges.append(ipaddress.ip_network(value, strict=False))
            except ValueError:
                continue
        self.activity: dict[str, deque[float]] = defaultdict(deque)
        self.services: dict[str, dict[str, float]] = defaultdict(dict)
        self.login_attempts: dict[str, deque[float]] = defaultdict(deque)

    def is_trusted(self, ip: str) -> bool:
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(address in network for network in self.trusted_ranges)

    def analyze(self, event: dict[str, Any]) -> dict[str, Any]:
        now = time.monotonic()
        ip = str(event.get("ip", "unknown"))
        service = str(event.get("service", ""))
        event_name = str(event.get("event", ""))
        user_agent = str(event.get("user_agent", "")).lower()
        path = str(event.get("path", ""))
        trusted = self.is_trusted(ip)

        history = self.activity[ip]
        history.append(now)
        self._trim(history, now, 600)
        recent_minute = sum(timestamp >= now - 60 for timestamp in history)

        service_family = "ssh" if service.startswith("ssh") else "http"
        self.services[ip][service_family] = now
        self.services[ip] = {
            name: timestamp for name, timestamp in self.services[ip].items() if timestamp >= now - 600
        }

        score = 0
        reasons: list[str] = []
        classification = "Unknown client"

        if trusted:
            severity = "trusted"
            reasons.append("Source matches trusted allowlist")
        else:
            score += 5
            if event_name == "connection_rejected":
                score += 25
                reasons.append("Exceeded listener safety limit")
            if event_name == "login_attempt":
                attempts = self.login_attempts[ip]
                attempts.append(now)
                self._trim(attempts, now, 600)
                score += 30
                reasons.append("Interacted with SSH login decoy")
                if len(attempts) >= 3:
                    score += 20
                    reasons.append("Repeated login attempts")

            if event_name == "request":
                method = str(event.get("method", "GET")).upper()
                if method == "POST":
                    score += 20
                    reasons.append("Submitted data to decoy dashboard")
                path_match = self._path_signal(path)
                if path_match:
                    score += 45
                    reasons.append(path_match)
                if not user_agent:
                    score += 10
                    reasons.append("HTTP request omitted a user agent")

            scanner = next((label for signature, label in SCANNER_SIGNATURES.items() if signature in user_agent), None)
            if scanner:
                score += 35
                classification = scanner
                reasons.append("Known scanner signature")
            elif any(signature in user_agent for signature in AUTOMATION_SIGNATURES):
                score += 15
                classification = "Automated HTTP client"
                reasons.append("Automation user-agent signature")
            elif "mozilla/" in user_agent:
                classification = "Browser-like client"
            elif event_name == "client_banner":
                classification = "SSH client"

            if recent_minute >= 10:
                score += 40
                reasons.append("High connection rate")
            elif recent_minute >= 5:
                score += 25
                reasons.append("Repeated activity within one minute")

            if len(self.services[ip]) >= 2:
                score += 25
                reasons.append("Targeted both SSH and HTTP decoys")

            severity = self.severity_for(score)

        return {
            **event,
            "trusted": trusted,
            "risk_score": min(score, 100),
            "severity": severity,
            "classification": classification,
            "risk_reasons": reasons or ["Single decoy interaction"],
        }

    @staticmethod
    def severity_for(score: int) -> str:
        if score >= 65:
            return "critical"
        if score >= 35:
            return "high"
        if score >= 15:
            return "suspicious"
        return "informational"

    @staticmethod
    def _trim(history: deque[float], now: float, window: int) -> None:
        while history and history[0] < now - window:
            history.popleft()

    @staticmethod
    def _path_signal(path: str) -> str | None:
        return next((label for pattern, label in ATTACK_PATHS if pattern.search(path)), None)


def parse_allowlist(value: str) -> list[str]:
    """Split comma/newline-separated IP addresses and CIDR ranges."""
    return [item.strip() for item in value.replace(",", "\n").splitlines() if item.strip()]


def invalid_allowlist_entries(value: str) -> list[str]:
    invalid: list[str] = []
    for entry in parse_allowlist(value):
        try:
            ipaddress.ip_network(entry, strict=False)
        except ValueError:
            invalid.append(entry)
    return invalid
