"""Tkinter control panel for the defensive SSH/HTTP honeypot."""

from __future__ import annotations

import asyncio
import base64
import ctypes
import json
import os
import queue
import socket
import sqlite3
import sys
import threading
import tkinter as tk
import urllib.request
import webbrowser
from ctypes import wintypes
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from enrichment import IPEnricher
from honeypot import AlertManager, ConnectionGuard, EventLogger, Honeypot, MAX_LINE
from report_export import ReportDependencyError, generate_pdf_report
from ssh_protocol import asyncssh_available, start_real_ssh
from storage import SQLiteStore
from threat_analyzer import ThreatAnalyzer, invalid_allowlist_entries, parse_allowlist


SOURCE_DIR = Path(__file__).resolve().parent
APP_DIR = (
    Path(os.getenv("LOCALAPPDATA", Path.home())) / "Huli na!"
    if getattr(sys, "frozen", False)
    else SOURCE_DIR
)
APP_DIR.mkdir(parents=True, exist_ok=True)
SETTINGS_FILE = APP_DIR / "gui_settings.json"
SECRET_FILE = APP_DIR / ".huli_na_webhook"
LEGACY_SECRET_FILE = APP_DIR / ".sentinel_webhook"
ABUSE_SECRET_FILE = APP_DIR / ".huli_na_abuseipdb"


class DataBlob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def windows_crypto() -> tuple[Any, Any]:
    if not hasattr(ctypes, "WinDLL"):
        raise OSError("Encrypted webhook storage is available on Windows only.")
    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DataBlob),
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    crypt32.CryptProtectData.restype = wintypes.BOOL
    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    crypt32.CryptUnprotectData.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    return crypt32, kernel32


def detected_lan_ip() -> str:
    """Ask the routing table which local address reaches the LAN/Internet."""
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("1.1.1.1", 80))
        return str(probe.getsockname()[0])
    except OSError:
        try:
            return socket.gethostbyname(socket.gethostname())
        except OSError:
            return "127.0.0.1"
    finally:
        probe.close()


def protect_secret(secret: str) -> str:
    """Encrypt a value for the current Windows user with DPAPI."""
    if not secret:
        return ""
    raw = secret.encode("utf-8")
    crypt32, kernel32 = windows_crypto()
    buffer = ctypes.create_string_buffer(raw)
    source = DataBlob(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
    encrypted = DataBlob()
    result = crypt32.CryptProtectData(
        ctypes.byref(source), "Huli na webhook", None, None, None, 0x1, ctypes.byref(encrypted)
    )
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return base64.b64encode(ctypes.string_at(encrypted.pbData, encrypted.cbData)).decode("ascii")
    finally:
        kernel32.LocalFree(encrypted.pbData)


def unprotect_secret(value: str) -> str:
    """Decrypt a DPAPI value created by the current Windows user."""
    raw = base64.b64decode(value)
    crypt32, kernel32 = windows_crypto()
    buffer = ctypes.create_string_buffer(raw)
    source = DataBlob(len(raw), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_byte)))
    decrypted = DataBlob()
    result = crypt32.CryptUnprotectData(
        ctypes.byref(source), None, None, None, None, 0x1, ctypes.byref(decrypted)
    )
    if not result:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(decrypted.pbData, decrypted.cbData).decode("utf-8")
    finally:
        kernel32.LocalFree(decrypted.pbData)


class ActivityGraph(tk.Canvas):
    """Animated, dependency-free event-rate graph."""

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent, height=88, bg="#111827", highlightthickness=0)
        self.samples = [0] * 64
        self.pending = 0
        self.after(500, self._tick)

    def record(self) -> None:
        self.pending += 1

    def _tick(self) -> None:
        self.samples.pop(0)
        self.samples.append(self.pending)
        self.pending = 0
        self._draw()
        self.after(500, self._tick)

    def _draw(self) -> None:
        self.delete("all")
        width = max(self.winfo_width(), 64)
        height = max(self.winfo_height(), 88)
        for y in (height * 0.25, height * 0.5, height * 0.75):
            self.create_line(0, y, width, y, fill="#1e293b")
        peak = max(max(self.samples), 1)
        bar_width = width / len(self.samples)
        points = [(0, height - 5)]
        for index, value in enumerate(self.samples):
            x = index * bar_width
            y = height - 5 - (value / peak) * (height - 18)
            points.append((x, y))
        points.append((width, height - 5))
        flattened = [coordinate for point in points for coordinate in point]
        self.create_polygon(*flattened, fill="#0c4a6e", outline="")
        line_points = [coordinate for point in points[1:-1] for coordinate in point]
        if len(line_points) >= 4:
            self.create_line(*line_points, fill="#38bdf8", width=2, smooth=True)


class StatusOrb(tk.Canvas):
    """Small pulsing status indicator used in the header."""

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent, width=38, height=38, bg="#0f172a", highlightthickness=0)
        self.running = False
        self.phase = 0
        self.after(60, self._animate)

    def set_running(self, running: bool) -> None:
        self.running = running

    def _animate(self) -> None:
        self.delete("all")
        color = "#22c55e" if self.running else "#64748b"
        if self.running:
            radius = 8 + self.phase / 4
            self.create_oval(19 - radius, 19 - radius, 19 + radius, 19 + radius, outline="#166534", width=2)
            self.phase = (self.phase + 1) % 24
        self.create_oval(13, 13, 25, 25, fill=color, outline="")
        self.after(60, self._animate)


class TripwireMark(tk.Canvas):
    """Animated abstract tripwire—purposefully not a letter monogram."""

    def __init__(self, parent: tk.Misc) -> None:
        super().__init__(parent, width=42, height=42, bg="#0b0f16", highlightthickness=0)
        self.phase = 0
        self.after(55, self._animate)

    def _animate(self) -> None:
        self.delete("all")
        points = (5, 30, 15, 16, 25, 25, 37, 8)
        self.create_line(*points, fill="#334155", width=2)
        for x, y in zip(points[::2], points[1::2]):
            self.create_oval(x - 3, y - 3, x + 3, y + 3, fill="#0b0f16", outline="#38bdf8", width=2)
        progress = (self.phase % 60) / 60
        segment = min(int(progress * 3), 2)
        local = progress * 3 - segment
        pairs = list(zip(points[::2], points[1::2]))
        x1, y1 = pairs[segment]
        x2, y2 = pairs[segment + 1]
        x = x1 + (x2 - x1) * local
        y = y1 + (y2 - y1) * local
        self.create_oval(x - 4, y - 4, x + 4, y + 4, fill="#fb7185", outline="#fecdd3")
        self.phase += 1
        self.after(55, self._animate)


class SummaryBarChart(tk.Canvas):
    def __init__(self, parent: tk.Misc, title: str) -> None:
        super().__init__(parent, height=180, bg="#111827", highlightthickness=0)
        self.title = title
        self.data: list[tuple[str, int]] = []
        self.bind("<Configure>", lambda _event: self._draw())

    def set_data(self, data: dict[str, int] | list[tuple[str, int]]) -> None:
        self.data = list(data.items()) if isinstance(data, dict) else list(data)
        self._draw()

    def _draw(self) -> None:
        self.delete("all")
        width = max(self.winfo_width(), 300)
        self.create_text(12, 13, text=self.title.upper(), anchor="w", fill="#94a3b8", font=("Segoe UI Semibold", 8))
        if not self.data:
            self.create_text(width / 2, 95, text="No data in this window", fill="#475569", font=("Segoe UI", 10))
            return
        peak = max(max(value for _, value in self.data), 1)
        available = width - 115
        for index, (label, value) in enumerate(self.data[:6]):
            y = 42 + index * 22
            self.create_text(12, y, text=str(label).title()[:15], anchor="w", fill="#cbd5e1", font=("Segoe UI", 8))
            self.create_rectangle(92, y - 6, width - 35, y + 6, fill="#1e293b", outline="")
            self.create_rectangle(92, y - 6, 92 + available * value / peak, y + 6, fill="#0ea5e9", outline="")
            self.create_text(width - 10, y, text=str(value), anchor="e", fill="#f8fafc", font=("Consolas", 8))


class HoneypotService:
    """Own an asyncio server loop running outside Tk's UI thread."""

    def __init__(self, messages: queue.Queue[tuple[str, Any]]) -> None:
        self.messages = messages
        self.thread: threading.Thread | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.stop_event: asyncio.Event | None = None
        self._stop_requested = threading.Event()

    @property
    def active(self) -> bool:
        return bool(self.thread and self.thread.is_alive())

    def start(self, config: dict[str, Any]) -> None:
        if self.active:
            return
        self._stop_requested.clear()
        self.thread = threading.Thread(target=self._worker, args=(config,), daemon=True)
        self.thread.start()

    def stop(self) -> None:
        self._stop_requested.set()
        if self.loop and self.stop_event:
            self.loop.call_soon_threadsafe(self.stop_event.set)

    def _worker(self, config: dict[str, Any]) -> None:
        try:
            asyncio.run(self._serve(config))
        except Exception as exc:
            self.messages.put(("error", f"{type(exc).__name__}: {exc}"))
        finally:
            self.loop = None
            self.stop_event = None
            self.messages.put(("status", "stopped"))

    async def _serve(self, config: dict[str, Any]) -> None:
        self.loop = asyncio.get_running_loop()
        self.stop_event = asyncio.Event()
        if self._stop_requested.is_set():
            self.stop_event.set()

        analyzer = ThreatAnalyzer(parse_allowlist(config.get("trusted_ips", "")))
        delivery = AlertManager(config["webhook"] or None, config["windows_alerts"])
        store = SQLiteStore(Path(config["database"]))
        store.import_jsonl_if_empty(Path(config["log"]))
        store.prune(config.get("retention_days", 30), config.get("max_events", 100000))
        guard = ConnectionGuard(
            config.get("max_clients", 200), config.get("per_ip_clients", 12), config.get("per_ip_per_minute", 60)
        )
        enricher = IPEnricher(
            Path(config["geoip_city"]) if config.get("geoip_city") else None,
            Path(config["geoip_asn"]) if config.get("geoip_asn") else None,
            config.get("abuseipdb_key", "") or os.getenv("ABUSEIPDB_API_KEY", ""),
            config.get("external_enrichment", False),
        )
        threshold_order = {"informational": 0, "suspicious": 1, "high": 2, "critical": 3}
        threshold = threshold_order.get(config.get("alert_threshold", "suspicious"), 1)

        def enriched_event_sink(event: dict[str, Any]) -> None:
            self._on_event(event)
            async def enrich_and_update() -> None:
                enrichment = await asyncio.to_thread(enricher.lookup, str(event.get("ip", "")))
                if event.get("storage_id"):
                    await asyncio.to_thread(store.update_enrichment, int(event["storage_id"]), enrichment)
                self.messages.put(("enrichment", (event.get("storage_id"), enrichment)))

            asyncio.create_task(enrich_and_update())
            severity = str(event.get("severity", "informational"))
            if not event.get("trusted") and threshold_order.get(severity, 0) >= threshold:
                ip = str(event.get("ip", "unknown"))
                score = event.get("risk_score", 0)
                classification = event.get("classification", "Unknown client")
                async def deliver_and_record() -> None:
                    results = await delivery.send(
                        f"Huli na! • {severity.upper()} signal",
                        f"{ip} • risk {score}/100 • {classification}",
                        ip,
                    )
                    for result in results:
                        await asyncio.to_thread(store.add_alert_delivery, event, result)
                    if results:
                        self.messages.put(("alert_results", results))

                asyncio.create_task(deliver_and_record())

        logger = EventLogger(
            Path(config["log"]), enriched_event_sink, analyzer.analyze, store,
            config.get("max_log_bytes", 5_000_000), config.get("log_backups", 3),
        )
        # GUI alerts are emitted after classification instead of on every raw
        # socket connection. The CLI retains its simple all-connection alerts.
        app = Honeypot(logger, AlertManager(None, False), guard)
        use_real_ssh = config.get("real_ssh", True) and asyncssh_available()
        if use_real_ssh:
            ssh_server = await start_real_ssh(logger, guard, config["host"], config["ssh_port"], APP_DIR / "data" / "ssh_host_key")
            self.messages.put(("runtime", {"ssh_mode": "Full SSHv2 (AsyncSSH)"}))
        else:
            ssh_server = await asyncio.start_server(
                app.ssh_client, config["host"], config["ssh_port"], limit=MAX_LINE
            )
            self.messages.put(("runtime", {"ssh_mode": "Banner fallback"}))
        try:
            http_server = await asyncio.start_server(
                app.http_client, config["host"], config["http_port"], limit=MAX_LINE
            )
        except Exception:
            ssh_server.close()
            await ssh_server.wait_closed()
            raise

        self.messages.put(("status", "running"))
        try:
            await self.stop_event.wait()
        finally:
            ssh_server.close()
            http_server.close()
            await asyncio.gather(ssh_server.wait_closed(), http_server.wait_closed())

    def _on_event(self, event: dict[str, Any]) -> None:
        self.messages.put(("event", event))


class HoneypotGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Huli na! — Decoy Intelligence")
        self.geometry("1180x780")
        self.minsize(940, 640)
        self.configure(bg="#0f172a")
        self.protocol("WM_DELETE_WINDOW", self._close)
        try:
            self.iconbitmap(default=str(SOURCE_DIR / "assets" / "huli_na_tripwire.ico"))
        except (OSError, tk.TclError):
            pass

        self.messages: queue.Queue[tuple[str, Any]] = queue.Queue()
        self.service = HoneypotService(self.messages)
        self.total_events = 0
        self.ssh_events = 0
        self.http_events = 0
        self.severity_counts = {"informational": 0, "suspicious": 0, "high": 0, "critical": 0, "trusted": 0}
        self.unique_ips: set[str] = set()
        self.all_events: list[dict[str, Any]] = []
        self.event_by_item: dict[str, dict[str, Any]] = {}
        self.demo_mode = os.getenv("HULI_NA_DEMO_MODE", "").lower() in {"1", "true", "yes"}
        self.lan_ip = "192.0.2.25" if self.demo_mode else detected_lan_ip()
        self._build_style()
        self._make_variables()
        self._build_ui()
        self._load_settings()
        if self.demo_mode:
            # Portfolio capture mode is deliberately synthetic and secret-free.
            demo_db = os.getenv("HULI_NA_DEMO_DB", str(SOURCE_DIR / "demo" / "huli_na_demo.db"))
            self.database_var.set(demo_db)
            self.log_var.set(str(SOURCE_DIR / "demo" / "events.jsonl"))
            self.host_var.set("127.0.0.1")
            self.webhook_var.set("")
            self.abuse_key_var.set("")
            self.remember_webhook_var.set(False)
            self.remember_abuse_key_var.set(False)
            self.external_enrichment_var.set(False)
        self._load_recent_events()
        self.after(100, self._poll_messages)

    def _build_style(self) -> None:
        style = ttk.Style(self)
        style.theme_use("clam")
        self.option_add("*TCombobox*Listbox.background", "#1f2937")
        self.option_add("*TCombobox*Listbox.foreground", "#f8fafc")
        self.option_add("*TCombobox*Listbox.selectBackground", "#2563eb")
        self.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
        style.configure(".", background="#0f172a", foreground="#e2e8f0", font=("Segoe UI", 10))
        style.configure(
            "TEntry",
            fieldbackground="#1f2937",
            foreground="#f8fafc",
            insertcolor="#7dd3fc",
            bordercolor="#334155",
            lightcolor="#334155",
            darkcolor="#334155",
            padding=8,
        )
        style.map(
            "TEntry",
            fieldbackground=[("disabled", "#111827"), ("readonly", "#172033"), ("focus", "#172033")],
            foreground=[("disabled", "#64748b"), ("readonly", "#e2e8f0")],
            bordercolor=[("focus", "#38bdf8")],
        )
        style.configure(
            "TCombobox",
            fieldbackground="#1f2937",
            background="#1f2937",
            foreground="#f8fafc",
            arrowcolor="#7dd3fc",
            bordercolor="#334155",
            lightcolor="#334155",
            darkcolor="#334155",
            padding=7,
        )
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", "#1f2937"), ("focus", "#172033")],
            background=[("readonly", "#1f2937"), ("active", "#334155")],
            foreground=[("readonly", "#f8fafc")],
            selectbackground=[("readonly", "#1f2937")],
            selectforeground=[("readonly", "#f8fafc")],
            bordercolor=[("focus", "#38bdf8")],
        )
        style.configure("TNotebook", background="#0f172a", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(18, 10), background="#1e293b", foreground="#cbd5e1")
        style.map("TNotebook.Tab", background=[("selected", "#2563eb")], foreground=[("selected", "white")])
        style.configure("Card.TFrame", background="#1e293b")
        style.configure("CardTitle.TLabel", background="#1e293b", foreground="#94a3b8")
        style.configure("CardValue.TLabel", background="#1e293b", foreground="white", font=("Segoe UI Semibold", 22))
        style.configure("TLabel", background="#0f172a", foreground="#e2e8f0")
        style.configure("TCheckbutton", background="#0f172a", foreground="#e2e8f0")
        style.configure("Treeview", background="#111827", fieldbackground="#111827", foreground="#e5e7eb", rowheight=29)
        style.configure("Treeview.Heading", background="#334155", foreground="white", font=("Segoe UI Semibold", 10))
        style.map("Treeview", background=[("selected", "#1d4ed8")])
        style.configure("Accent.TButton", background="#2563eb", foreground="white", padding=(18, 9))
        style.map("Accent.TButton", background=[("active", "#1d4ed8"), ("disabled", "#475569")])
        style.configure("Stop.TButton", background="#dc2626", foreground="white", padding=(18, 9))
        style.map("Stop.TButton", background=[("active", "#b91c1c"), ("disabled", "#475569")])
        style.configure("Ghost.TButton", background="#1e293b", foreground="#bae6fd", padding=(12, 7))
        style.map("Ghost.TButton", background=[("active", "#334155")])

    def _make_variables(self) -> None:
        self.host_var = tk.StringVar(value="0.0.0.0")
        self.ssh_port_var = tk.StringVar(value="2222")
        self.http_port_var = tk.StringVar(value="8080")
        self.log_var = tk.StringVar(value=str(APP_DIR / "events.jsonl"))
        self.webhook_var = tk.StringVar()
        self.windows_alerts_var = tk.BooleanVar(value=True)
        self.show_webhook_var = tk.BooleanVar(value=False)
        self.remember_webhook_var = tk.BooleanVar(value=False)
        self.trusted_ips_var = tk.StringVar(value="127.0.0.1, ::1")
        self.alert_threshold_var = tk.StringVar(value="suspicious")
        self.filter_text_var = tk.StringVar()
        self.filter_severity_var = tk.StringVar(value="all")
        self.status_var = tk.StringVar(value="Stopped")
        self.total_var = tk.StringVar(value="0")
        self.ssh_var = tk.StringVar(value="0")
        self.http_var = tk.StringVar(value="0")
        self.ips_var = tk.StringVar(value="0")
        self.critical_var = tk.StringVar(value="0")
        self.high_var = tk.StringVar(value="0")
        self.suspicious_var = tk.StringVar(value="0")
        self.database_var = tk.StringVar(value=str(APP_DIR / "huli_na.db"))
        self.retention_days_var = tk.StringVar(value="30")
        self.max_events_var = tk.StringVar(value="100000")
        self.max_clients_var = tk.StringVar(value="200")
        self.per_ip_clients_var = tk.StringVar(value="12")
        self.per_ip_per_minute_var = tk.StringVar(value="60")
        self.real_ssh_var = tk.BooleanVar(value=True)
        self.external_enrichment_var = tk.BooleanVar(value=False)
        self.geoip_city_var = tk.StringVar()
        self.geoip_asn_var = tk.StringVar()
        self.abuse_key_var = tk.StringVar()
        self.remember_abuse_key_var = tk.BooleanVar(value=False)
        self.analytics_hours_var = tk.StringVar(value="24")
        self.analytics_total_var = tk.StringVar(value="0")
        self.analytics_unique_var = tk.StringVar(value="0")
        self.analytics_risk_var = tk.StringVar(value="0")
        self.ssh_mode_var = tk.StringVar(value="Detecting…")

    def _build_ui(self) -> None:
        shell = tk.Frame(self, bg="#090c12")
        shell.pack(fill="both", expand=True)
        sidebar = tk.Frame(shell, bg="#0b0f16", width=210, highlightbackground="#1f2937", highlightthickness=1)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        brand = tk.Frame(sidebar, bg="#0b0f16")
        brand.pack(fill="x", padx=18, pady=(24, 30))
        TripwireMark(brand).pack(side="left", padx=(0, 9))
        wordmark = tk.Frame(brand, bg="#0b0f16")
        wordmark.pack(side="left")
        name_line = tk.Frame(wordmark, bg="#0b0f16")
        name_line.pack(anchor="w")
        tk.Label(name_line, text="Huli na", bg="#0b0f16", fg="#f8fafc", font=("Segoe UI Semibold", 18)).pack(side="left")
        tk.Label(name_line, text="!", bg="#0b0f16", fg="#38bdf8", font=("Segoe UI Semibold", 18)).pack(side="left")
        tk.Label(wordmark, text="YOU TOUCHED THE DECOY", bg="#0b0f16", fg="#4b5563", font=("Segoe UI Semibold", 7)).pack(anchor="w")

        tk.Label(sidebar, text="WORKSPACE", bg="#0b0f16", fg="#4b5563", font=("Segoe UI Semibold", 8)).pack(anchor="w", padx=22, pady=(0, 8))
        self.nav_buttons: dict[str, tk.Button] = {}
        for key, label in (("overview", "▦   Overview"), ("activity", "≡   Activity log"), ("analytics", "⌁   Analytics"), ("settings", "⚙   Settings")):
            button = tk.Button(
                sidebar, text=label, anchor="w", relief="flat", bd=0, padx=22, pady=12,
                bg="#0b0f16", fg="#94a3b8", activebackground="#172033", activeforeground="white",
                font=("Segoe UI", 10), command=lambda page=key: self._show_page(page), cursor="hand2",
            )
            button.pack(fill="x", padx=8, pady=2)
            self.nav_buttons[key] = button

        network = tk.Frame(sidebar, bg="#111827", padx=14, pady=14)
        network.pack(side="bottom", fill="x", padx=12, pady=14)
        tk.Label(network, text="DETECTED NETWORK", bg="#111827", fg="#64748b", font=("Segoe UI Semibold", 8)).pack(anchor="w")
        tk.Label(network, text=self.lan_ip, bg="#111827", fg="#7dd3fc", font=("Consolas", 10)).pack(anchor="w", pady=(6, 0))
        tk.Label(network, text="You knocked. We noticed.", bg="#111827", fg="#475569", font=("Segoe UI", 8)).pack(anchor="w")

        content = tk.Frame(shell, bg="#0f131b")
        content.pack(side="left", fill="both", expand=True)
        header = tk.Frame(content, bg="#0f131b", height=76)
        header.pack(fill="x", padx=26, pady=(12, 0))
        self.page_title = tk.Label(header, text="Overview", bg="#0f131b", fg="#f8fafc", font=("Segoe UI Semibold", 18))
        self.page_title.pack(side="left", pady=12)
        self.status_label = tk.Label(header, textvariable=self.status_var, bg="#253044", fg="#e2e8f0", padx=12, pady=6)
        self.status_label.pack(side="right", pady=10)
        self.status_orb = StatusOrb(header)
        self.status_orb.configure(bg="#0f131b")
        self.status_orb.pack(side="right", padx=(0, 4), pady=6)
        self.stop_button = ttk.Button(header, text="Stop", style="Stop.TButton", command=self.stop, state="disabled")
        self.stop_button.pack(side="right", padx=(8, 12), pady=8)
        self.start_button = ttk.Button(header, text="Start monitoring", style="Accent.TButton", command=self.start)
        self.start_button.pack(side="right", pady=8)

        self.page_host = tk.Frame(content, bg="#0f131b")
        self.page_host.pack(fill="both", expand=True, padx=26, pady=(8, 24))
        self.pages: dict[str, ttk.Frame] = {}
        for key in ("overview", "activity", "analytics", "settings"):
            page = ttk.Frame(self.page_host)
            page.place(x=0, y=0, relwidth=1, relheight=1)
            self.pages[key] = page
        self.dashboard = self.pages["overview"]
        self.activity_page = self.pages["activity"]
        self.analytics_page = self.pages["analytics"]
        self.settings = self.pages["settings"]
        self._build_dashboard()
        self._build_activity()
        self._build_analytics()
        self._build_settings()
        self._show_page("overview")

    def _show_page(self, key: str) -> None:
        titles = {"overview": "Security overview", "activity": "Activity log", "analytics": "Analytics & reports", "settings": "Settings"}
        self.pages[key].tkraise()
        self.page_title.configure(text=titles[key])
        for name, button in self.nav_buttons.items():
            selected = name == key
            button.configure(bg="#172033" if selected else "#0b0f16", fg="#f8fafc" if selected else "#94a3b8")
        if key == "analytics":
            self._refresh_analytics()

    def _build_dashboard(self) -> None:
        cards = ttk.Frame(self.dashboard)
        cards.pack(fill="x", pady=(0, 12))
        cards.columnconfigure((0, 1, 2, 3, 4), weight=1, uniform="cards")
        for column, (title, variable) in enumerate(
            (("ALL EVENTS", self.total_var), ("CRITICAL", self.critical_var), ("HIGH RISK", self.high_var), ("SUSPICIOUS", self.suspicious_var), ("UNIQUE IPS", self.ips_var))
        ):
            card = ttk.Frame(cards, style="Card.TFrame", padding=(16, 13))
            card.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 5, 0))
            ttk.Label(card, text=title, style="CardTitle.TLabel").pack(anchor="w")
            ttk.Label(card, textvariable=variable, style="CardValue.TLabel").pack(anchor="w", pady=(5, 0))

        activity = ttk.Frame(self.dashboard, style="Card.TFrame", padding=(16, 12))
        activity.pack(fill="x", pady=(0, 14))
        activity.columnconfigure(0, weight=1)
        graph_header = tk.Frame(activity, bg="#1e293b")
        graph_header.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        tk.Label(graph_header, text="LIVE TRAFFIC", bg="#1e293b", fg="#94a3b8", font=("Segoe UI Semibold", 9)).pack(side="left")
        self.endpoint_label = tk.Label(
            graph_header,
            text=f"LAN {self.lan_ip}   •   SSH :{self.ssh_port_var.get()}   •   HTTP :{self.http_port_var.get()}",
            bg="#1e293b",
            fg="#38bdf8",
            font=("Consolas", 10),
        )
        self.endpoint_label.pack(side="right")
        self.activity_graph = ActivityGraph(activity)
        self.activity_graph.grid(row=1, column=0, sticky="ew")

        lower = ttk.Frame(self.dashboard)
        lower.pack(fill="both", expand=True)
        lower.columnconfigure(0, weight=3)
        lower.columnconfigure(1, weight=2)
        lower.rowconfigure(0, weight=1)
        recent_card = ttk.Frame(lower, style="Card.TFrame", padding=14)
        recent_card.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        ttk.Label(recent_card, text="RECENT CLASSIFICATIONS", style="CardTitle.TLabel").pack(anchor="w", pady=(0, 9))
        self.recent_table = ttk.Treeview(recent_card, columns=("severity", "ip", "activity", "score"), show="headings", height=7)
        for name, label, width in (("severity", "Severity", 100), ("ip", "Source IP", 135), ("activity", "Observed activity", 250), ("score", "Risk", 60)):
            self.recent_table.heading(name, text=label)
            self.recent_table.column(name, width=width, minwidth=55, stretch=name == "activity")
        self._configure_severity_tags(self.recent_table)
        self.recent_table.pack(fill="both", expand=True)

        actions = ttk.Frame(lower, style="Card.TFrame", padding=18)
        actions.grid(row=0, column=1, sticky="nsew")
        ttk.Label(actions, text="QUICK ACTIONS", style="CardTitle.TLabel").pack(anchor="w")
        ttk.Label(actions, text="Decoy endpoints", style="CardValue.TLabel", font=("Segoe UI Semibold", 15)).pack(anchor="w", pady=(12, 4))
        ttk.Label(actions, text=f"http://{self.lan_ip}:{self.http_port_var.get()}", foreground="#7dd3fc").pack(anchor="w")
        ttk.Label(actions, text=f"ssh -p {self.ssh_port_var.get()} {self.lan_ip}", foreground="#c4b5fd").pack(anchor="w", pady=(3, 14))
        ttk.Label(actions, text="SSH ENGINE", style="CardTitle.TLabel").pack(anchor="w")
        ttk.Label(actions, textvariable=self.ssh_mode_var, foreground="#94a3b8").pack(anchor="w", pady=(3, 12))
        ttk.Button(actions, text="Open decoy dashboard", style="Accent.TButton", command=self._open_dashboard).pack(fill="x", pady=4)
        ttk.Button(actions, text="Inspect all activity", style="Ghost.TButton", command=lambda: self._show_page("activity")).pack(fill="x", pady=4)
        ttk.Button(actions, text="Run listener self-test", style="Ghost.TButton", command=self._run_self_test).pack(fill="x", pady=4)

    @staticmethod
    def _configure_severity_tags(table: ttk.Treeview) -> None:
        table.tag_configure("critical", foreground="#fb7185")
        table.tag_configure("high", foreground="#fb923c")
        table.tag_configure("suspicious", foreground="#facc15")
        table.tag_configure("informational", foreground="#7dd3fc")
        table.tag_configure("trusted", foreground="#4ade80")

    def _build_activity(self) -> None:
        toolbar = ttk.Frame(self.activity_page, style="Card.TFrame", padding=12)
        toolbar.pack(fill="x", pady=(0, 10))
        ttk.Label(toolbar, text="Search").pack(side="left")
        search = ttk.Entry(toolbar, textvariable=self.filter_text_var, width=28)
        search.pack(side="left", padx=(8, 14))
        search.bind("<KeyRelease>", lambda _event: self._refresh_activity_table())
        ttk.Label(toolbar, text="Severity").pack(side="left")
        severity = ttk.Combobox(toolbar, textvariable=self.filter_severity_var, state="readonly", width=14)
        severity["values"] = ("all", "critical", "high", "suspicious", "informational", "trusted")
        severity.pack(side="left", padx=8)
        severity.bind("<<ComboboxSelected>>", lambda _event: self._refresh_activity_table())
        ttk.Button(toolbar, text="Clear view", command=self._clear_table).pack(side="right")

        split = ttk.Panedwindow(self.activity_page, orient="horizontal")
        split.pack(fill="both", expand=True)
        table_card = ttk.Frame(split, style="Card.TFrame", padding=10)
        detail_card = ttk.Frame(split, style="Card.TFrame", padding=14)
        split.add(table_card, weight=4)
        split.add(detail_card, weight=2)

        columns = ("time", "severity", "score", "ip", "service", "event", "classification")
        self.table = ttk.Treeview(table_card, columns=columns, show="headings")
        layout = (
            ("time", "UTC time", 145), ("severity", "Severity", 90), ("score", "Risk", 52),
            ("ip", "Source IP", 120), ("service", "Service", 90), ("event", "Event", 105),
            ("classification", "Classification", 170),
        )
        for name, label, width in layout:
            self.table.heading(name, text=label)
            self.table.column(name, width=width, minwidth=48, stretch=name == "classification")
        scroll = ttk.Scrollbar(table_card, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        self._configure_severity_tags(self.table)
        self.table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.table.bind("<<TreeviewSelect>>", self._show_selected_event)

        ttk.Label(detail_card, text="EVENT INSPECTOR", style="CardTitle.TLabel").pack(anchor="w")
        ttk.Label(detail_card, text="Select an event to see every recorded field and the reasons behind its score.", wraplength=300).pack(anchor="w", pady=(8, 12))
        self.event_detail = tk.Text(
            detail_card, bg="#0b0f16", fg="#cbd5e1", insertbackground="white", relief="flat",
            padx=12, pady=12, wrap="word", font=("Consolas", 9), state="disabled",
        )
        self.event_detail.pack(fill="both", expand=True)
        ttk.Button(detail_card, text="Copy event details", style="Ghost.TButton", command=self._copy_selected_event).pack(fill="x", pady=(10, 0))

    def _build_analytics(self) -> None:
        toolbar = ttk.Frame(self.analytics_page, style="Card.TFrame", padding=12)
        toolbar.pack(fill="x", pady=(0, 10))
        ttk.Label(toolbar, text="Window").pack(side="left")
        hours = ttk.Combobox(toolbar, textvariable=self.analytics_hours_var, state="readonly", width=10)
        hours["values"] = ("1", "6", "24", "72", "168", "720")
        hours.pack(side="left", padx=8)
        ttk.Label(toolbar, text="hours").pack(side="left")
        ttk.Button(toolbar, text="Refresh", command=self._refresh_analytics).pack(side="left", padx=12)
        ttk.Button(toolbar, text="PDF report", style="Accent.TButton", command=lambda: self._export_report("pdf")).pack(side="right")
        ttk.Button(toolbar, text="JSON", command=lambda: self._export_report("json")).pack(side="right", padx=6)
        ttk.Button(toolbar, text="CSV", command=lambda: self._export_report("csv")).pack(side="right")

        cards = ttk.Frame(self.analytics_page)
        cards.pack(fill="x", pady=(0, 10))
        cards.columnconfigure((0, 1, 2), weight=1, uniform="analytics")
        for column, (title, variable) in enumerate((("EVENTS IN WINDOW", self.analytics_total_var), ("UNIQUE SOURCES", self.analytics_unique_var), ("AVERAGE RISK", self.analytics_risk_var))):
            card = ttk.Frame(cards, style="Card.TFrame", padding=14)
            card.grid(row=0, column=column, sticky="nsew", padx=(0 if column == 0 else 6, 0))
            ttk.Label(card, text=title, style="CardTitle.TLabel").pack(anchor="w")
            ttk.Label(card, textvariable=variable, style="CardValue.TLabel").pack(anchor="w", pady=(5, 0))

        charts = ttk.Frame(self.analytics_page)
        charts.pack(fill="x", pady=(0, 10))
        charts.columnconfigure((0, 1), weight=1, uniform="charts")
        self.severity_chart = SummaryBarChart(charts, "Severity distribution")
        self.severity_chart.grid(row=0, column=0, sticky="ew", padx=(0, 5))
        self.source_chart = SummaryBarChart(charts, "Most active sources")
        self.source_chart.grid(row=0, column=1, sticky="ew", padx=(5, 0))

        lower = ttk.Panedwindow(self.analytics_page, orient="horizontal")
        lower.pack(fill="both", expand=True)
        paths_card = ttk.Frame(lower, style="Card.TFrame", padding=12)
        alerts_card = ttk.Frame(lower, style="Card.TFrame", padding=12)
        lower.add(paths_card, weight=1)
        lower.add(alerts_card, weight=1)
        ttk.Label(paths_card, text="TOP REQUESTED PATHS", style="CardTitle.TLabel").pack(anchor="w", pady=(0, 8))
        self.paths_table = ttk.Treeview(paths_card, columns=("path", "count"), show="headings", height=7)
        self.paths_table.heading("path", text="Path")
        self.paths_table.heading("count", text="Events")
        self.paths_table.column("path", width=260)
        self.paths_table.column("count", width=65, anchor="e")
        self.paths_table.pack(fill="both", expand=True)
        ttk.Label(alerts_card, text="ALERT DELIVERY", style="CardTitle.TLabel").pack(anchor="w", pady=(0, 8))
        self.alerts_table = ttk.Treeview(alerts_card, columns=("channel", "status", "count"), show="headings", height=7)
        for name, label, width in (("channel", "Channel", 100), ("status", "Status", 120), ("count", "Count", 60)):
            self.alerts_table.heading(name, text=label)
            self.alerts_table.column(name, width=width, anchor="e" if name == "count" else "w")
        self.alerts_table.pack(fill="both", expand=True)

    def _build_settings(self) -> None:
        outer = ttk.Frame(self.settings, style="Card.TFrame", padding=0)
        outer.pack(fill="both", expand=True)
        section_nav = tk.Frame(outer, bg="#0b0f16", width=175)
        section_nav.pack(side="left", fill="y")
        section_nav.pack_propagate(False)
        tk.Label(section_nav, text="SETTINGS", bg="#0b0f16", fg="#f8fafc", font=("Segoe UI Semibold", 12)).pack(anchor="w", padx=18, pady=(22, 16))
        for label in ("◉  Network", "◇  Alerts", "⊙  Trust & scoring", "▤  Data & privacy"):
            tk.Label(section_nav, text=label, bg="#0b0f16", fg="#94a3b8", anchor="w", padx=18, pady=10).pack(fill="x")

        canvas = tk.Canvas(outer, bg="#111827", highlightthickness=0)
        scroll = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        form = ttk.Frame(canvas, style="Card.TFrame", padding=(28, 24))
        window = canvas.create_window((0, 0), window=form, anchor="nw")
        form.bind("<Configure>", lambda _event: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda event: canvas.itemconfigure(window, width=event.width))
        form.columnconfigure(1, weight=1)
        ttk.Label(form, text="Network", font=("Segoe UI Semibold", 16)).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(form, text="Choose where the decoys listen. The LAN address is detected automatically.", foreground="#94a3b8").grid(row=1, column=0, columnspan=3, sticky="w", pady=(4, 16))
        ttk.Label(form, text="Network mode").grid(row=2, column=0, sticky="w", padx=(0, 18), pady=8)
        host_picker = ttk.Combobox(form, textvariable=self.host_var, state="readonly")
        host_picker["values"] = ("0.0.0.0", "127.0.0.1")
        host_picker.grid(row=2, column=1, columnspan=2, sticky="ew", pady=8)
        ttk.Label(
            form,
            text=f"Detected LAN address: {self.lan_ip}. Use 0.0.0.0 for automatic LAN listening; 127.0.0.1 for this computer only.",
            foreground="#94a3b8",
        ).grid(row=3, column=1, columnspan=2, sticky="w", pady=(0, 8))
        self._field(form, 4, "SSH decoy port", self.ssh_port_var)
        self._field(form, 5, "HTTP dashboard port", self.http_port_var)

        ttk.Separator(form).grid(row=6, column=0, columnspan=3, sticky="ew", pady=22)
        ttk.Label(form, text="Alerts", font=("Segoe UI Semibold", 16)).grid(row=7, column=0, columnspan=3, sticky="w")
        ttk.Label(form, text="Only events at or above the selected severity create notifications.", foreground="#94a3b8").grid(row=8, column=0, columnspan=3, sticky="w", pady=(4, 14))
        ttk.Label(form, text="Alert threshold").grid(row=9, column=0, sticky="w", padx=(0, 18), pady=8)
        threshold = ttk.Combobox(form, textvariable=self.alert_threshold_var, state="readonly")
        threshold["values"] = ("informational", "suspicious", "high", "critical")
        threshold.grid(row=9, column=1, columnspan=2, sticky="ew", pady=8)
        ttk.Label(form, text="Discord webhook").grid(row=10, column=0, sticky="w", padx=(0, 18), pady=8)
        self.webhook_entry = ttk.Entry(form, textvariable=self.webhook_var, show="•")
        self.webhook_entry.grid(row=10, column=1, sticky="ew", pady=8)
        ttk.Checkbutton(form, text="Show", variable=self.show_webhook_var, command=self._toggle_webhook).grid(row=10, column=2, padx=(8, 0))
        ttk.Checkbutton(
            form,
            text="Remember encrypted for this Windows account",
            variable=self.remember_webhook_var,
        ).grid(row=11, column=1, columnspan=2, sticky="w", pady=(4, 0))
        ttk.Label(
            form,
            text="When enabled, Windows DPAPI encrypts the webhook; it is never placed in source code or plain-text settings.",
            foreground="#94a3b8",
        ).grid(row=12, column=1, columnspan=2, sticky="w", pady=(2, 0))
        ttk.Checkbutton(form, text="Show Windows desktop alerts", variable=self.windows_alerts_var).grid(row=13, column=1, sticky="w", pady=(14, 4))
        ttk.Button(form, text="Test Discord", style="Ghost.TButton", command=self._test_discord).grid(row=13, column=2, sticky="e", pady=(12, 4))

        ttk.Separator(form).grid(row=14, column=0, columnspan=3, sticky="ew", pady=22)
        ttk.Label(form, text="Trust & scoring", font=("Segoe UI Semibold", 16)).grid(row=15, column=0, columnspan=3, sticky="w")
        ttk.Label(form, text="Trusted sources are still recorded, but receive no threat score or alert.", foreground="#94a3b8").grid(row=16, column=0, columnspan=3, sticky="w", pady=(4, 14))
        ttk.Label(form, text="Trusted IPs / CIDRs").grid(row=17, column=0, sticky="w", padx=(0, 18), pady=8)
        ttk.Entry(form, textvariable=self.trusted_ips_var).grid(row=17, column=1, columnspan=2, sticky="ew", pady=8)
        ttk.Label(form, text="Comma-separated examples: 127.0.0.1, ::1, 192.168.1.0/24", foreground="#94a3b8").grid(row=18, column=1, columnspan=2, sticky="w")

        ttk.Separator(form).grid(row=19, column=0, columnspan=3, sticky="ew", pady=22)
        ttk.Label(form, text="Data & privacy", font=("Segoe UI Semibold", 16)).grid(row=20, column=0, columnspan=3, sticky="w")
        ttk.Label(form, text="Events are visible in Activity log; PowerShell is not required.", foreground="#94a3b8").grid(row=21, column=0, columnspan=3, sticky="w", pady=(4, 14))
        ttk.Label(form, text="Event log file").grid(row=22, column=0, sticky="w", padx=(0, 18), pady=8)
        ttk.Entry(form, textvariable=self.log_var).grid(row=22, column=1, sticky="ew", pady=8)
        ttk.Button(form, text="Browse…", command=self._browse_log).grid(row=22, column=2, padx=(8, 0), pady=8)
        ttk.Label(form, text="Changes take effect the next time monitoring starts.", foreground="#f59e0b").grid(row=23, column=1, columnspan=2, sticky="w", pady=(18, 10))

        ttk.Separator(form).grid(row=24, column=0, columnspan=3, sticky="ew", pady=22)
        ttk.Label(form, text="Protocol & connection hardening", font=("Segoe UI Semibold", 16)).grid(row=25, column=0, columnspan=3, sticky="w")
        ttk.Checkbutton(form, text="Use full SSHv2 when AsyncSSH is installed", variable=self.real_ssh_var).grid(row=26, column=1, columnspan=2, sticky="w", pady=8)
        self._field(form, 27, "Maximum active clients", self.max_clients_var)
        self._field(form, 28, "Active clients per IP", self.per_ip_clients_var)
        self._field(form, 29, "Connections/IP/minute", self.per_ip_per_minute_var)

        ttk.Separator(form).grid(row=30, column=0, columnspan=3, sticky="ew", pady=22)
        ttk.Label(form, text="Retention & analytics", font=("Segoe UI Semibold", 16)).grid(row=31, column=0, columnspan=3, sticky="w")
        ttk.Label(form, text="SQLite powers search, analytics, delivery history, and reports.", foreground="#94a3b8").grid(row=32, column=0, columnspan=3, sticky="w", pady=(4, 12))
        ttk.Label(form, text="SQLite database").grid(row=33, column=0, sticky="w", padx=(0, 18), pady=8)
        ttk.Entry(form, textvariable=self.database_var).grid(row=33, column=1, sticky="ew", pady=8)
        ttk.Button(form, text="Browse…", command=self._browse_database).grid(row=33, column=2, padx=(8, 0), pady=8)
        self._field(form, 34, "Retention days", self.retention_days_var)
        self._field(form, 35, "Maximum stored events", self.max_events_var)

        ttk.Separator(form).grid(row=36, column=0, columnspan=3, sticky="ew", pady=22)
        ttk.Label(form, text="Threat enrichment", font=("Segoe UI Semibold", 16)).grid(row=37, column=0, columnspan=3, sticky="w")
        ttk.Checkbutton(form, text="Enable opt-in AbuseIPDB lookups", variable=self.external_enrichment_var).grid(row=38, column=1, columnspan=2, sticky="w", pady=8)
        ttk.Label(form, text="AbuseIPDB API key").grid(row=39, column=0, sticky="w", padx=(0, 18), pady=8)
        self.abuse_key_entry = ttk.Entry(form, textvariable=self.abuse_key_var, show="•")
        self.abuse_key_entry.grid(row=39, column=1, columnspan=2, sticky="ew", pady=8)
        ttk.Checkbutton(form, text="Remember API key with Windows DPAPI", variable=self.remember_abuse_key_var).grid(row=40, column=1, columnspan=2, sticky="w")
        ttk.Label(form, text="Public source IPs are sent to AbuseIPDB only when explicitly enabled.", foreground="#f59e0b").grid(row=41, column=1, columnspan=2, sticky="w", pady=(4, 8))
        self._field(form, 42, "GeoLite2 City database", self.geoip_city_var)
        self._field(form, 43, "GeoLite2 ASN database", self.geoip_asn_var)
        ttk.Label(form, text="Settings are applied on the next monitoring start.", foreground="#38bdf8").grid(row=44, column=1, columnspan=2, sticky="w", pady=(18, 20))

    @staticmethod
    def _field(parent: ttk.Frame, row: int, label: str, variable: tk.StringVar) -> None:
        ttk.Label(parent, text=label).grid(row=row, column=0, sticky="w", padx=(0, 18), pady=8)
        ttk.Entry(parent, textvariable=variable).grid(row=row, column=1, columnspan=2, sticky="ew", pady=8)

    def start(self) -> None:
        try:
            ssh_port = self._port(self.ssh_port_var.get(), "SSH")
            http_port = self._port(self.http_port_var.get(), "HTTP")
            if ssh_port == http_port:
                raise ValueError("SSH and HTTP ports must be different.")
            host = self.host_var.get().strip()
            if not host:
                raise ValueError("Bind address cannot be empty.")
            log_path = Path(self.log_var.get().strip()).expanduser()
            if not log_path.name:
                raise ValueError("Choose a JSON log file.")
            database_path = Path(self.database_var.get().strip()).expanduser()
            if not database_path.name:
                raise ValueError("Choose a SQLite database file.")
            retention_days = self._positive_int(self.retention_days_var.get(), "Retention days", 1, 3650)
            max_events = self._positive_int(self.max_events_var.get(), "Maximum stored events", 100, 10_000_000)
            max_clients = self._positive_int(self.max_clients_var.get(), "Maximum active clients", 1, 10000)
            per_ip_clients = self._positive_int(self.per_ip_clients_var.get(), "Active clients per IP", 1, max_clients)
            per_ip_per_minute = self._positive_int(self.per_ip_per_minute_var.get(), "Connections/IP/minute", 1, 100000)
            webhook = self.webhook_var.get().strip()
            if webhook and not webhook.startswith("https://discord.com/api/webhooks/"):
                raise ValueError("Enter a standard HTTPS discord.com webhook URL.")
            invalid_entries = invalid_allowlist_entries(self.trusted_ips_var.get())
            if invalid_entries:
                raise ValueError("Invalid trusted IP or CIDR: " + ", ".join(invalid_entries))
        except ValueError as exc:
            messagebox.showerror("Invalid settings", str(exc), parent=self)
            self._show_page("settings")
            return

        config = {
            "host": host,
            "ssh_port": ssh_port,
            "http_port": http_port,
            "log": str(log_path),
            "webhook": webhook,
            "windows_alerts": self.windows_alerts_var.get(),
            "remember_webhook": self.remember_webhook_var.get(),
            "trusted_ips": self.trusted_ips_var.get(),
            "alert_threshold": self.alert_threshold_var.get(),
            "database": str(database_path),
            "retention_days": retention_days,
            "max_events": max_events,
            "max_clients": max_clients,
            "per_ip_clients": per_ip_clients,
            "per_ip_per_minute": per_ip_per_minute,
            "real_ssh": self.real_ssh_var.get(),
            "external_enrichment": self.external_enrichment_var.get(),
            "abuseipdb_key": self.abuse_key_var.get().strip(),
            "remember_abuse_key": self.remember_abuse_key_var.get(),
            "geoip_city": self.geoip_city_var.get().strip(),
            "geoip_asn": self.geoip_asn_var.get().strip(),
            "max_log_bytes": 5_000_000,
            "log_backups": 3,
        }
        self._save_settings(config)
        self.endpoint_label.configure(
            text=f"LAN {self.lan_ip}   •   SSH :{ssh_port}   •   HTTP :{http_port}"
        )
        self.status_var.set("Starting…")
        self.status_label.configure(bg="#92400e")
        self.start_button.configure(state="disabled")
        self.stop_button.configure(state="normal")
        self.service.start(config)

    def stop(self) -> None:
        self.status_var.set("Stopping…")
        self.status_label.configure(bg="#475569")
        self.stop_button.configure(state="disabled")
        self.service.stop()

    @staticmethod
    def _port(value: str, name: str) -> int:
        try:
            port = int(value)
        except ValueError as exc:
            raise ValueError(f"{name} port must be a number.") from exc
        if not 1 <= port <= 65535:
            raise ValueError(f"{name} port must be between 1 and 65535.")
        return port

    @staticmethod
    def _positive_int(value: str, name: str, minimum: int, maximum: int) -> int:
        try:
            parsed = int(value)
        except ValueError as exc:
            raise ValueError(f"{name} must be a number.") from exc
        if not minimum <= parsed <= maximum:
            raise ValueError(f"{name} must be between {minimum} and {maximum}.")
        return parsed

    def _poll_messages(self) -> None:
        try:
            while True:
                kind, payload = self.messages.get_nowait()
                if kind == "event":
                    self._add_event(payload)
                elif kind == "status":
                    self._set_status(payload)
                elif kind == "error":
                    messagebox.showerror("Could not start monitoring", payload, parent=self)
                elif kind == "notice":
                    title, text_value = payload
                    messagebox.showinfo(title, text_value, parent=self)
                elif kind == "enrichment":
                    storage_id, enrichment = payload
                    self._apply_enrichment(storage_id, enrichment)
                elif kind == "runtime":
                    self.ssh_mode_var.set(payload.get("ssh_mode", "Unknown"))
                elif kind == "alert_results":
                    pass
        except queue.Empty:
            pass
        self.after(100, self._poll_messages)

    def _apply_enrichment(self, storage_id: int | None, enrichment: dict[str, Any]) -> None:
        for event in self.all_events:
            if event.get("storage_id") == storage_id:
                event["enrichment"] = enrichment
        selection = self.table.selection()
        if selection and self.event_by_item.get(selection[0], {}).get("storage_id") == storage_id:
            self._show_selected_event()

    def _set_status(self, status: str) -> None:
        running = status == "running"
        self.status_orb.set_running(running)
        self.status_var.set("Monitoring" if running else "Stopped")
        self.status_label.configure(bg="#166534" if running else "#334155")
        self.start_button.configure(state="disabled" if running else "normal")
        self.stop_button.configure(state="normal" if running else "disabled")

    def _add_event(self, event: dict[str, Any]) -> None:
        timestamp = str(event.get("timestamp", "")).replace("T", " ")[:19]
        service = str(event.get("service", ""))
        event_name = str(event.get("event", ""))
        ip = str(event.get("ip", ""))
        severity = str(event.get("severity", "informational"))
        score = int(event.get("risk_score", 0) or 0)
        classification = str(event.get("classification", "Legacy event"))
        event.setdefault("severity", severity)
        event.setdefault("risk_score", score)
        event.setdefault("classification", classification)
        event.setdefault("risk_reasons", ["Recorded before risk scoring was enabled"])
        self.all_events.insert(0, event)
        if len(self.all_events) > 5000:
            self.all_events.pop()
        self._insert_activity_event(event)
        self.recent_table.insert(
            "", 0,
            values=(severity.title(), ip, self._event_details(event), score),
            tags=(severity,),
        )
        recent_children = self.recent_table.get_children()
        if len(recent_children) > 8:
            self.recent_table.delete(*recent_children[8:])
        self.activity_graph.record()
        self.total_events += 1
        self.ssh_events += service.startswith("ssh")
        self.http_events += service.startswith("http")
        if severity in self.severity_counts:
            self.severity_counts[severity] += 1
        if ip:
            self.unique_ips.add(ip)
        self.total_var.set(str(self.total_events))
        self.ssh_var.set(str(self.ssh_events))
        self.http_var.set(str(self.http_events))
        self.ips_var.set(str(len(self.unique_ips)))
        self.critical_var.set(str(self.severity_counts["critical"]))
        self.high_var.set(str(self.severity_counts["high"]))
        self.suspicious_var.set(str(self.severity_counts["suspicious"]))

    def _insert_activity_event(self, event: dict[str, Any]) -> None:
        timestamp = str(event.get("timestamp", "")).replace("T", " ")[:19]
        severity = str(event.get("severity", "informational"))
        item = self.table.insert(
            "", 0,
            values=(
                timestamp,
                severity.title(),
                event.get("risk_score", 0),
                event.get("ip", ""),
                event.get("service", ""),
                event.get("event", ""),
                event.get("classification", ""),
            ),
            tags=(severity,),
        )
        self.event_by_item[item] = event
        children = self.table.get_children()
        if len(children) > 5000:
            for stale_item in children[5000:]:
                self.event_by_item.pop(stale_item, None)
                self.table.delete(stale_item)

    def _refresh_activity_table(self) -> None:
        self.table.delete(*self.table.get_children())
        self.event_by_item.clear()
        needle = self.filter_text_var.get().strip().lower()
        severity_filter = self.filter_severity_var.get()
        try:
            events = SQLiteStore(Path(self.database_var.get())).query_events(5000, needle, severity_filter)
        except Exception:
            events = [event for event in self.all_events if (severity_filter == "all" or event.get("severity") == severity_filter) and (not needle or needle in json.dumps(event, ensure_ascii=False).lower())]
        for event in reversed(events):
            self._insert_activity_event(event)

    def _show_selected_event(self, _event: tk.Event[Any] | None = None) -> None:
        selection = self.table.selection()
        if not selection:
            return
        event = self.event_by_item.get(selection[0])
        if not event:
            return
        reasons = event.get("risk_reasons", [])
        readable = {
            "assessment": {
                "severity": event.get("severity"),
                "risk_score": event.get("risk_score"),
                "classification": event.get("classification"),
                "trusted": event.get("trusted", False),
                "reasons": reasons,
            },
            "observed_event": {key: value for key, value in event.items() if key not in {"risk_reasons", "severity", "risk_score", "classification", "trusted"}},
        }
        self.event_detail.configure(state="normal")
        self.event_detail.delete("1.0", "end")
        self.event_detail.insert("1.0", json.dumps(readable, indent=2, ensure_ascii=False))
        self.event_detail.configure(state="disabled")

    def _copy_selected_event(self) -> None:
        selection = self.table.selection()
        event = self.event_by_item.get(selection[0]) if selection else None
        if not event:
            messagebox.showinfo("Event inspector", "Select an event first.", parent=self)
            return
        self.clipboard_clear()
        self.clipboard_append(json.dumps(event, indent=2, ensure_ascii=False))

    @staticmethod
    def _event_details(event: dict[str, Any]) -> str:
        if event.get("event") == "request":
            return f'{event.get("method", "")} {event.get("path", "")}'
        if event.get("event") == "client_banner":
            return str(event.get("banner", ""))
        if event.get("event") == "login_attempt":
            return "Rejected; credentials not stored"
        port = event.get("source_port")
        return f"Source port {port}" if port else ""

    def _clear_table(self) -> None:
        self.table.delete(*self.table.get_children())
        self.recent_table.delete(*self.recent_table.get_children())
        self.all_events.clear()
        self.event_by_item.clear()
        self.total_events = self.ssh_events = self.http_events = 0
        self.severity_counts = {key: 0 for key in self.severity_counts}
        self.unique_ips.clear()
        self.total_var.set("0")
        self.ssh_var.set("0")
        self.http_var.set("0")
        self.ips_var.set("0")
        self.critical_var.set("0")
        self.high_var.set("0")
        self.suspicious_var.set("0")
        self.event_detail.configure(state="normal")
        self.event_detail.delete("1.0", "end")
        self.event_detail.configure(state="disabled")

    def _browse_log(self) -> None:
        chosen = filedialog.asksaveasfilename(
            parent=self, title="Choose event log", defaultextension=".jsonl", filetypes=(("JSON Lines", "*.jsonl"), ("All files", "*.*"))
        )
        if chosen:
            self.log_var.set(chosen)

    def _browse_database(self) -> None:
        chosen = filedialog.asksaveasfilename(
            parent=self, title="Choose SQLite database", defaultextension=".db",
            filetypes=(("SQLite database", "*.db"), ("All files", "*.*")),
        )
        if chosen:
            self.database_var.set(chosen)

    def _toggle_webhook(self) -> None:
        self.webhook_entry.configure(show="" if self.show_webhook_var.get() else "•")

    def _save_settings(self, config: dict[str, Any]) -> None:
        safe_config = {key: value for key, value in config.items() if key not in {"webhook", "abuseipdb_key"}}
        try:
            SETTINGS_FILE.write_text(json.dumps(safe_config, indent=2), encoding="utf-8")
            if config.get("remember_webhook") and config.get("webhook"):
                SECRET_FILE.write_text(protect_secret(str(config["webhook"])), encoding="ascii")
            elif SECRET_FILE.exists():
                SECRET_FILE.unlink()
            if config.get("remember_abuse_key") and config.get("abuseipdb_key"):
                ABUSE_SECRET_FILE.write_text(protect_secret(str(config["abuseipdb_key"])), encoding="ascii")
            elif ABUSE_SECRET_FILE.exists():
                ABUSE_SECRET_FILE.unlink()
        except (OSError, ValueError) as exc:
            messagebox.showwarning(
                "Settings warning",
                f"Monitoring can start, but settings could not be saved securely:\n{exc}",
                parent=self,
            )

    def _load_settings(self) -> None:
        try:
            config = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        self.host_var.set(str(config.get("host", self.host_var.get())))
        self.ssh_port_var.set(str(config.get("ssh_port", self.ssh_port_var.get())))
        self.http_port_var.set(str(config.get("http_port", self.http_port_var.get())))
        self.log_var.set(str(config.get("log", self.log_var.get())))
        self.windows_alerts_var.set(bool(config.get("windows_alerts", True)))
        self.remember_webhook_var.set(bool(config.get("remember_webhook", False)))
        self.trusted_ips_var.set(str(config.get("trusted_ips", self.trusted_ips_var.get())))
        self.alert_threshold_var.set(str(config.get("alert_threshold", "suspicious")))
        self.database_var.set(str(config.get("database", self.database_var.get())))
        self.retention_days_var.set(str(config.get("retention_days", 30)))
        self.max_events_var.set(str(config.get("max_events", 100000)))
        self.max_clients_var.set(str(config.get("max_clients", 200)))
        self.per_ip_clients_var.set(str(config.get("per_ip_clients", 12)))
        self.per_ip_per_minute_var.set(str(config.get("per_ip_per_minute", 60)))
        self.real_ssh_var.set(bool(config.get("real_ssh", True)))
        self.external_enrichment_var.set(bool(config.get("external_enrichment", False)))
        self.remember_abuse_key_var.set(bool(config.get("remember_abuse_key", False)))
        self.geoip_city_var.set(str(config.get("geoip_city", "")))
        self.geoip_asn_var.set(str(config.get("geoip_asn", "")))
        if self.remember_abuse_key_var.get():
            try:
                self.abuse_key_var.set(unprotect_secret(ABUSE_SECRET_FILE.read_text(encoding="ascii")))
            except (OSError, ValueError):
                self.remember_abuse_key_var.set(False)
        if self.remember_webhook_var.get():
            try:
                secret_path = SECRET_FILE if SECRET_FILE.exists() else LEGACY_SECRET_FILE
                self.webhook_var.set(unprotect_secret(secret_path.read_text(encoding="ascii")))
            except (OSError, ValueError):
                self.remember_webhook_var.set(False)

    def _open_dashboard(self) -> None:
        try:
            port = self._port(self.http_port_var.get(), "HTTP")
        except ValueError as exc:
            messagebox.showerror("Invalid HTTP port", str(exc), parent=self)
            return
        webbrowser.open(f"http://127.0.0.1:{port}/")

    def _run_self_test(self) -> None:
        if not self.service.active:
            messagebox.showinfo("Listener self-test", "Start monitoring before running the self-test.", parent=self)
            return
        try:
            ssh_port = self._port(self.ssh_port_var.get(), "SSH")
            http_port = self._port(self.http_port_var.get(), "HTTP")
        except ValueError as exc:
            messagebox.showerror("Self-test", str(exc), parent=self)
            return

        def worker() -> None:
            results: list[str] = []
            try:
                request = urllib.request.Request(
                    f"http://127.0.0.1:{http_port}/huli-na-self-test",
                    headers={"User-Agent": "HuliNa-Self-Test/1.0"},
                )
                with urllib.request.urlopen(request, timeout=4) as response:
                    results.append(f"HTTP listener: OK ({response.status})")
            except Exception as exc:
                results.append(f"HTTP listener: FAILED ({exc})")
            try:
                with socket.create_connection(("127.0.0.1", ssh_port), timeout=4) as client:
                    client.recv(256)
                    client.sendall(b"SSH-2.0-HuliNaSelfTest\r\n")
                results.append("SSH listener: OK")
            except Exception as exc:
                results.append(f"SSH listener: FAILED ({exc})")
            self.messages.put(("notice", ("Listener self-test", "\n".join(results) + "\n\nEvents are visible in Activity log.")))

        threading.Thread(target=worker, daemon=True).start()

    def _test_discord(self) -> None:
        webhook = self.webhook_var.get().strip()
        if not webhook:
            messagebox.showinfo("Discord test", "Paste a newly generated webhook first.", parent=self)
            return
        if not webhook.startswith("https://discord.com/api/webhooks/"):
            messagebox.showerror("Discord test", "Enter a standard HTTPS discord.com webhook URL.", parent=self)
            return

        def worker() -> None:
            try:
                asyncio.run(AlertManager(webhook, False).test_discord())
            except Exception as exc:
                self.messages.put(("notice", ("Discord test failed", str(exc))))
            else:
                self.messages.put(("notice", ("Discord test", "Test notification delivered successfully.")))

        threading.Thread(target=worker, daemon=True).start()

    def _refresh_analytics(self) -> None:
        try:
            hours = int(self.analytics_hours_var.get())
            analytics = SQLiteStore(Path(self.database_var.get())).analytics(hours)
        except Exception as exc:
            self.messages.put(("notice", ("Analytics", f"Could not load analytics: {exc}")))
            return
        self.analytics_total_var.set(str(analytics["total"]))
        self.analytics_unique_var.set(str(analytics["unique_ips"]))
        self.analytics_risk_var.set(f'{analytics["average_risk"]}/100')
        self.severity_chart.set_data(analytics["severity"])
        self.source_chart.set_data(analytics["top_ips"])
        self.paths_table.delete(*self.paths_table.get_children())
        for path, count in analytics["top_paths"]:
            self.paths_table.insert("", "end", values=(path, count))
        self.alerts_table.delete(*self.alerts_table.get_children())
        for result in analytics["alerts"]:
            self.alerts_table.insert("", "end", values=(result["channel"], result["status"], result["count"]))

    def _export_report(self, kind: str) -> None:
        extensions = {"pdf": ".pdf", "json": ".json", "csv": ".csv"}
        filetypes = {"pdf": (("PDF report", "*.pdf"),), "json": (("JSON", "*.json"),), "csv": (("CSV", "*.csv"),)}
        chosen = filedialog.asksaveasfilename(
            parent=self, title=f"Export {kind.upper()}", defaultextension=extensions[kind],
            initialfile=f"Huli_na_report{extensions[kind]}", filetypes=filetypes[kind],
        )
        if not chosen:
            return

        def worker() -> None:
            try:
                store = SQLiteStore(Path(self.database_var.get()))
                events = store.query_events(limit=10000)
                if kind == "pdf":
                    generate_pdf_report(Path(chosen), store.analytics(int(self.analytics_hours_var.get())), events)
                elif kind == "json":
                    store.export_json(Path(chosen), events)
                else:
                    store.export_csv(Path(chosen), events)
            except (OSError, ValueError, ReportDependencyError) as exc:
                self.messages.put(("notice", ("Export failed", str(exc))))
            else:
                self.messages.put(("notice", ("Export complete", f"Saved to:\n{chosen}")))

        threading.Thread(target=worker, daemon=True).start()

    def _load_recent_events(self) -> None:
        try:
            store = SQLiteStore(Path(self.database_var.get()))
            store.import_jsonl_if_empty(Path(self.log_var.get()))
            events = store.query_events(limit=500)
        except (OSError, ValueError, sqlite3.Error):
            return
        for event in reversed(events):
            self._add_event(event)

    def _close(self) -> None:
        self.service.stop()
        self.destroy()


def main() -> None:
    HoneypotGUI().mainloop()


if __name__ == "__main__":
    main()
