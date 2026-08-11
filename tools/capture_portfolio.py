"""Capture secret-free portfolio screenshots and frames from synthetic data."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ["HULI_NA_DEMO_MODE"] = "1"
os.environ.setdefault("HULI_NA_DEMO_DB", str((ROOT / "demo" / "huli_na_demo.db").resolve()))

from PIL import ImageGrab  # noqa: E402

from honeypot_gui import HoneypotGUI  # noqa: E402


SCREENSHOTS = ROOT / "docs" / "screenshots"
FRAMES = ROOT / "tmp" / "demo_frames"


def capture(app: HoneypotGUI, destination: Path) -> None:
    app.update_idletasks()
    app.update()
    box = (
        app.winfo_rootx(),
        app.winfo_rooty(),
        app.winfo_rootx() + app.winfo_width(),
        app.winfo_rooty() + app.winfo_height(),
    )
    ImageGrab.grab(bbox=box, all_screens=True).save(destination)


def main() -> None:
    SCREENSHOTS.mkdir(parents=True, exist_ok=True)
    FRAMES.mkdir(parents=True, exist_ok=True)
    for old_frame in FRAMES.glob("frame-*.png"):
        old_frame.unlink()

    app = HoneypotGUI()
    app.geometry("1180x780+40+40")
    app.attributes("-topmost", True)
    app.update()
    app.lift()
    time.sleep(0.8)
    app.attributes("-topmost", False)
    pages = (("overview", 24), ("activity", 32), ("analytics", 32), ("settings", 28))
    frame_number = 0
    try:
        for page, frame_count in pages:
            app._show_page(page)
            if page == "activity" and app.table.get_children():
                first = app.table.get_children()[0]
                app.table.selection_set(first)
                app.table.focus(first)
                app._show_selected_event()
            # Let Tk finish page layout and allow the animated graph to tick.
            settle_until = time.monotonic() + 0.55
            while time.monotonic() < settle_until:
                app.update()
                time.sleep(0.02)
            for _ in range(frame_count):
                capture(app, FRAMES / f"frame-{frame_number:04d}.png")
                frame_number += 1
                time.sleep(0.08)
            capture(app, SCREENSHOTS / f"{page}.png")
    finally:
        app.destroy()
    print(f"Captured {frame_number} frames and four screenshots.")


if __name__ == "__main__":
    main()
