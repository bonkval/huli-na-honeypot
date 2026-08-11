"""Portfolio-quality PDF incident reports for Huli na!."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ReportDependencyError(RuntimeError):
    pass


def generate_pdf_report(path: Path, analytics: dict[str, Any], events: list[dict[str, Any]]) -> None:
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_RIGHT
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise ReportDependencyError("PDF export requires ReportLab: python -m pip install reportlab") from exc

    path.parent.mkdir(parents=True, exist_ok=True)
    navy = colors.HexColor("#0B0F16")
    panel = colors.HexColor("#172033")
    cyan = colors.HexColor("#38BDF8")
    muted = colors.HexColor("#64748B")
    pale = colors.HexColor("#E2E8F0")
    red = colors.HexColor("#FB7185")
    orange = colors.HexColor("#FB923C")
    yellow = colors.HexColor("#FACC15")
    severity_colors = {"critical": red, "high": orange, "suspicious": yellow, "informational": cyan, "trusted": colors.HexColor("#4ADE80")}

    styles = getSampleStyleSheet()
    title = ParagraphStyle("TitleHuli", parent=styles["Title"], textColor=navy, fontName="Helvetica-Bold", fontSize=25, leading=29, spaceAfter=4)
    subtitle = ParagraphStyle("Subtitle", parent=styles["Normal"], textColor=muted, fontSize=9, leading=13)
    heading = ParagraphStyle("Heading", parent=styles["Heading2"], textColor=navy, fontName="Helvetica-Bold", fontSize=14, leading=18, spaceBefore=12, spaceAfter=8)
    body = ParagraphStyle("Body", parent=styles["BodyText"], textColor=colors.HexColor("#334155"), fontSize=8, leading=11)
    small = ParagraphStyle("Small", parent=body, fontSize=7, leading=9)
    right = ParagraphStyle("Right", parent=small, alignment=TA_RIGHT)

    def footer(canvas: Any, document: Any) -> None:
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor("#CBD5E1"))
        canvas.line(18 * mm, 14 * mm, 192 * mm, 14 * mm)
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(muted)
        canvas.drawString(18 * mm, 9 * mm, "Huli na! - Defensive decoy incident report")
        canvas.drawRightString(192 * mm, 9 * mm, f"Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=18 * mm, bottomMargin=20 * mm, title="Huli na! Incident Report",
        author="Huli na! Decoy Intelligence",
    )
    story: list[Any] = [
        Paragraph("Huli na!", title),
        Paragraph("You touched the decoy. We noticed.", subtitle),
        Spacer(1, 8 * mm),
    ]
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary_data = [
        ["REPORT WINDOW", "TOTAL EVENTS", "UNIQUE IPS", "AVERAGE RISK"],
        [f"Last {analytics.get('hours', 24)} hours", str(analytics.get("total", 0)), str(analytics.get("unique_ips", 0)), f"{analytics.get('average_risk', 0)}/100"],
    ]
    summary = Table(summary_data, colWidths=[44 * mm] * 4, rowHeights=[8 * mm, 13 * mm])
    summary.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), panel), ("TEXTCOLOR", (0, 0), (-1, 0), pale),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#F1F5F9")),
        ("TEXTCOLOR", (0, 1), (-1, 1), navy), ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 7), ("FONTSIZE", (0, 1), (-1, 1), 12),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
    ]))
    story.extend([summary, Spacer(1, 5 * mm), Paragraph(f"Generated {generated}. Scores classify observed behavior and do not prove identity or intent.", subtitle)])

    severity = analytics.get("severity", {})
    severity_rows = [["Severity", "Events", "Share"]]
    total = max(int(analytics.get("total", 0)), 1)
    for name in ("critical", "high", "suspicious", "informational", "trusted"):
        count = int(severity.get(name, 0))
        severity_rows.append([name.title(), str(count), f"{count / total * 100:.1f}%"])
    severity_table = Table(severity_rows, colWidths=[65 * mm, 50 * mm, 50 * mm])
    severity_style = [
        ("BACKGROUND", (0, 0), (-1, 0), navy), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ALIGN", (1, 1), (-1, -1), "RIGHT"), ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]
    for row, name in enumerate(("critical", "high", "suspicious", "informational", "trusted"), 1):
        severity_style.append(("TEXTCOLOR", (0, row), (0, row), severity_colors[name]))
        severity_style.append(("FONTNAME", (0, row), (0, row), "Helvetica-Bold"))
    severity_table.setStyle(TableStyle(severity_style))
    story.extend([Paragraph("Severity distribution", heading), severity_table])

    top_ips = analytics.get("top_ips", [])
    ip_rows = [["Source IP", "Observed events"]] + [[str(ip), str(count)] for ip, count in top_ips] or [["No data", "0"]]
    ip_table = Table(ip_rows, colWidths=[110 * mm, 55 * mm])
    ip_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), panel), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("ALIGN", (1, 1), (1, -1), "RIGHT"), ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
        ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.extend([Paragraph("Most active sources", heading), ip_table, PageBreak(), Paragraph("Recent assessed events", heading)])

    event_rows: list[list[Any]] = [["Time (UTC)", "Severity", "Risk", "Source", "Activity"]]
    for event in events[:100]:
        activity = f"{event.get('event', '')} {event.get('method', '')} {event.get('path', '')}".strip()
        event_rows.append([
            Paragraph(str(event.get("timestamp", ""))[:19].replace("T", " "), small),
            Paragraph(str(event.get("severity", "informational")).title(), small),
            Paragraph(str(event.get("risk_score", 0)), right),
            Paragraph(str(event.get("ip", "")), small),
            Paragraph(activity or str(event.get("classification", "")), small),
        ])
    if len(event_rows) == 1:
        event_rows.append(["-", "No events", "0", "-", "-"])
    event_table = Table(event_rows, colWidths=[33 * mm, 24 * mm, 13 * mm, 34 * mm, 62 * mm], repeatRows=1)
    event_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), navy), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 0), (-1, 0), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"), ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CBD5E1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.extend([event_table, Spacer(1, 5 * mm), Paragraph("Privacy note: passwords and HTTP request bodies are not retained. Usernames are represented only by one-way hashes.", subtitle)])
    document.build(story, onFirstPage=footer, onLaterPages=footer)
