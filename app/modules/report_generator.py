"""
Sentinel IDS - PDF Report Generator
=====================================

Generates professional forensic PDF reports with alert summaries,
severity breakdowns, top attackers, and MITRE ATT&CK mappings.

Uses ``reportlab`` for PDF generation — no external services needed.
"""

import os
import io
import logging
from datetime import datetime, timezone

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch, mm
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    PageBreak, HRFlowable,
)
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.charts.barcharts import VerticalBarChart

logger = logging.getLogger(__name__)

REPORTS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "..", "data", "reports",
)


def _ensure_dir() -> str:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    return REPORTS_DIR


def generate_report(alerts: list[dict], stats: dict, filename: str | None = None) -> str:
    """
    Generate a PDF report from alert data.

    Args:
        alerts: List of alert dicts (from API).
        stats: Aggregated stats dict (from /api/stats).
        filename: Optional custom filename.

    Returns:
        Absolute path to the generated PDF file.
    """
    _ensure_dir()

    if not filename:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        filename = f"sentinel_report_{ts}.pdf"

    filepath = os.path.join(REPORTS_DIR, filename)

    doc = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=20 * mm,
        leftMargin=20 * mm,
        topMargin=20 * mm,
        bottomMargin=20 * mm,
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        "CustomTitle", parent=styles["Title"],
        fontSize=24, spaceAfter=6,
        textColor=colors.HexColor("#0f3460"),
    )
    subtitle_style = ParagraphStyle(
        "Subtitle", parent=styles["Normal"],
        fontSize=12, textColor=colors.gray,
        spaceAfter=20,
    )
    heading_style = ParagraphStyle(
        "CustomHeading", parent=styles["Heading2"],
        fontSize=14, textColor=colors.HexColor("#1a1a2e"),
        spaceAfter=10, spaceBefore=20,
    )
    body_style = ParagraphStyle(
        "CustomBody", parent=styles["Normal"],
        fontSize=10, spaceAfter=6,
    )
    small_style = ParagraphStyle(
        "Small", parent=styles["Normal"],
        fontSize=8, textColor=colors.gray,
    )

    story = []

    # --- Title Page ---
    story.append(Spacer(1, 40))
    story.append(Paragraph("SENTINEL IDS", title_style))
    story.append(Paragraph("Network Intrusion Detection Report", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=2, color=colors.HexColor("#0f3460")))
    story.append(Spacer(1, 10))

    gen_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    story.append(Paragraph(f"Generated: {gen_time}", body_style))
    story.append(Paragraph(
        "Developed by Sifuna Codex | CodeAlpha Cyber Security Internship Program",
        small_style,
    ))
    story.append(Spacer(1, 20))

    # --- Executive Summary ---
    story.append(Paragraph("Executive Summary", heading_style))
    total = stats.get("total_alerts", 0)
    today = stats.get("today_alerts", 0)
    severity = stats.get("severity", {})

    story.append(Paragraph(
        f"Total alerts detected: <b>{total}</b><br/>"
        f"Alerts today: <b>{today}</b><br/>"
        f"Critical: <b>{severity.get('critical', 0)}</b> | "
        f"High: <b>{severity.get('high', 0)}</b> | "
        f"Medium: <b>{severity.get('medium', 0)}</b> | "
        f"Low: <b>{severity.get('low', 0)}</b>",
        body_style,
    ))
    story.append(Spacer(1, 10))

    # --- Severity Pie Chart ---
    if severity:
        story.append(Paragraph("Severity Distribution", heading_style))
        d = Drawing(300, 200)
        pie = Pie()
        pie.x = 50
        pie.y = 10
        pie.width = 150
        pie.height = 150
        sev_colors = {
            "critical": colors.HexColor("#dc3545"),
            "high": colors.HexColor("#fd7e14"),
            "medium": colors.HexColor("#ffc107"),
            "low": colors.HexColor("#28a745"),
            "info": colors.HexColor("#17a2b8"),
        }
        data = []
        slice_colors = []
        labels_list = []
        for label in ["critical", "high", "medium", "low", "info"]:
            val = severity.get(label, 0)
            if val > 0:
                data.append(val)
                slice_colors.append(sev_colors.get(label, colors.gray))
                labels_list.append(label)

        if data:
            pie.data = data
            pie.labels = labels_list
            for i, c in enumerate(slice_colors):
                pie.slices[i].fillColor = c
                pie.slices[i].strokeColor = colors.white
                pie.slices[i].strokeWidth = 1
            d.add(pie)
            story.append(d)
            story.append(Spacer(1, 10))

    # --- Top Attackers ---
    categories = stats.get("categories", [])
    if categories:
        story.append(Paragraph("Top Attack Categories", heading_style))
        table_data = [["Category", "Count"]]
        for cat in categories[:10]:
            table_data.append([cat.get("category", "Unknown"), str(cat.get("count", 0))])

        t = Table(table_data, colWidths=[200, 100])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3460")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (1, 0), (1, -1), "CENTER"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t)
        story.append(Spacer(1, 10))

    # --- Recent Alerts Table ---
    story.append(PageBreak())
    story.append(Paragraph("Recent Alerts (Top 50)", heading_style))

    table_data = [["Time", "Severity", "Source", "Category", "Message"]]
    for alert in alerts[:50]:
        ts = alert.get("timestamp", "")
        if ts and "T" in ts:
            ts = ts.split("T")[1][:8]
        table_data.append([
            ts,
            alert.get("severity_label", "?")[:8],
            alert.get("source_ip", "?"),
            alert.get("category", "?")[:15],
            (alert.get("message", "?")[:40]) if alert.get("message") else "?",
        ])

    t = Table(table_data, colWidths=[60, 50, 80, 70, 160])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1a1a2e")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(t)
    story.append(Spacer(1, 20))

    # --- MITRE ATT&CK Summary ---
    story.append(Paragraph("MITRE ATT&CK Mapping Summary", heading_style))
    mitre_map = {}
    for alert in alerts[:200]:
        tid = alert.get("mitre_technique_id", "T0000")
        tname = alert.get("mitre_technique_name", "Unknown")
        tactic = alert.get("mitre_tactic", "Unknown")
        if tid != "T0000":
            key = (tid, tname, tactic)
            mitre_map[key] = mitre_map.get(key, 0) + 1

    if mitre_map:
        table_data = [["Technique ID", "Technique Name", "Tactic", "Count"]]
        for (tid, tname, tactic), count in sorted(mitre_map.items(), key=lambda x: -x[1]):
            table_data.append([tid, tname[:30], tactic[:20], str(count)])
        t = Table(table_data, colWidths=[80, 150, 100, 50])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f3460")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8f9fa")]),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(t)
    else:
        story.append(Paragraph("No MITRE mappings found in current alert set.", body_style))

    # --- Footer ---
    story.append(Spacer(1, 30))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.gray))
    story.append(Paragraph(
        "This report was generated by Sentinel IDS — "
        "Developed by Sifuna Codex as part of the CodeAlpha Cyber Security Internship Program",
        small_style,
    ))

    # Build PDF
    doc.build(story)
    logger.info("PDF report generated: %s", filepath)
    return filepath


def list_reports() -> list[dict]:
    """Return all generated report files."""
    _ensure_dir()
    reports = []
    for f in sorted(os.listdir(REPORTS_DIR), reverse=True):
        if f.endswith(".pdf"):
            path = os.path.join(REPORTS_DIR, f)
            reports.append({
                "filename": f,
                "size_kb": round(os.path.getsize(path) / 1024, 1),
                "created": datetime.fromtimestamp(
                    os.path.getmtime(path), tz=timezone.utc
                ).isoformat(),
            })
    return reports
