"""
Professional LogHub PDF report generator.

Usage in backend/app.py:
    from pdf_report_generator import generate_report_pdf

Inside the authenticated download route, after fetching and ownership-checking
the MongoDB report:
    pdf_buffer = generate_report_pdf(report)
    return send_file(
        pdf_buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=f"LogHub_Report_{report_id}.pdf",
    )

Install:
    pip install reportlab
"""

import io
import json
from datetime import date, datetime
from xml.sax.saxutils import escape

from bson import ObjectId
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    Flowable,
    KeepTogether,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)


NAVY = colors.HexColor("#101B2D")
BLUE = colors.HexColor("#2563EB")
PALE_BLUE = colors.HexColor("#EAF1FF")
INK = colors.HexColor("#172338")
MUTED = colors.HexColor("#64748B")
BORDER = colors.HexColor("#DCE4EF")
RED = colors.HexColor("#DC2626")
ORANGE = colors.HexColor("#D97706")
GREEN = colors.HexColor("#059669")
PURPLE = colors.HexColor("#7C3AED")
LIGHT = colors.HexColor("#F5F7FB")
WHITE = colors.white


def _json_safe(value):
    if isinstance(value, ObjectId):
        return str(value)
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    if hasattr(value, "item"):
        try:
            return value.item()
        except Exception:
            pass
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _fmt(value, default="—"):
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list)):
        return json.dumps(_json_safe(value), ensure_ascii=False, default=str)
    return str(value)


def _level(anomaly):
    return str(anomaly.get("level") or anomaly.get("severity") or "UNKNOWN").upper()


def _priority(anomaly):
    """
    Presentation-only priority score. It does not alter detector output.
    Security severity takes precedence; otherwise use log level.
    """
    security_severity = str(anomaly.get("severity", "")).upper()
    if security_severity == "CRITICAL":
        return 100
    if security_severity == "HIGH":
        return 90
    if security_severity == "MEDIUM":
        return 65
    if security_severity == "LOW":
        return 35

    level = _level(anomaly)
    return {
        "CRITICAL": 100,
        "FATAL": 100,
        "ERROR": 75,
        "WARNING": 45,
        "WARN": 45,
        "INFO": 20,
        "DEBUG": 10,
    }.get(level, 15)


def _is_security(anomaly):
    sources = [str(s).upper() for s in anomaly.get("sources", [])]
    return (
        bool(anomaly.get("has_security_signal"))
        or "SECURITY" in sources
        or bool(anomaly.get("event_type"))
        or bool(anomaly.get("detection_source"))
    )


def _paragraph(text, style):
    return Paragraph(escape(_fmt(text)).replace("\n", "<br/>"), style)


class CriticalityBars(Flowable):
    """Simple vector bar chart for severity counts; no external chart image."""

    def __init__(self, counts, width=165 * mm, height=48 * mm):
        super().__init__()
        self.counts = counts or {}
        self.width = width
        self.height = height

    def draw(self):
        labels = ["CRITICAL", "ERROR", "WARNING", "INFO", "UNKNOWN"]
        palette = [RED, ORANGE, colors.HexColor("#EAB308"), BLUE, MUTED]
        values = [int(self.counts.get(k, 0) or 0) for k in labels]
        max_value = max(values) if values else 0
        max_value = max(max_value, 1)

        self.canv.setFont("Helvetica", 7)
        row_h = self.height / len(labels)
        label_w = 24 * mm
        bar_w = self.width - label_w - 18 * mm

        for i, (label, value, color) in enumerate(zip(labels, values, palette)):
            y = self.height - (i + 1) * row_h + 3
            self.canv.setFillColor(INK)
            self.canv.drawString(0, y + 3, label)
            self.canv.setFillColor(LIGHT)
            self.canv.roundRect(label_w, y, bar_w, 8, 3, fill=1, stroke=0)
            fill_w = bar_w * value / max_value if value else 0
            if fill_w:
                self.canv.setFillColor(color)
                self.canv.roundRect(label_w, y, max(fill_w, 2), 8, 3, fill=1, stroke=0)
            self.canv.setFillColor(MUTED)
            self.canv.drawRightString(self.width, y + 2, str(value))


def _footer(canvas, doc):
    canvas.saveState()
    page_w, _ = A4
    canvas.setStrokeColor(BORDER)
    canvas.setLineWidth(0.5)
    canvas.line(18 * mm, 14 * mm, page_w - 18 * mm, 14 * mm)
    canvas.setFont("Helvetica", 7)
    canvas.setFillColor(MUTED)
    canvas.drawString(18 * mm, 9 * mm, "LOGHUB  |  CONFIDENTIAL ANALYSIS REPORT")
    canvas.drawRightString(page_w - 18 * mm, 9 * mm, f"Page {doc.page}")
    canvas.restoreState()


def generate_report_pdf(report):
    """Build a polished, multi-page PDF from a saved LogHub MongoDB report."""
    report = _json_safe(report or {})
    buffer = io.BytesIO()

    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=21 * mm,
        title="LogHub Analysis Report",
        author="LogHub",
    )

    base = getSampleStyleSheet()
    styles = {
        "brand": ParagraphStyle(
            "Brand", parent=base["Title"], fontName="Helvetica-Bold",
            fontSize=25, leading=29, textColor=BLUE, alignment=TA_LEFT,
            spaceAfter=2,
        ),
        "subtitle": ParagraphStyle(
            "Subtitle", parent=base["Normal"], fontSize=8, leading=11,
            textColor=MUTED, tracking=1.2, spaceAfter=12,
        ),
        "h1": ParagraphStyle(
            "Section", parent=base["Heading1"], fontName="Helvetica-Bold",
            fontSize=15, leading=19, textColor=NAVY, spaceBefore=10,
            spaceAfter=8, keepWithNext=True,
        ),
        "h2": ParagraphStyle(
            "Subsection", parent=base["Heading2"], fontName="Helvetica-Bold",
            fontSize=10, leading=13, textColor=BLUE, spaceBefore=8,
            spaceAfter=5, keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "BodySmall", parent=base["BodyText"], fontSize=8,
            leading=11, textColor=INK, spaceAfter=3, wordWrap="CJK",
        ),
        "muted": ParagraphStyle(
            "MutedSmall", parent=base["BodyText"], fontSize=7,
            leading=9, textColor=MUTED, spaceAfter=2,
        ),
        "cell": ParagraphStyle(
            "Cell", parent=base["BodyText"], fontSize=7,
            leading=9, textColor=INK, wordWrap="CJK",
        ),
        "cellwhite": ParagraphStyle(
            "CellWhite", parent=base["BodyText"], fontSize=7,
            leading=9, textColor=WHITE,
        ),
        "callout": ParagraphStyle(
            "Callout", parent=base["BodyText"], fontSize=9,
            leading=13, textColor=NAVY,
        ),
        "metric_label": ParagraphStyle(
            "MetricLabel", parent=base["BodyText"], fontName="Helvetica",
            fontSize=7, leading=10, textColor=MUTED, spaceAfter=3,
        ),
        "metric_value": ParagraphStyle(
            "MetricValue", parent=base["BodyText"], fontName="Helvetica-Bold",
            fontSize=18, leading=23, textColor=INK, spaceBefore=0, spaceAfter=0,
        ),
    }

    story = []
    summary = report.get("summary") or {}
    criticality = report.get("criticality_summary") or {}
    anomalies = report.get("anomalies") or []
    security = report.get("security_findings") or []
    ml_result = report.get("ml_result") or {}
    llm_findings = report.get("llm_findings") or []
    llm_errors = report.get("llm_errors") or []
    invalid_logs = report.get("invalid_logs") or []

    # Derive consistent presentation metrics without changing stored findings.
    level_counts = summary.get("level_counts") or criticality.get("level_counts") or {}
    total_logs = summary.get("total_logs", "—")
    valid_logs = summary.get("valid_logs", "—")
    invalid_count = summary.get("invalid_logs", len(invalid_logs))
    total_anomalies = summary.get("total_anomalies", len(anomalies))
    security_count = summary.get("security_alerts", len(security))

    ranked = sorted(anomalies, key=_priority, reverse=True)
    top_five = ranked[:5]
    critical_count = sum(1 for a in anomalies if _priority(a) >= 90)
    high_count = sum(1 for a in anomalies if 65 <= _priority(a) < 90)
    medium_count = sum(1 for a in anomalies if 40 <= _priority(a) < 65)
    low_count = sum(1 for a in anomalies if _priority(a) < 40)

    filename = _fmt(report.get("filename"), "Uploaded log file")
    report_id = _fmt(report.get("_id") or report.get("id"))
    created_at = _fmt(report.get("created_at"))

    # Cover / executive summary
    story.append(Paragraph("LogHub", styles["brand"]))
    story.append(Paragraph("INTELLIGENT LOG ANALYSIS PLATFORM  /  SECURITY & OPERATIONS", styles["subtitle"]))

    meta = Table(
        [[
            Paragraph(f"<b>Source file</b><br/>{escape(filename)}", styles["body"]),
            Paragraph(f"<b>Report generated</b><br/>{escape(created_at)}", styles["body"]),
            Paragraph(f"<b>Report ID</b><br/>{escape(report_id)}", styles["muted"]),
        ]],
        colWidths=[58 * mm, 58 * mm, 58 * mm],
    )
    meta.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), LIGHT),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(meta)
    story.append(Spacer(1, 12))
    story.append(Paragraph("Executive summary", styles["h1"]))

    metrics = [
        ("TOTAL LOGS", total_logs),
        ("VALID LOGS", valid_logs),
        ("ANOMALIES", total_anomalies),
        ("SECURITY ALERTS", security_count),
    ]
    metric_cells = []
    for label, value in metrics:
        # Separate label and value paragraphs prevent large numbers from
        # overlapping the smaller label text in the same table cell.
        metric_cells.append([
            Paragraph(escape(label), styles["metric_label"]),
            Paragraph(escape(_fmt(value)), styles["metric_value"]),
        ])

    # A4 usable width is 174 mm with the current 18 mm side margins.
    metric_table = Table([metric_cells], colWidths=[43.5 * mm] * 4)
    metric_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), PALE_BLUE),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))
    story.append(metric_table)
    story.append(Spacer(1, 8))

    summary_rows = [
        [Paragraph("<b>Validation</b>", styles["cell"]), Paragraph("<b>Count</b>", styles["cell"])],
        [Paragraph("Invalid log records", styles["cell"]), Paragraph(escape(_fmt(invalid_count)), styles["cell"])],
        [Paragraph("Critical / very high priority findings", styles["cell"]), Paragraph(str(critical_count), styles["cell"])],
        [Paragraph("High priority findings", styles["cell"]), Paragraph(str(high_count), styles["cell"])],
        [Paragraph("Medium priority findings", styles["cell"]), Paragraph(str(medium_count), styles["cell"])],
        [Paragraph("Low / informational ML findings", styles["cell"]), Paragraph(str(low_count), styles["cell"])],
    ]
    summary_table = Table(summary_rows, colWidths=[145 * mm, 31 * mm], repeatRows=1)
    summary_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(summary_table)

    story.append(Paragraph("Log severity distribution", styles["h2"]))
    story.append(CriticalityBars(level_counts))
    story.append(Paragraph(
        "Priority labels in this PDF are presentation aids derived from the saved severity "
        "and security fields. They do not change or replace the Rule, ML, or Security detector outputs.",
        styles["muted"
    ]))
    story.append(Spacer(1, 5))

    # Top five findings
    story.append(Paragraph("Top 5 priority findings", styles["h1"]))
    if not top_five:
        story.append(Paragraph("No anomaly findings were recorded for this report.", styles["body"]))
    else:
        top_rows = [[
            Paragraph("<b>Priority</b>", styles["cellwhite"]),
            Paragraph("<b>Level / security</b>", styles["cellwhite"]),
            Paragraph("<b>Location</b>", styles["cellwhite"]),
            Paragraph("<b>Finding</b>", styles["cellwhite"]),
        ]]
        for item in top_five:
            sev = _fmt(item.get("severity") or _level(item))
            loc = f"{_fmt(item.get('source_file'))} : {_fmt(item.get('line_number'))}"
            msg = _fmt(item.get("message") or item.get("reason"))
            top_rows.append([
                Paragraph(str(_priority(item)), styles["cell"]),
                Paragraph(escape(sev), styles["cell"]),
                Paragraph(escape(loc), styles["cell"]),
                Paragraph(escape(msg), styles["cell"]),
            ])
        top_table = Table(top_rows, colWidths=[18 * mm, 32 * mm, 48 * mm, 78 * mm], repeatRows=1)
        top_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT]),
            ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 6),
            ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(top_table)

    # Criticality / detection coverage
    story.append(Paragraph("Criticality and detection coverage", styles["h1"]))
    coverage_data = [
        ("Total findings", criticality.get("total_anomalies", total_anomalies)),
        ("Detection source counts", criticality.get("detection_source_counts", {})),
        ("Source file counts", criticality.get("source_file_counts", {})),
        ("Security alerts", criticality.get("security_alerts", security_count)),
    ]
    cov_rows = [[Paragraph("<b>Metric</b>", styles["cellwhite"]), Paragraph("<b>Value</b>", styles["cellwhite"])]]
    for key, value in coverage_data:
        cov_rows.append([Paragraph(escape(str(key)), styles["cell"]), Paragraph(escape(_fmt(value)), styles["cell"])])
    cov_table = Table(cov_rows, colWidths=[55 * mm, 121 * mm], repeatRows=1)
    cov_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(cov_table)

    # All anomaly findings, readable rather than raw JSON
    story.append(PageBreak())
    story.append(Paragraph(f"Complete anomaly findings ({len(anomalies)})", styles["h1"]))
    story.append(Paragraph(
        "This section includes every anomaly saved in the report. Dashboard display limits do not apply to this export.",
        styles["muted"]
    ))
    if not anomalies:
        story.append(Paragraph("No anomaly findings recorded.", styles["body"]))
    else:
        for idx, item in enumerate(anomalies, 1):
            heading = f"Finding {idx}  |  {_level(item)}  |  Priority {_priority(item)}"
            fields = [
                ("Source", f"{_fmt(item.get('source_file'))} · line {_fmt(item.get('line_number'))}"),
                ("Timestamp", item.get("timestamp")),
                ("Message", item.get("message")),
                ("Detected by", ", ".join(map(str, item.get("sources", []))) or item.get("detection_source")),
                ("Reasons", "; ".join(map(str, item.get("reasons", []))) or item.get("reason")),
                ("Recommendation", item.get("recommendation")),
            ]
            block = [Paragraph(escape(heading), styles["h2"])]
            rows = []
            for label, value in fields:
                if value is None or value == "":
                    continue
                rows.append([
                    Paragraph(f"<b>{escape(label)}</b>", styles["cell"]),
                    Paragraph(escape(_fmt(value)), styles["cell"]),
                ])
            if rows:
                t = Table(rows, colWidths=[30 * mm, 146 * mm])
                t.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (0, -1), LIGHT),
                    ("GRID", (0, 0), (-1, -1), 0.3, BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]))
                block.append(t)
            story.append(KeepTogether(block))
            story.append(Spacer(1, 7))

    # Security findings
    story.append(PageBreak())
    story.append(Paragraph(f"Security findings ({len(security)})", styles["h1"]))
    if not security:
        story.append(Paragraph("No security findings recorded.", styles["body"]))
    else:
        sec_rows = [[
            Paragraph("<b>Severity</b>", styles["cellwhite"]),
            Paragraph("<b>Event</b>", styles["cellwhite"]),
            Paragraph("<b>Location</b>", styles["cellwhite"]),
            Paragraph("<b>Reason / recommendation</b>", styles["cellwhite"]),
        ]]
        for item in security:
            location = f"{_fmt(item.get('source_file'))} · line {_fmt(item.get('line_number'))}"
            detail = _fmt(item.get("reason"))
            recommendation = _fmt(item.get("recommendation"))
            sec_rows.append([
                Paragraph(escape(_fmt(item.get("severity") or "UNKNOWN")), styles["cell"]),
                Paragraph(escape(_fmt(item.get("event_type") or item.get("message"))), styles["cell"]),
                Paragraph(escape(location), styles["cell"]),
                Paragraph(escape(detail + ("\nRecommendation: " + recommendation if recommendation != "—" else "")), styles["cell"]),
            ])
        sec_table = Table(sec_rows, colWidths=[23 * mm, 38 * mm, 43 * mm, 72 * mm], repeatRows=1)
        sec_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT]),
            ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(sec_table)

    # ML analysis
    story.append(Paragraph("Machine learning analysis", styles["h1"]))
    ml_metrics = [
        ("Status", ml_result.get("status")),
        ("Model source", ml_result.get("source")),
        ("Total logs evaluated", ml_result.get("total_logs")),
        ("Anomalies detected", ml_result.get("anomalies_detected")),
        ("ML anomalies detected", ml_result.get("ml_anomalies_detected")),
        ("Security signals detected", ml_result.get("security_signals_detected")),
        ("Threshold", ml_result.get("threshold")),
        ("Rule-excluded logs", ml_result.get("rule_excluded_logs")),
    ]
    ml_rows = [[Paragraph("<b>Metric</b>", styles["cellwhite"]), Paragraph("<b>Value</b>", styles["cellwhite"])]]
    for label, value in ml_metrics:
        if value is not None:
            ml_rows.append([Paragraph(escape(label), styles["cell"]), Paragraph(escape(_fmt(value)), styles["cell"])])
    ml_table = Table(ml_rows, colWidths=[55 * mm, 121 * mm], repeatRows=1)
    ml_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT]),
        ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(ml_table)
    story.append(Paragraph(
        "An ML anomaly indicates an unusual feature pattern according to the trained model. "
        "It is not, by itself, proof of a security incident or operational failure.",
        styles["muted"]
    ))

    # LLM and data quality
    story.append(Paragraph("LLM investigation", styles["h1"]))
    story.append(Paragraph(f"Investigated findings: {len(llm_findings)}", styles["body"]))
    if llm_findings:
        for idx, item in enumerate(llm_findings, 1):
            story.append(Paragraph(f"LLM finding {idx}", styles["h2"]))
            story.append(Paragraph(escape(_fmt(item)), styles["body"]))
    else:
        story.append(Paragraph("No LLM investigation findings were recorded for this report.", styles["body"]))

    story.append(Paragraph("LLM processing errors", styles["h2"]))
    if llm_errors:
        for item in llm_errors:
            story.append(Paragraph(escape(_fmt(item)), styles["body"]))
    else:
        story.append(Paragraph("No LLM processing errors were recorded.", styles["body"]))

    story.append(Paragraph(f"Invalid log records ({len(invalid_logs)})", styles["h1"]))
    if invalid_logs:
        inv_rows = [[
            Paragraph("<b>Line</b>", styles["cellwhite"]),
            Paragraph("<b>Reason</b>", styles["cellwhite"]),
            Paragraph("<b>Raw record</b>", styles["cellwhite"]),
        ]]
        for item in invalid_logs:
            inv_rows.append([
                Paragraph(escape(_fmt(item.get("line_number"))), styles["cell"]),
                Paragraph(escape(_fmt(item.get("reason"))), styles["cell"]),
                Paragraph(escape(_fmt(item.get("raw"))), styles["cell"]),
            ])
        inv_table = Table(inv_rows, colWidths=[18 * mm, 40 * mm, 118 * mm], repeatRows=1)
        inv_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, LIGHT]),
            ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 5),
            ("RIGHTPADDING", (0, 0), (-1, -1), 5),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(inv_table)
    else:
        story.append(Paragraph("No invalid log records were recorded.", styles["body"]))

    story.append(Spacer(1, 12))
    story.append(Paragraph(
        "End of report. This document reflects the analysis data saved at the time the report was generated.",
        styles["muted"]
    ))

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    buffer.seek(0)
    return buffer
