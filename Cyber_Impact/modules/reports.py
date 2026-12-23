"""Data-driven PDF incident reports and the Streamlit report download page."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.shapes import Drawing, String
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
    Image as ReportImage,
)

from config import APP_NAME, APP_SUBTITLE, BRAND_ICON_PATH
from modules.database import (
    get_case,
    get_case_alerts,
    get_case_notes,
    get_case_timeline,
    get_cases,
    get_setting,
    get_connection,
)
from modules.tenancy import get_case_risk_for_analyst
from modules.financial_engine import get_saved_financial_result
from modules.utils import display_timestamp, money


# Page palette is intentionally restrained and print-friendly.
NAVY = colors.HexColor("#17191E")
DARK_BLUE = colors.HexColor("#2A261E")
GOLD = colors.HexColor("#A47C2B")
PALE_GOLD = colors.HexColor("#F8F3E7")
PALE_GREY = colors.HexColor("#F4F3EF")
GRID = colors.HexColor("#D8D0BE")
TEXT = colors.HexColor("#292923")
MUTED = colors.HexColor("#6F6D65")
WHITE = colors.white


def _safe_text(value: Any, blank: str = "—") -> str:
    if value is None:
        return blank
    # Pandas can surface SQL NULLs as NaN/NA in DataFrame rows.
    if isinstance(value, float) and value != value:
        return blank
    if type(value).__name__ in {"NAType", "NaTType"}:
        return blank
    text = str(value).strip()
    return text if text else blank


def _paragraph(value: Any, style: ParagraphStyle, blank: str = "—") -> Paragraph:
    """Create escaped Paragraph text so imported data cannot inject report markup."""
    text = escape(_safe_text(value, blank=blank)).replace("\r\n", "\n").replace("\n", "<br/>")
    return Paragraph(text, style)


def _report_timestamp(value: Any) -> str:
    """Render valid timestamps in UTC and clearly identify missing/invalid ones."""
    if value is None or not str(value).strip():
        return "Timestamp unavailable"
    raw = str(value).strip()
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (TypeError, ValueError, OverflowError):
        return f"Invalid timestamp: {raw}"


def _financial_bar_chart(title: str, labels: list[str], values: list[float], axis_label: str) -> Drawing | None:
    """Build a small, print-friendly chart for the approved assessment report."""
    clean_values = []
    clean_labels = []
    for label, value in zip(labels, values):
        try:
            number = float(value)
        except (TypeError, ValueError, OverflowError):
            continue
        if number < 0 or number != number:
            continue
        clean_labels.append(str(label))
        clean_values.append(number)
    if not clean_values:
        return None

    drawing = Drawing(750, 220)
    drawing.add(String(10, 202, title, fontName="Helvetica-Bold", fontSize=10, fillColor=NAVY))
    chart = VerticalBarChart()
    chart.x = 62
    chart.y = 42
    chart.height = 140
    chart.width = 660
    chart.data = [tuple(clean_values)]
    chart.categoryAxis.categoryNames = clean_labels
    chart.categoryAxis.labels.fontName = "Helvetica"
    chart.categoryAxis.labels.fontSize = 7
    chart.categoryAxis.labels.angle = 0
    chart.categoryAxis.labels.boxAnchor = "n"
    chart.valueAxis.valueMin = 0
    maximum = max(clean_values)
    chart.valueAxis.valueMax = maximum * 1.15 if maximum > 0 else 1
    chart.valueAxis.valueStep = max(1, chart.valueAxis.valueMax / 4)
    chart.valueAxis.labels.fontName = "Helvetica"
    chart.valueAxis.labels.fontSize = 7
    chart.bars[0].fillColor = GOLD
    chart.bars[0].strokeColor = DARK_BLUE
    drawing.add(chart)
    drawing.add(String(62, 22, axis_label, fontName="Helvetica", fontSize=7, fillColor=MUTED))
    return drawing


def _brand_pdf_header(styles: dict[str, ParagraphStyle]) -> list[Any]:
    """Use the supplied logo in reports when installed; otherwise print the CYBER IMPACT wordmark."""
    if BRAND_ICON_PATH.is_file():
        return [ReportImage(str(BRAND_ICON_PATH), width=68 * mm, height=23 * mm, kind="proportional"), Spacer(1, 2 * mm)]
    return [
        _paragraph(APP_NAME, styles["subtitle"]),
        _paragraph(APP_SUBTITLE, styles["subtitle"]),
    ]


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    return {
        "title": ParagraphStyle(
            "SOCReportTitle", parent=base["Title"], fontName="Helvetica-Bold", fontSize=21,
            leading=25, alignment=TA_LEFT, textColor=NAVY, spaceAfter=4,
        ),
        "subtitle": ParagraphStyle(
            "SOCReportSubtitle", parent=base["Normal"], fontName="Helvetica", fontSize=8.5,
            leading=11, textColor=MUTED, spaceAfter=2,
        ),
        "case_title": ParagraphStyle(
            "SOCReportCaseTitle", parent=base["Heading1"], fontName="Helvetica-Bold",
            fontSize=16, leading=19, textColor=NAVY, spaceBefore=8, spaceAfter=8,
        ),
        "section": ParagraphStyle(
            "SOCReportSection", parent=base["Heading2"], fontName="Helvetica-Bold",
            fontSize=11.5, leading=14, textColor=GOLD, spaceBefore=13, spaceAfter=6,
            keepWithNext=True,
        ),
        "subsection": ParagraphStyle(
            "SOCReportSubsection", parent=base["Heading3"], fontName="Helvetica-Bold",
            fontSize=9.5, leading=12, textColor=DARK_BLUE, spaceBefore=8, spaceAfter=5,
            keepWithNext=True,
        ),
        "body": ParagraphStyle(
            "SOCReportBody", parent=base["BodyText"], fontName="Helvetica", fontSize=8.2,
            leading=11.2, textColor=TEXT, spaceAfter=3,
        ),
        "small": ParagraphStyle(
            "SOCReportSmall", parent=base["BodyText"], fontName="Helvetica", fontSize=7.1,
            leading=9.2, textColor=TEXT,
        ),
        "table_header": ParagraphStyle(
            "SOCReportTableHeader", parent=base["BodyText"], fontName="Helvetica-Bold",
            fontSize=6.7, leading=8, textColor=WHITE,
        ),
        "table_cell": ParagraphStyle(
            "SOCReportTableCell", parent=base["BodyText"], fontName="Helvetica",
            fontSize=6.5, leading=8.2, textColor=TEXT,
        ),
        "table_cell_small": ParagraphStyle(
            "SOCReportTableCellSmall", parent=base["BodyText"], fontName="Helvetica",
            fontSize=6.1, leading=7.5, textColor=TEXT,
        ),
        "muted": ParagraphStyle(
            "SOCReportMuted", parent=base["BodyText"], fontName="Helvetica-Oblique",
            fontSize=7.3, leading=9.3, textColor=MUTED,
        ),
    }


def _table(
    rows: list[list[Any]],
    col_widths: list[float],
    *,
    repeat_rows: int = 1,
    font_size: float = 7.5,
    highlight_last: bool = False,
) -> Table:
    table = Table(rows, colWidths=col_widths, repeatRows=repeat_rows, hAlign="LEFT")
    commands: list[tuple[Any, ...]] = [
        ("BACKGROUND", (0, 0), (-1, 0), DARK_BLUE),
        ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), font_size),
        ("GRID", (0, 0), (-1, -1), 0.35, GRID),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, PALE_GREY]),
    ]
    if highlight_last and len(rows) > 1:
        commands.extend([
            ("BACKGROUND", (0, -1), (-1, -1), PALE_GOLD),
            ("FONTNAME", (0, -1), (-1, -1), "Helvetica-Bold"),
            ("LINEABOVE", (0, -1), (-1, -1), 0.8, GOLD),
        ])
    table.setStyle(TableStyle(commands))
    return table


def _page_footer(page_canvas: canvas.Canvas, doc: SimpleDocTemplate) -> None:
    page_canvas.saveState()
    page_width, _ = doc.pagesize
    page_canvas.setStrokeColor(GRID)
    page_canvas.setLineWidth(0.5)
    page_canvas.line(doc.leftMargin, 11 * mm, page_width - doc.rightMargin, 11 * mm)
    page_canvas.setFont("Helvetica", 7)
    page_canvas.setFillColor(MUTED)
    page_canvas.drawString(doc.leftMargin, 7 * mm, APP_NAME)
    page_canvas.drawRightString(page_width - doc.rightMargin, 7 * mm, f"Page {doc.page}")
    page_canvas.restoreState()


def _case_summary_table(case: dict[str, Any], alert_count: int, styles: dict[str, ParagraphStyle]) -> Table:
    closed_at = case.get("closed_at")
    rows = [
        ["Incident case ID", _paragraph(case.get("case_id"), styles["body"]), "Status", _paragraph(case.get("status"), styles["body"])],
        ["Case owner", _paragraph(case.get("owner"), styles["body"]), "Priority", _paragraph(case.get("priority"), styles["body"])],
        ["Created", _paragraph(_report_timestamp(case.get("created_at")), styles["body"]), "Linked alerts", _paragraph(alert_count, styles["body"])],
        ["Last updated", _paragraph(_report_timestamp(case.get("updated_at")), styles["body"]), "Closed at", _paragraph(_report_timestamp(closed_at) if closed_at else "Not closed", styles["body"])],
    ]
    table = Table(rows, colWidths=[30 * mm, 82 * mm, 25 * mm, 82 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), PALE_GOLD),
        ("BACKGROUND", (2, 0), (2, -1), PALE_GOLD),
        ("TEXTCOLOR", (0, 0), (0, -1), GOLD),
        ("TEXTCOLOR", (2, 0), (2, -1), GOLD),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    return table


def _append_automated_investigations(story: list[Any], alerts, styles: dict[str, ParagraphStyle]) -> None:
    """Include persisted playbook outcomes in internal incident reports."""
    if alerts.empty:
        return
    processed = [
        row for _, row in alerts.iterrows()
        if _safe_text(row.get("automation_playbook"), blank="") or _safe_text(row.get("automation_executed_at"), blank="")
    ]
    if not processed:
        return
    story.append(Paragraph("Automated Alert Investigations", styles["section"]))
    story.append(_paragraph(
        "The following read-only investigation results were produced by the local SOC playbook engine. "
        "Rule-support scores are deterministic rule-match indicators, not calibrated probabilities.",
        styles["small"],
    ))
    for alert in processed:
        alert_id = _safe_text(alert.get("source_alert_id") or alert.get("alert_id"), blank="Unknown alert")
        story.append(Paragraph(f"Alert {escape(alert_id)}", styles["subsection"]))
        try:
            evidence_items = json.loads(_safe_text(alert.get("automation_evidence_json"), blank="[]"))
        except (TypeError, ValueError, json.JSONDecodeError):
            evidence_items = []
        if not isinstance(evidence_items, list):
            evidence_items = []
        evidence_text = "\n".join(str(item) for item in evidence_items) or "No structured supporting evidence was saved."
        findings = _safe_text(alert.get("automation_findings"), blank="No findings were saved.")
        result_rows = [
            [_paragraph("Playbook", styles["table_header"]), _paragraph(alert.get("automation_playbook"), styles["table_cell"])],
            [_paragraph("Classification / disposition", styles["table_header"]), _paragraph(
                f"{_safe_text(alert.get('classification'))} / {_safe_text(alert.get('automation_disposition'))}",
                styles["table_cell"],
            )],
            [_paragraph("Executed (UTC)", styles["table_header"]), _paragraph(_report_timestamp(alert.get("automation_executed_at")), styles["table_cell"])],
            [_paragraph("Rule-support score", styles["table_header"]), _paragraph(
                f"{_safe_text(alert.get('automation_confidence'), blank='Not scored')} / 100", styles["table_cell"],
            )],
            [_paragraph("Findings", styles["table_header"]), _paragraph(findings, styles["table_cell"])],
            [_paragraph("Explanation", styles["table_header"]), _paragraph(alert.get("automation_explanation"), styles["table_cell"])],
            [_paragraph("Supporting evidence", styles["table_header"]), _paragraph(evidence_text, styles["table_cell"])],
        ]
        story.append(_table(result_rows, [42 * mm, 203 * mm]))
        story.append(Spacer(1, 2 * mm))


def _build_alert_table(alerts, styles: dict[str, ParagraphStyle]) -> Table | None:
    if alerts.empty:
        return None

    headers = ["Alert ID", "Timestamp", "Source", "Host", "Username", "Source IP", "Destination IP", "Event type", "Description", "Severity", "Classification"]
    rows: list[list[Any]] = [[_paragraph(label, styles["table_header"]) for label in headers]]
    for _, alert in alerts.iterrows():
        host = alert.get("host") or alert.get("hostname") or ""
        source = alert.get("source") or ""
        timestamp = _report_timestamp(alert.get("timestamp"))
        rows.append([
            _paragraph(alert.get("source_alert_id") or alert.get("alert_id"), styles["table_cell_small"]),
            _paragraph(timestamp, styles["table_cell_small"]),
            _paragraph(source, styles["table_cell_small"]),
            _paragraph(host, styles["table_cell_small"]),
            _paragraph(alert.get("username"), styles["table_cell_small"]),
            _paragraph(alert.get("source_ip"), styles["table_cell_small"]),
            _paragraph(alert.get("destination_ip"), styles["table_cell_small"]),
            _paragraph(alert.get("event_type") or alert.get("title"), styles["table_cell_small"]),
            _paragraph(alert.get("description"), styles["table_cell_small"]),
            _paragraph(alert.get("severity"), styles["table_cell_small"]),
            _paragraph(alert.get("classification"), styles["table_cell_small"]),
        ])

    # Landscape A4 content width is approximately 269 mm. The table columns total 252 mm.
    widths = [
        20 * mm, 22 * mm, 17 * mm, 20 * mm, 18 * mm, 18 * mm,
        20 * mm, 22 * mm, 42 * mm, 16 * mm, 24 * mm,
    ]
    return _table(rows, widths, repeat_rows=1, font_size=6.2)



def _append_five_method_assessment(
    story: list[Any], assessment: dict[str, Any], currency: str, styles: dict[str, ParagraphStyle],
    metadata: dict[str, Any] | None = None,
) -> None:
    """Append the five agreed method outputs using the same stored assessment version."""
    if not assessment:
        return
    metadata = metadata or {}
    version = metadata.get("assessment_version") or "not recorded"
    dataset_version = metadata.get("dataset_version") or "not recorded"
    source_ref = metadata.get("dataset_reference") or "Organization financial dataset"
    story.append(Paragraph("Five-Method Financial Assessment", styles["section"]))
    story.append(_paragraph(
        f"Assessment version: {version} · Dataset: {source_ref} · Dataset version: {dataset_version} · "
        f"Calculated: {_report_timestamp(metadata.get('computed_at')) if metadata.get('computed_at') else 'timestamp recorded in assessment row'}.",
        styles["small"],
    ))

    cost = assessment.get("cost_based_accounting", {}) or {}
    story.append(Paragraph("1. Cost-Based Accounting", styles["subsection"]))
    cost_rows = [
        [_paragraph("Measure", styles["table_header"]), _paragraph("Value", styles["table_header"])],
        [_paragraph("Gross incident loss", styles["table_cell"]), _paragraph(money(cost.get("gross_incident_loss", 0), currency), styles["table_cell"])],
        [_paragraph("Insurance recovery", styles["table_cell"]), _paragraph(money(cost.get("insurance_recovery", 0), currency), styles["table_cell"])],
        [_paragraph("Net company loss", styles["table_cell"]), _paragraph(money(cost.get("net_company_loss", 0), currency), styles["table_cell"])],
    ]
    story.append(_table(cost_rows, [125 * mm, 120 * mm]))

    bia = assessment.get("business_impact_analysis", {}) or {}
    story.append(Paragraph("2. Time-Phased Business Impact Analysis (BIA)", styles["subsection"]))
    story.append(_paragraph(bia.get("scenario_basis", "BIA time horizons are hypothetical disruption scenarios; observed disruption is shown separately."), styles["small"]))
    story.append(_paragraph(bia.get("formula", "BIA results unavailable."), styles["small"]))
    bia_rows = [[_paragraph("Horizon / output", styles["table_header"]), _paragraph("Value", styles["table_header"])]]
    for horizon, amount in (bia.get("cumulative_loss") or {}).items():
        bia_rows.append([_paragraph(horizon, styles["table_cell"]), _paragraph(money(amount, currency), styles["table_cell"])])
    if bia.get("actual_incident_duration_loss") is not None:
        bia_rows.append([_paragraph("Actual incident-duration loss", styles["table_cell"]), _paragraph(money(bia.get("actual_incident_duration_loss"), currency), styles["table_cell"])])
    bia_rows.append([_paragraph("Actual disruption hours", styles["table_cell"]), _paragraph(_safe_text(bia.get("actual_incident_duration_hours"), "0"), styles["table_cell"])])
    story.append(_table(bia_rows, [125 * mm, 120 * mm]))
    bia_horizons = bia.get("cumulative_loss") or {}
    bia_chart = _financial_bar_chart(
        "Cumulative BIA loss by disruption horizon",
        list(bia_horizons.keys()), list(bia_horizons.values()), f"Loss ({currency})",
    )
    if bia_chart:
        story.append(Spacer(1, 2 * mm))
        story.append(bia_chart)
    breaches = bia.get("recovery_objective_breaches") or []
    story.append(_paragraph("Recovery objective breaches: " + (_safe_text(breaches, "None") if breaches else "None"), styles["small"]))

    fair = assessment.get("fair_loss_magnitude", {}) or {}
    story.append(Paragraph("3. FAIR Loss Magnitude", styles["subsection"]))
    story.append(_paragraph(fair.get("formula", "FAIR loss magnitude results unavailable."), styles["small"]))
    range_rows = [[_paragraph("Loss range", styles["table_header"]), _paragraph("Minimum", styles["table_header"]), _paragraph("Most likely", styles["table_header"]), _paragraph("Maximum", styles["table_header"])]]
    for label, key in (("Primary loss", "primary_loss_range"), ("Secondary loss", "secondary_loss_range"), ("Total loss magnitude", "total_loss_magnitude_range")):
        values = fair.get(key) or {}
        range_rows.append([
            _paragraph(label, styles["table_cell"]),
            _paragraph(money(values.get("minimum", 0), currency), styles["table_cell"]),
            _paragraph(money(values.get("most_likely", 0), currency), styles["table_cell"]),
            _paragraph(money(values.get("maximum", 0), currency), styles["table_cell"]),
        ])
    story.append(_table(range_rows, [70 * mm, 58 * mm, 58 * mm, 59 * mm]))
    total_range = fair.get("total_loss_magnitude_range") or {}
    fair_chart = _financial_bar_chart(
        "FAIR total loss magnitude range",
        ["Minimum", "Most likely", "Maximum"],
        [total_range.get("minimum", 0), total_range.get("most_likely", 0), total_range.get("maximum", 0)],
        f"Loss ({currency})",
    )
    if fair_chart:
        story.append(Spacer(1, 2 * mm))
        story.append(fair_chart)
    if fair.get("scope_note"):
        story.append(_paragraph(fair.get("scope_note"), styles["small"]))

    mam = assessment.get("fair_mam_materiality", {}) or {}
    story.append(Paragraph("4. FAIR-MAM Materiality Assessment", styles["subsection"]))
    story.append(_paragraph(mam.get("formula", "FAIR-MAM results unavailable."), styles["small"]))
    mam_rows = [
        [_paragraph("Measure", styles["table_header"]), _paragraph("Value", styles["table_header"])],
        [_paragraph("Materiality classification", styles["table_cell"]), _paragraph(mam.get("materiality_classification", "Not available"), styles["table_cell"])],
        [_paragraph("Weighted materiality assessment", styles["table_cell"]), _paragraph(money(mam.get("weighted_materiality_value", 0), currency), styles["table_cell"])],
        [_paragraph("Aggregated value", styles["table_cell"]), _paragraph(money(mam.get("aggregated_materiality_value", 0), currency), styles["table_cell"])],
        [_paragraph("Related-incident loss in aggregation window", styles["table_cell"]), _paragraph(money(mam.get("related_incident_aggregated_loss", 0), currency), styles["table_cell"])],
    ]
    story.append(_table(mam_rows, [125 * mm, 120 * mm]))
    story.append(_paragraph("Exceeded thresholds: " + (", ".join(mam.get("exceeded_thresholds", [])) or "None"), styles["small"]))
    if mam.get("threshold_rule"):
        story.append(_paragraph(mam.get("threshold_rule"), styles["small"]))

    monte = assessment.get("monte_carlo_simulation", {}) or {}
    story.append(Paragraph("5. Monte Carlo Simulation", styles["subsection"]))
    story.append(_paragraph(monte.get("formula", "Monte Carlo simulation results unavailable."), styles["small"]))
    mc_rows = [
        [_paragraph("Measure", styles["table_header"]), _paragraph("Value", styles["table_header"])],
        [_paragraph("Mean financial loss", styles["table_cell"]), _paragraph(money(monte.get("mean_financial_loss", 0), currency), styles["table_cell"])],
        [_paragraph("Standard deviation", styles["table_cell"]), _paragraph(money(monte.get("standard_deviation", 0), currency), styles["table_cell"])],
        *[[_paragraph(p, styles["table_cell"]), _paragraph(money(monte.get(p, 0), currency), styles["table_cell"])] for p in ("P50", "P90", "P95")],
        [_paragraph("Deductible exceedance probability", styles["table_cell"]), _paragraph(f"{100 * float(monte.get('deductible_exceedance_probability', 0) or 0):.2f}%", styles["table_cell"])],
        [_paragraph("Materiality exceedance probability", styles["table_cell"]), _paragraph((f"{100 * float(monte.get('materiality_exceedance_probability')):.2f}%" if monte.get("materiality_exceedance_probability") is not None else "Not configured"), styles["table_cell"])],
        [_paragraph("Iterations / random seed", styles["table_cell"]), _paragraph(f"{_safe_text(monte.get('simulation_iteration_count'))} / {_safe_text(monte.get('random_seed'))}", styles["table_cell"])],
    ]
    story.append(_table(mc_rows, [125 * mm, 120 * mm]))


def build_case_pdf(case_id: str, company_id: str | None = None, viewer_user_id: str | None = None) -> bytes:
    """Build an internal SOC PDF, optionally restricted to the selected organization."""
    case = get_case(case_id, company_id=company_id, viewer_user_id=viewer_user_id)
    if not case:
        raise ValueError("Incident case was not found.")

    currency = get_setting("currency", "USD") or "USD"
    alerts = get_case_alerts(case_id, company_id=company_id, viewer_user_id=viewer_user_id)
    notes = get_case_notes(case_id, company_id=company_id, viewer_user_id=viewer_user_id)
    timeline = get_case_timeline(case_id, company_id=company_id, viewer_user_id=viewer_user_id)
    styles = _styles()

    buffer = BytesIO()
    page_size = landscape(A4)
    doc = SimpleDocTemplate(
        buffer,
        pagesize=page_size,
        rightMargin=14 * mm,
        leftMargin=14 * mm,
        topMargin=14 * mm,
        bottomMargin=17 * mm,
        title=f"{case_id} - Incident Report",
        author=APP_NAME,
        subject=f"Security incident report for {case_id}",
    )

    generated_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
    story: list[Any] = [
        *_brand_pdf_header(styles),
        Paragraph("SECURITY INCIDENT REPORT", styles["title"]),
        _paragraph(f"Generated: {display_timestamp(generated_at)}", styles["muted"]),
        Spacer(1, 4 * mm),
        _paragraph(case.get("title"), styles["case_title"]),
        _case_summary_table(case, len(alerts), styles),
        Paragraph("Incident Description", styles["section"]),
        _paragraph(case.get("description"), styles["body"], blank="No incident description has been recorded."),
    ]

    risk_assessment = get_case_risk_for_analyst(case_id, company_id=company_id, viewer_user_id=viewer_user_id)
    if risk_assessment:
        details = risk_assessment.get("automated_details") or {}
        story.append(Paragraph("NIST SP 800-30 Rev. 1 Automated Risk Assessment", styles["section"]))
        risk_rows = [
            [_paragraph("Assessment element", styles["table_header"]), _paragraph("Automated result", styles["table_header"])],
            [_paragraph("Assessment status / version", styles["table_cell"]), _paragraph(
                f"{details.get('assessment_status', 'Automatically generated')} · {details.get('methodology_version', risk_assessment.get('methodology_version') or 'not recorded')}", styles["table_cell"])],
            [_paragraph("Threat source / actor category", styles["table_cell"]), _paragraph(
                f"{details.get('threat_source', risk_assessment.get('threat_source', 'Unknown'))} · {details.get('threat_actor_category', 'Attribution not established')}", styles["table_cell"])],
            [_paragraph("Threat event", styles["table_cell"]), _paragraph(details.get("threat_event", risk_assessment.get("threat_event")), styles["table_cell"])],
            [_paragraph("Observed attack behaviours", styles["table_cell"]), _paragraph(", ".join(details.get("attack_behaviours", [])) or "No specific behaviour group established", styles["table_cell"])],
            [_paragraph("Potential threat objectives", styles["table_cell"]), _paragraph(", ".join(details.get("threat_objectives", [])) or "Not established", styles["table_cell"])],
            [_paragraph("Likelihood", styles["table_cell"]), _paragraph(
                f"{details.get('likelihood_label', risk_assessment.get('likelihood', 'Unknown'))} ({risk_assessment.get('likelihood_score', '—')}/5)", styles["table_cell"])],
            [_paragraph("Potential adverse impact", styles["table_cell"]), _paragraph(
                f"{risk_assessment.get('impact_score', '—')}/5 · {details.get('impact_summary', risk_assessment.get('adverse_impact', 'Unknown'))}", styles["table_cell"])],
            [_paragraph("Inherent risk", styles["table_cell"]), _paragraph(
                f"{risk_assessment.get('overall_risk', 'Unknown')} · {risk_assessment.get('risk_score', '—')}/25", styles["table_cell"])],
            [_paragraph("Residual risk", styles["table_cell"]), _paragraph(
                "Not calculated — verified control effectiveness is unavailable" if risk_assessment.get("residual_risk_score") is None else risk_assessment.get("residual_risk_score"), styles["table_cell"])],
            [_paragraph("Control evidence", styles["table_cell"]), _paragraph(
                f"{risk_assessment.get('control_effectiveness_status', 'Unknown')}; no numeric control effectiveness is assumed", styles["table_cell"])],
            [_paragraph("Confidence", styles["table_cell"]), _paragraph(
                f"{risk_assessment.get('confidence_level', details.get('confidence_level', 'Unknown'))} · {details.get('confidence_basis', {})}", styles["table_cell"])],
            [_paragraph("Affected assets", styles["table_cell"]), _paragraph(
                ", ".join(str(x) for x in details.get('affected_assets', [])) or "No host or asset identifier linked", styles["table_cell"])],
            [_paragraph("Exposure evidence", styles["table_cell"]), _paragraph(
                f"{details.get('exposure_status', risk_assessment.get('exposure_status', 'No Evidence'))}; confirmed records: {details.get('confirmed_exposed_records', risk_assessment.get('confirmed_exposed_records', 0))}", styles["table_cell"])],
            [_paragraph("Risk explanation", styles["table_cell"]), _paragraph(details.get("risk_explanation", "Project-defined likelihood × impact matrix, documented in the assessment metadata."), styles["table_cell"])],
            [_paragraph("Recommended corrective actions", styles["table_cell"]), _paragraph("; ".join(details.get("recommended_actions", [])) or risk_assessment.get("recommended_actions"), styles["table_cell"])],
            [_paragraph("Approved company-facing summary", styles["table_cell"]), _paragraph(risk_assessment.get("approved_summary"), styles["table_cell"])],
            [_paragraph("Internal SOC technical findings", styles["table_cell"]), _paragraph(risk_assessment.get("technical_findings"), styles["table_cell"])],
        ]
        story.append(_table(risk_rows, [60 * mm, 185 * mm]))
        indicators = details.get("vulnerability_indicators") or []
        if indicators:
            indicator_rows = [[_paragraph("Suspected weakness / predisposing condition", styles["table_header"]), _paragraph("Evidence status", styles["table_header"])]]
            for item in indicators:
                indicator_rows.append([
                    _paragraph(item.get("indicator"), styles["table_cell"]),
                    _paragraph(f"{item.get('status', 'Unknown')} · behaviour: {item.get('evidence_behaviour', 'not mapped')}", styles["table_cell"]),
                ])
            story.append(Paragraph("Vulnerability and Predisposing Conditions", styles["subsection"]))
            story.append(_table(indicator_rows, [155 * mm, 90 * mm]))
        evidence_refs = details.get("evidence_references") or []
        if evidence_refs:
            evidence_rows = [[_paragraph(label, styles["table_header"]) for label in ("Alert / time", "Event", "Severity / classification", "Playbook / disposition")]]
            for item in evidence_refs:
                evidence_rows.append([
                    _paragraph(f"{item.get('alert_id', 'Unknown')} · {_report_timestamp(item.get('timestamp'))}", styles["table_cell_small"]),
                    _paragraph(item.get("event"), styles["table_cell_small"]),
                    _paragraph(f"{item.get('severity', 'Unknown')} / {item.get('classification', 'Needs Review')}", styles["table_cell_small"]),
                    _paragraph(f"{item.get('playbook', 'Not recorded')} / {item.get('playbook_disposition', 'Not recorded')}", styles["table_cell_small"]),
                ])
            story.append(Paragraph("Supporting Alert Evidence", styles["subsection"]))
            story.append(_table(evidence_rows, [52 * mm, 70 * mm, 58 * mm, 65 * mm]))
        story.append(_paragraph(
            f"Generated: {_report_timestamp(details.get('assessment_timestamp'))} · Input hash: {details.get('input_hash', 'not recorded')} · "
            "Residual risk is intentionally unavailable while control effectiveness remains unknown. Confirmed exposure is based only on explicit telemetry.",
            styles["small"],
        ))

    next_review_action = _safe_text(case.get("next_review_action"), blank="Not specified")
    story.extend([
        Paragraph("Next Review Action", styles["section"]),
        _paragraph(next_review_action, styles["body"]),
        Paragraph("Containment Actions", styles["section"]),
        _paragraph(
            case.get("containment_actions"), styles["body"],
            blank="No containment actions have been recorded.",
        ),
        Paragraph("Remediation Actions", styles["section"]),
        _paragraph(
            case.get("remediation_actions"), styles["body"],
            blank="No remediation actions have been recorded.",
        ),
    ])

    story.append(Paragraph("Associated Security Alerts", styles["section"]))
    alert_table = _build_alert_table(alerts, styles)
    if alert_table is not None:
        story.append(alert_table)
        _append_automated_investigations(story, alerts, styles)
    else:
        story.append(_paragraph("No security alerts are currently linked to this incident.", styles["body"]))

    # Do not create empty headings or empty tables for sections with no saved records.
    if notes:
        story.append(Paragraph("Investigation Notes", styles["section"]))
        for note in notes:
            note_prefix = (
                f"{_report_timestamp(note.get('created_at'))} · "
                f"{_safe_text(note.get('author'), blank='Analyst unavailable')}: "
            )
            story.append(_paragraph(note_prefix + _safe_text(note.get("note"), blank="Note unavailable"), styles["small"]))
            story.append(Spacer(1, 1.5 * mm))

    if timeline:
        story.append(Paragraph("Chronological Incident Timeline", styles["section"]))
        timeline_rows = [[
            _paragraph("Timestamp", styles["table_header"]),
            _paragraph("Event", styles["table_header"]),
            _paragraph("Analyst / actor", styles["table_header"]),
            _paragraph("Details", styles["table_header"]),
            _paragraph("Source", styles["table_header"]),
        ]]
        for event in timeline:
            timestamp_label = "Timestamp unavailable" if event.get("timestamp_missing") else _report_timestamp(event.get("created_at"))
            timeline_rows.append([
                _paragraph(timestamp_label, styles["table_cell"]),
                _paragraph(event.get("event_type"), styles["table_cell"]),
                _paragraph(event.get("actor"), styles["table_cell"]),
                _paragraph(event.get("description"), styles["table_cell"]),
                _paragraph(event.get("source"), styles["table_cell"]),
            ])
        story.append(_table(timeline_rows, [48 * mm, 42 * mm, 40 * mm, 125 * mm, 30 * mm]))

    engine_result = get_saved_financial_result(case_id, company_id=company_id, viewer_user_id=viewer_user_id)
    if engine_result:
        story.append(PageBreak())
        story.append(Paragraph("Per-Incident Financial Impact Assessment", styles["section"]))
        story.append(_paragraph("Automated single-incident loss estimate. Confirmed values, telemetry-derived estimates, and unknown information are kept distinct; unverified company financial data and insurance coverage are not presented as verified facts.", styles["body"]))
        engine_metadata = engine_result.get("metadata", {}) or {}
        engine_currency = engine_metadata.get("currency", currency)
        totals = [
            [_paragraph("Financial measure", styles["table_header"]), _paragraph("Calculated amount", styles["table_header"])],
            [_paragraph("Gross incident loss", styles["table_cell"]), _paragraph(money(engine_result.get("gross_incident_loss", 0), engine_currency), styles["table_cell"])],
            [_paragraph("Insurance recovery", styles["table_cell"]), _paragraph(money(engine_result.get("insurance_recovery", 0), engine_currency), styles["table_cell"])],
            [_paragraph("Net company loss", styles["table_cell"]), _paragraph(money(engine_result.get("net_company_loss", 0), engine_currency), styles["table_cell"])],
        ]
        story.append(_table(totals, [125 * mm, 120 * mm]))
        if engine_result.get("categories"):
            category_rows = [[_paragraph("Cost category", styles["table_header"]), _paragraph("Calculated loss", styles["table_header"])]]
            for name, amount in engine_result.get("categories", {}).items():
                category_rows.append([_paragraph(name, styles["table_cell"]), _paragraph(money(amount, engine_currency), styles["table_cell"])])
            story.append(Spacer(1, 3 * mm))
            story.append(_table(category_rows, [165 * mm, 80 * mm]))
            story.append(_paragraph(
                "Insurance status: " + str(engine_metadata.get("insurance_status") or "No verified policy information; no recovery assumed"),
                styles["small"],
            ))
            for note in engine_metadata.get("formula_notes", []):
                story.append(_paragraph("• " + note, styles["small"]))
        else:
            story.append(_paragraph(
                "The SOC report contains the five method results and approved financial summaries. Organization rates, "
                "invoice records, private policy terms and detailed calculation inputs remain restricted.",
                styles["body"],
            ))
        report_metadata = {**engine_metadata, "computed_at": engine_result.get("computed_at")}
        _append_five_method_assessment(
            story, engine_result.get("assessment_results", {}), engine_currency, styles, report_metadata
        )
    else:
        story.extend([
            Paragraph("Financial Impact Assessment", styles["section"]),
            _paragraph(
                "The NIST risk assessment is generated from incident evidence. Financial impact remains pending until the owning Organization generates or uploads a valid financial dataset and submits it for this incident. SOC users do not receive the private dataset or underlying company financial inputs.",
                styles["body"],
            ),
        ])

    doc.build(story, onFirstPage=_page_footer, onLaterPages=_page_footer)
    return buffer.getvalue()


def build_company_case_pdf(case_id: str, company_id: str, viewer_user_id: str) -> bytes:
    """Build a sanitized report for an authenticated SOC user or the owning company user."""
    conn = get_connection()
    try:
        viewer = conn.execute("SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (viewer_user_id,)).fetchone()
        if not viewer:
            raise PermissionError("An authenticated account is required to build a company-facing report.")
        if viewer["role"] == "Organization (Company User)" and viewer["company_id"] != company_id:
            raise PermissionError("You cannot build a report for another organization.")
        if viewer["role"] not in {"SOC Analyst", "Organization (Company User)"}:
            raise PermissionError("This account cannot build a company-facing report.")
        viewer_role = viewer["role"]
        row = conn.execute(
            "SELECT c.case_id,c.title,c.priority,c.status,c.created_at,c.closed_at,c.finalized_at,co.company_name,co.currency, "
            "r.threat_source,r.threat_event,r.existing_controls,r.control_effectiveness,r.likelihood,r.adverse_impact, "
            "r.overall_risk,r.recommended_actions,r.approved_summary,r.automated_details_json,r.likelihood_score, "
            "r.impact_score,r.risk_score,r.confidence_level,r.residual_risk_score,r.control_effectiveness_status, "
            "r.exposure_status,r.confirmed_exposed_records, f.gross_incident_loss,f.insurance_recovery, "
            "f.net_company_loss,f.category_json,f.metadata_json "
            "FROM cases c JOIN companies co ON co.company_id=c.company_id "
            "JOIN case_risk_assessments r ON r.case_id=c.case_id "
            "LEFT JOIN financial_engine_results f ON f.case_id=c.case_id "
            "WHERE c.case_id=? AND c.company_id=? AND c.finalized_at IS NOT NULL AND c.approved_for_company=1",
            (case_id, company_id),
        ).fetchone()
        if not row:
            raise ValueError("This case is not finalized and approved for organization sharing.")
        record = dict(row)
    finally:
        conn.close()

    currency = record.get("currency") or "USD"
    engine_result = get_saved_financial_result(case_id, company_id=company_id, viewer_user_id=viewer_user_id)
    if engine_result:
        categories = engine_result.get("categories", {}) or {}
        metadata = engine_result.get("metadata", {}) or {}
        record["gross_incident_loss"] = engine_result.get("gross_incident_loss")
        record["insurance_recovery"] = engine_result.get("insurance_recovery")
        record["net_company_loss"] = engine_result.get("net_company_loss")
    else:
        categories = {}
        metadata = {}
        record["gross_incident_loss"] = None
        record["insurance_recovery"] = None
        record["net_company_loss"] = None
    styles = _styles()
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=landscape(A4), rightMargin=14 * mm, leftMargin=14 * mm,
                            topMargin=14 * mm, bottomMargin=17 * mm, title=f"{case_id} - Approved Company Report",
                            author=APP_NAME, subject="Sanitized finalized incident report")
    story: list[Any] = [
        *_brand_pdf_header(styles),
        Paragraph("FINALIZED INCIDENT REPORT", styles["title"]),
        _paragraph(record.get("company_name"), styles["subtitle"]),
        _paragraph(f"Case: {case_id} · Finalized: {_report_timestamp(record.get('finalized_at'))}", styles["muted"]),
        Spacer(1, 4 * mm),
        _paragraph(record.get("title"), styles["case_title"]),
        _paragraph(f"Priority: {record.get('priority')} · Status: {record.get('status')}", styles["body"]),
        Paragraph("Approved Incident Summary", styles["section"]),
        _paragraph(record.get("approved_summary"), styles["body"]),
        Paragraph("NIST SP 800-30 Scenario Risk Assessment", styles["section"]),
    ]
    try:
        company_risk_details = json.loads(record.get("automated_details_json") or "{}")
    except (TypeError, ValueError, json.JSONDecodeError):
        company_risk_details = {}
    control_status = record.get("control_effectiveness_status") or "Unknown"
    control_display = "Unknown — not measured" if control_status.casefold() == "unknown" or record.get("control_effectiveness") is None else f"{float(record.get('control_effectiveness'))*100:.1f}%"
    company_risk_rows = [
        [_paragraph("Element", styles["table_header"]), _paragraph("Approved automated assessment", styles["table_header"])],
        [_paragraph("Threat source / event", styles["table_cell"]), _paragraph(f"{record.get('threat_source') or ''} · {record.get('threat_event') or ''}", styles["table_cell"])],
        [_paragraph("Likelihood", styles["table_cell"]), _paragraph(f"{record.get('likelihood') or 'Unknown'} · {record.get('likelihood_score') or '—'}/5", styles["table_cell"])],
        [_paragraph("Potential impact", styles["table_cell"]), _paragraph(f"{record.get('adverse_impact') or 'Unknown'} · {record.get('impact_score') or '—'}/5", styles["table_cell"])],
        [_paragraph("Inherent risk", styles["table_cell"]), _paragraph(f"{record.get('overall_risk') or 'Unknown'} · {record.get('risk_score') or '—'}/25", styles["table_cell"])],
        [_paragraph("Residual risk", styles["table_cell"]), _paragraph("Not calculated — control effectiveness is unknown" if record.get("residual_risk_score") is None else record.get("residual_risk_score"), styles["table_cell"])],
        [_paragraph("Control effectiveness", styles["table_cell"]), _paragraph(control_display, styles["table_cell"])],
        [_paragraph("Confidence", styles["table_cell"]), _paragraph(record.get("confidence_level") or "Unknown", styles["table_cell"])],
        [_paragraph("Exposure evidence", styles["table_cell"]), _paragraph(f"{record.get('exposure_status') or 'No Evidence'} · confirmed exposed records: {record.get('confirmed_exposed_records') or 0}", styles["table_cell"])],
        [_paragraph("Affected assets", styles["table_cell"]), _paragraph(", ".join(str(x) for x in company_risk_details.get("affected_assets", [])) or "Not identified", styles["table_cell"])],
        [_paragraph("Recommended corrective actions", styles["table_cell"]), _paragraph(record.get("recommended_actions"), styles["table_cell"])],
    ]
    story.append(_table(company_risk_rows, [70 * mm, 175 * mm]))
    if company_risk_details.get("risk_explanation"):
        story.append(_paragraph(company_risk_details.get("risk_explanation"), styles["small"]))
    behaviour_text = ", ".join(company_risk_details.get("attack_behaviours", []) or []) or "No specific behaviour group established"
    objective_text = ", ".join(company_risk_details.get("threat_objectives", []) or []) or "Not established"
    story.append(_paragraph(f"Observed attack behaviours: {behaviour_text}", styles["body"]))
    story.append(_paragraph(f"Potential threat objectives: {objective_text}", styles["body"]))
    story.append(_paragraph(
        "Likelihood reasoning: " + str(company_risk_details.get("likelihood_reason") or "Not available from current evidence."),
        styles["small"],
    ))
    vulnerability_indicators = company_risk_details.get("vulnerability_indicators") or []
    if vulnerability_indicators:
        story.append(Paragraph("Suspected Vulnerabilities and Predisposing Conditions", styles["subsection"]))
        indicator_rows = [[_paragraph("Indicator", styles["table_header"]), _paragraph("Evidence status", styles["table_header"])]]
        for indicator in vulnerability_indicators:
            indicator_rows.append([
                _paragraph(indicator.get("indicator"), styles["table_cell"]),
                _paragraph(f"{indicator.get('status', 'Unknown')} · {indicator.get('evidence_behaviour', 'not mapped')}", styles["table_cell"]),
            ])
        story.append(_table(indicator_rows, [155 * mm, 90 * mm]))
    if company_risk_details.get("predisposing_conditions"):
        for condition in company_risk_details.get("predisposing_conditions", []):
            story.append(_paragraph("• " + str(condition), styles["small"]))
    evidence_refs = company_risk_details.get("evidence_references") or []
    if evidence_refs:
        story.append(Paragraph("Supporting Alert Evidence and Timeline", styles["subsection"]))
        evidence_rows = [[_paragraph(label, styles["table_header"]) for label in ("Alert / timestamp", "Event", "Severity / classification", "Playbook")]]
        for item in evidence_refs:
            evidence_rows.append([
                _paragraph(f"{item.get('alert_id', 'Unknown')} · {_report_timestamp(item.get('timestamp'))}", styles["table_cell_small"]),
                _paragraph(item.get("event"), styles["table_cell_small"]),
                _paragraph(f"{item.get('severity', 'Unknown')} / {item.get('classification', 'Needs Review')}", styles["table_cell_small"]),
                _paragraph(item.get("playbook", "Not recorded"), styles["table_cell_small"]),
            ])
        story.append(_table(evidence_rows, [55 * mm, 72 * mm, 58 * mm, 60 * mm]))
    if company_risk_details.get("exposure_evidence"):
        story.append(_paragraph("Exposure evidence: " + "; ".join(company_risk_details.get("exposure_evidence", [])), styles["small"]))
    lifecycle = metadata.get("incident_lifecycle_context") or {}
    story.append(Paragraph("Automated Assessment Provenance", styles["section"]))
    provenance_rows = [
        [_paragraph("Element", styles["table_header"]), _paragraph("Saved automated value", styles["table_header"])],
        [_paragraph("NIST methodology", styles["table_cell"]), _paragraph(company_risk_details.get("methodology_version", "NIST SP 800-30 Rev. 1 project implementation"), styles["table_cell"])],
        [_paragraph("Automation status", styles["table_cell"]), _paragraph(company_risk_details.get("assessment_status", "Automatically generated"), styles["table_cell"])],
        [_paragraph("Assessment timestamp", styles["table_cell"]), _paragraph(_report_timestamp(company_risk_details.get("assessment_timestamp")), styles["table_cell"])],
        [_paragraph("Input fingerprint", styles["table_cell"]), _paragraph(company_risk_details.get("input_hash", "Not recorded"), styles["table_cell"])],
        [_paragraph("Case start / end", styles["table_cell"]), _paragraph(f"{_report_timestamp(lifecycle.get('start_timestamp'))} / {_report_timestamp(lifecycle.get('end_timestamp'))}", styles["table_cell"])],
        [_paragraph("Lifecycle duration", styles["table_cell"]), _paragraph(f"{lifecycle.get('elapsed_hours')} hours" if lifecycle.get("elapsed_hours") is not None else "Open or end timestamp unavailable", styles["table_cell"])],
        [_paragraph("Lifecycle interpretation", styles["table_cell"]), _paragraph(lifecycle.get("usage_note", "Case age is not treated as service downtime without outage telemetry."), styles["table_cell"])],
    ]
    story.append(_table(provenance_rows, [70 * mm, 175 * mm]))
    story.append(Paragraph("Financial Impact", styles["section"]))
    if record.get("net_company_loss") is None:
        story.append(_paragraph("The automated financial result is not currently available. The system will retry processing the incident when it next starts or when relevant incident data changes.", styles["body"]))
    else:
        financial_rows = [
            [_paragraph("Measure", styles["table_header"]), _paragraph("Calculated value", styles["table_header"])],
            [_paragraph("Gross incident loss", styles["table_cell"]), _paragraph(money(record.get("gross_incident_loss") or 0, currency), styles["table_cell"])],
            [_paragraph("Insurance recovery", styles["table_cell"]), _paragraph(money(record.get("insurance_recovery") or 0, currency), styles["table_cell"])],
            [_paragraph("Net company loss", styles["table_cell"]), _paragraph(money(record.get("net_company_loss") or 0, currency), styles["table_cell"])],
        ]
        story.append(_table(financial_rows, [125 * mm, 120 * mm]))
    if categories:
        category_rows = [[_paragraph("Loss category", styles["table_header"]), _paragraph("Estimated amount", styles["table_header"])]]
        for name, value in categories.items():
            category_rows.append([_paragraph(name, styles["table_cell"]), _paragraph(money(value, currency), styles["table_cell"])])
        story.append(Spacer(1, 3 * mm))
        story.append(_table(category_rows, [165 * mm, 80 * mm]))
        cost_chart = _financial_bar_chart(
            "Gross incident loss by cost category", list(categories.keys()), list(categories.values()), f"Amount ({currency})"
        )
        if cost_chart:
            story.append(Spacer(1, 2 * mm))
            story.append(cost_chart)
    story.append(_paragraph(
        "Insurance status: " + str(metadata.get("insurance_status") or "No verified insurance information; no recovery assumed"),
        styles["small"],
    ))
    if viewer_role == "Organization (Company User)":
        for note in metadata.get("formula_notes", []):
            story.append(_paragraph("• " + note, styles["small"]))
    else:
        story.append(_paragraph(
            "The SOC-facing report includes all five method results and financial summaries. Company rates, "
            "invoice records, private insurance terms and detailed calculation inputs remain restricted.",
            styles["small"],
        ))
    if engine_result:
        report_metadata = {**metadata, "computed_at": engine_result.get("computed_at")}
        _append_five_method_assessment(
            story, engine_result.get("assessment_results", {}), currency, styles, report_metadata
        )
        story.append(Paragraph("Financial Assumptions, Evidence and Uncertainty", styles["section"]))
        source_rows = [[_paragraph("Calculated item", styles["table_header"]), _paragraph("Source / status", styles["table_header"])]]
        for key, value in (metadata.get("data_sources") or {}).items():
            source_rows.append([_paragraph(str(key), styles["table_cell"]), _paragraph(str(value), styles["table_cell"])])
        if len(source_rows) > 1:
            story.append(_table(source_rows, [70 * mm, 175 * mm]))
        for assumption in metadata.get("assumptions", []) or []:
            story.append(_paragraph("• " + str(assumption), styles["small"]))
        if metadata.get("potential_exposure_scenario"):
            story.append(_paragraph(
                "Potential exposure scenario (excluded from gross loss unless confirmed): "
                + str(metadata.get("potential_exposure_scenario")), styles["small"]
            ))
    story.append(Spacer(1, 4 * mm))
    baseline_label = metadata.get("financial_baseline_label")
    if baseline_label:
        financial_provenance = f"Financial source: {baseline_label}. "
    else:
        financial_provenance = "Financial figures use the Organization dataset version submitted for this incident. "
    story.append(_paragraph(
        "This report contains only information approved for organization sharing. It excludes raw alerts, internal SOC notes, restricted technical evidence and case-editing history. "
        + financial_provenance
        + "System-generated financial values are estimates, not verified accounting records; confirmed policy recovery requires verified insurance terms.",
        styles["small"],
    ))
    doc.build(story, onFirstPage=_page_footer, onLaterPages=_page_footer)
    return buffer.getvalue()


def render_reports() -> None:
    """Render the Streamlit report page; imports stay local for testable PDF generation."""
    import streamlit as st
    from modules.ui import page_header, section_heading

    page_header("Incident Reports", "Generate print-ready PDF reports from saved incident records")
    company_id = st.session_state.get("active_company_id")
    if not company_id:
        st.warning("Select a target organization in the sidebar to view its reports.")
        return
    cases = get_cases(company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    if cases.empty:
        st.info("No incident cases are available to report on.")
        return

    section_heading("Generate Case Report", "The report is compiled from the selected case's current SQLite records")
    case_id = st.selectbox("Select incident case", cases["case_id"].astype(str).tolist(), key="report_case_id")
    case = get_case(case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    if not case:
        st.error("The selected incident case could not be found.")
        return

    alerts = get_case_alerts(case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    notes = get_case_notes(case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    engine_result = get_saved_financial_result(case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    summary_cols = st.columns(4)
    summary_cols[0].metric("Case status", case.get("status") or "—")
    summary_cols[1].metric("Linked alerts", len(alerts))
    summary_cols[2].metric("Investigation notes", len(notes))
    if engine_result:
        currency = engine_result.get("metadata", {}).get("currency") or "USD"
        summary_cols[3].metric("Calculated net company loss", money(engine_result.get("net_company_loss", 0), currency))
    else:
        summary_cols[3].metric("Company calculation", "Pending")

    st.markdown(f"**{case.get('title') or 'Untitled incident'}** · Owner: {case.get('owner') or '—'}")
    st.caption(f"Next review action: {case.get('next_review_action') or 'Not specified'}")
    try:
        pdf_bytes = build_case_pdf(case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
        if not pdf_bytes.startswith(b"%PDF"):
            raise RuntimeError("The generated file did not have a valid PDF signature.")
        st.download_button(
            "Generate and download PDF report",
            data=pdf_bytes,
            file_name=f"{case_id}_incident_report.pdf",
            mime="application/pdf",
            type="primary",
            use_container_width=True,
        )
    except Exception as exc:
        st.error(f"Could not generate the PDF report: {exc}")

    if case.get("finalized_at") and case.get("approved_for_company"):
        st.markdown("### Approved company-facing report")
        st.caption("This version excludes raw alerts, internal SOC notes and restricted technical evidence.")
        try:
            company_pdf = build_company_case_pdf(case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
            st.download_button(
                "Download sanitized company report", data=company_pdf,
                file_name=f"{case_id}_approved_company_report.pdf", mime="application/pdf",
                use_container_width=True,
            )
        except Exception as exc:
            st.error(f"Could not generate the approved company report: {exc}")
