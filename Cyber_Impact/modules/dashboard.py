"""Reference-style SOC dashboard backed by live SQLite queries."""
from __future__ import annotations

from datetime import datetime
from html import escape

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from modules.database import get_dashboard_snapshot, get_setting
from modules.review_sla import get_needs_review_sla_summary
from modules.ui import page_header

COLORS = {
    "cyan": "#D4AF5A",
    "pink": "#E36B6B",
    "lime": "#81B992",
    "purple": "#D9C58D",
    "blue": "#91A0B2",
    "green": "#81B992",
    "red": "#E36B6B",
    "muted": "#9399A3",
    "track": "#34302A",
    "grid": "rgba(212,175,90,.12)",
}

PLOT_LAYOUT = {
    "paper_bgcolor": "rgba(0,0,0,0)",
    "plot_bgcolor": "rgba(0,0,0,0)",
    "font": {"family": "Inter, Arial, sans-serif", "color": "#D6D7D2", "size": 10},
    "margin": {"l": 25, "r": 18, "t": 8, "b": 26},
    "hoverlabel": {"bgcolor": "#1B2029", "bordercolor": "#4A4230", "font": {"color": "#F5F5F2"}},
}


def _currency(value: float, currency: str) -> str:
    symbols = {"USD": "$", "EGP": "E£", "EUR": "€", "GBP": "£"}
    symbol = symbols.get(currency, f"{currency} ")
    return f"{symbol}{value:,.2f}"


def _pct(numerator: int | float, denominator: int | float) -> float:
    return max(0.0, min(100.0, (float(numerator) / float(denominator) * 100.0))) if denominator else 0.0


def _kpi_card(label: str, value: str, helper: str, accent: str, progress: float, ring_hint: str) -> None:
    color = COLORS[accent]
    progress = max(0.0, min(100.0, float(progress)))
    st.markdown(
        f"""
        <div class="reference-kpi accent-{accent}">
          <div class="reference-kpi-ring" style="--ring-color:{color};--ring-progress:{progress:.1f}%">
            <div class="reference-kpi-ring-core"></div>
          </div>
          <div class="reference-kpi-copy">
            <div class="reference-kpi-label">{escape(label)}</div>
            <div class="reference-kpi-value">{escape(value)}</div>
            <div class="reference-kpi-helper">{escape(helper)}</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def _panel_heading(title: str, hint: str | None = None) -> None:
    st.markdown(f"<div class='reference-panel-heading'><strong>{escape(title)}</strong></div>", unsafe_allow_html=True)


def _chart_frame(fig: go.Figure, height: int = 220) -> go.Figure:
    plot_layout = dict(PLOT_LAYOUT)
    plot_layout["font"] = {**PLOT_LAYOUT["font"], "color": "#D6D7D2"}
    plot_layout["hoverlabel"] = {
        **PLOT_LAYOUT["hoverlabel"],
        "bgcolor": "#1B2029",
        "bordercolor": "#4A4230",
        "font": {"color": "#F5F5F2"},
    }
    fig.update_layout(**plot_layout, height=height, showlegend=False, autosize=True)
    fig.update_xaxes(showgrid=True, gridcolor=COLORS["grid"], zeroline=False, showline=False, tickfont={"size": 9})
    fig.update_yaxes(showgrid=True, gridcolor=COLORS["grid"], zeroline=False, showline=False, tickfont={"size": 9})
    return fig


def _render_hourly_volume(rows: list[dict]) -> None:
    _panel_heading("Alert Volumes", "Event timestamps · hour of day")
    if not rows:
        st.markdown("<div class='reference-empty'>No timestamped alerts are available yet.</div>", unsafe_allow_html=True)
        return
    by_hour = {int(row["hour"]): row for row in rows if row.get("hour") is not None}
    hours = list(range(24))
    all_values = [int(by_hour.get(hour, {}).get("total", 0) or 0) for hour in hours]
    critical_values = [int(by_hour.get(hour, {}).get("critical", 0) or 0) for hour in hours]
    labels = [f"{hour:02d}:00" for hour in hours]

    fig = go.Figure()
    fig.add_trace(go.Scatter(
        x=labels, y=all_values, mode="lines", name="All alerts",
        line={"color": COLORS["cyan"], "width": 2.8, "shape": "spline"},
        fill="tozeroy", fillcolor="rgba(212,175,90,.10)",
        hovertemplate="%{x}<br><b>%{y}</b> alerts<extra>All alerts</extra>",
    ))
    fig.add_trace(go.Scatter(
        x=labels, y=critical_values, mode="lines", name="Critical",
        line={"color": COLORS["pink"], "width": 2.5, "shape": "spline"},
        hovertemplate="%{x}<br><b>%{y}</b> critical<extra>Critical</extra>",
    ))
    fig.update_layout(hovermode="x unified", height=220)
    fig.update_xaxes(
        tickmode="array", tickvals=["00:00", "06:00", "12:00", "18:00", "23:00"],
        ticktext=["00:00", "06:00", "12:00", "18:00", "24:00"], showgrid=True,
    )
    fig.update_yaxes(rangemode="tozero", dtick=1 if max(all_values or [0]) <= 8 else None)
    st.plotly_chart(_chart_frame(fig, 220), use_container_width=True, config={"displayModeBar": False, "displaylogo": False})
    st.markdown(
        f"<div class='reference-chart-legend'><span><i style='background:{COLORS['cyan']}'></i>All alerts</span>"
        f"<span><i style='background:{COLORS['pink']}'></i>Critical alerts</span></div>",
        unsafe_allow_html=True,
    )


def _render_disposition(kpis: dict) -> None:
    _panel_heading("Automated Alert Classification", "Live playbook outcomes")
    total = int(kpis.get("total_alerts", 0))
    if total == 0:
        st.markdown("<div class='reference-empty'>Classification statistics will appear after alerts are imported.</div>", unsafe_allow_html=True)
        return
    measures = [
        ("True Positive", _pct(kpis.get("true_positive", 0), total), COLORS["red"]),
        ("False Positive", _pct(kpis.get("false_positive", 0), total), COLORS["lime"]),
        ("Needs Review", _pct(kpis.get("awaiting_review", 0), total), COLORS["purple"]),
    ]
    for label, value, color in measures:
        st.markdown(
            f"<div class='reference-progress-row'>"
            f"<div class='reference-progress-head'><span>{label}</span><b>{value:.0f}%</b></div>"
            f"<div class='reference-progress-track'><div class='reference-progress-fill' style='width:{value:.2f}%;background:{color}'></div></div>"
            f"</div>",
            unsafe_allow_html=True,
        )


def _render_recent_activity(rows: list[dict]) -> None:
    _panel_heading("Recent Activities", "Latest analyst and system actions")
    if not rows:
        st.markdown("<div class='reference-empty reference-empty-short'>No analyst activity has been recorded yet.</div>", unsafe_allow_html=True)
        return
    for index, entry in enumerate(rows[:4]):
        event = escape(str(entry.get("event") or "Activity"))
        details = escape(str(entry.get("details") or ""))
        actor = escape(str(entry.get("actor") or "SOC Analyst"))
        created = escape(str(entry.get("created_at") or "Timestamp unavailable"))
        lowered = event.lower()
        dot = COLORS["pink"] if any(word in lowered for word in ("escalat", "critical", "clos")) else (COLORS["lime"] if "import" in lowered else COLORS["cyan"])
        st.markdown(
            f"<div class='reference-activity-row'>"
            f"<span class='reference-activity-dot' style='--activity-color:{dot}'></span>"
            f"<div class='reference-activity-main'><div class='reference-activity-title'>{created[:19]} · {event}</div>"
            f"<div class='reference-activity-details'>{details}</div>"
            f"<div class='reference-activity-meta'>{actor}</div></div></div>",
            unsafe_allow_html=True,
        )


def _render_domain_health(rows: list[dict], total: int) -> None:
    _panel_heading("System Activity / Health", "Alert share by technology domain")
    counts = {str(row.get("label")): int(row.get("value") or 0) for row in rows}
    domains = [
        ("Network", COLORS["red"]),
        ("Endpoint", COLORS["green"]),
        ("Cloud", COLORS["blue"]),
        ("Identity", COLORS["purple"]),
    ]
    cols = st.columns(4, gap="small")
    for col, (label, color) in zip(cols, domains):
        count = counts.get(label, 0)
        share = _pct(count, total)
        with col:
            st.markdown(
                f"<div class='reference-domain-item'>"
                f"<div class='reference-domain-ring' style='--domain-color:{color};--domain-progress:{share:.1f}%'>"
                f"<div class='reference-domain-core'><span>{share:.0f}%</span></div></div>"
                f"<div class='reference-domain-label'>{label}</div>"
                f"<div class='reference-domain-count'>{count:,} alerts</div></div>",
                unsafe_allow_html=True,
            )
    if total == 0:
        st.caption("No alerts are currently stored in SQLite.")


@st.fragment(run_every=15)
def render_dashboard() -> None:
    """Render the SOC dashboard refreshed from SQLite every 15 seconds."""
    page_header("Dashboard", "Overview of alert triage, active incidents and estimated financial exposure")
    snapshot = get_dashboard_snapshot(company_id=st.session_state.get("active_company_id"), viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    kpis = snapshot["kpis"]
    currency = get_setting("currency", "USD") or "USD"

    total = int(kpis["total_alerts"])
    critical = int(kpis["critical"])
    active_incidents = int(kpis["active_incidents"])
    last_24h = int(kpis["last_24h"])

    cards = st.columns(3, gap="medium")
    with cards[0]:
        _kpi_card("Total Alerts", f"{total:,}", f"{last_24h:,} detected in the last 24 hours", "cyan", _pct(last_24h, total), "Share of saved alerts detected in the last 24 hours")
    with cards[1]:
        _kpi_card("Critical Alerts", f"{critical:,}", f"{_pct(critical, total):.0f}% of all stored alerts", "pink", _pct(critical, total), "Critical alerts as a share of all saved alerts")
    with cards[2]:
        _kpi_card("Active Incidents", f"{active_incidents:,}", f"{int(kpis['total_cases']):,} total incident case(s)", "lime", _pct(active_incidents, int(kpis["total_cases"])), "Open, in-progress or on-hold incident cases")

    st.markdown("<div class='reference-dashboard-gap reference-dashboard-gap-small'></div>", unsafe_allow_html=True)
    _panel_heading("Operational Queues", "Work requiring investigation or business-impact review")
    queue_cols = st.columns(4, gap="small")
    queue_cols[0].metric("Alerts awaiting investigation", f"{int(kpis['awaiting_investigation']):,}")
    queue_cols[1].metric("Company cases awaiting impact calculation", f"{int(kpis['incidents_awaiting_financial']):,}")
    queue_cols[2].metric("Calculated company impact cases", f"{int(kpis['financial_assessments']):,}")
    average_resolution = kpis.get("average_resolution_hours")
    queue_cols[3].metric(
        "Average resolution time",
        f"{average_resolution:.1f} h" if average_resolution is not None else "—",
    )

    sla = get_needs_review_sla_summary(
        st.session_state.get("active_company_id"),
        st.session_state.get("authenticated_user", {}).get("user_id"),
    )
    _panel_heading("Needs Review SLA", "Live severity-based review deadlines")
    sla_cols = st.columns(5, gap="small")
    sla_cols[0].metric("Awaiting review", f"{sla['awaiting_review']:,}")
    sla_cols[1].metric("Within SLA", f"{sla['within_sla']:,}")
    sla_cols[2].metric("Approaching deadline", f"{sla['at_risk']:,}")
    sla_cols[3].metric("SLA breached", f"{sla['breached']:,}")
    sla_cols[4].metric("No SLA cycle", f"{sla['no_cycle']:,}")

    st.markdown("<div class='reference-dashboard-gap reference-dashboard-gap-small'></div>", unsafe_allow_html=True)
    _panel_heading("Correlation & Quality Measures", "Auditable alert grouping and analyst classification results")
    performance_cols = st.columns(3, gap="small")
    performance_cols[0].metric("Alerts auto-correlated", f"{int(kpis['alerts_grouped_by_correlation']):,}")
    performance_cols[1].metric("Cases auto-created", f"{int(kpis['cases_auto_created_by_correlation']):,}")
    fp_rate = kpis.get("false_positive_rate")
    performance_cols[2].metric("False-positive rate", f"{fp_rate * 100:.1f}%" if fp_rate is not None else "—")

    st.markdown("<div class='reference-dashboard-gap'></div>", unsafe_allow_html=True)
    charts_left, charts_right = st.columns([1.03, 1.0], gap="medium")
    with charts_left:
        with st.container(border=True):
            _render_hourly_volume(snapshot["hourly_activity"])
    with charts_right:
        with st.container(border=True):
            _render_disposition(kpis)

    st.markdown("<div class='reference-dashboard-gap reference-dashboard-gap-small'></div>", unsafe_allow_html=True)
    activity_col, health_col = st.columns([1.03, 1.0], gap="medium")
    with activity_col:
        with st.container(border=True):
            _render_recent_activity(snapshot["recent_activity"])
    with health_col:
        with st.container(border=True):
            _render_domain_health(snapshot["domain_activity"], total)

    updated = datetime.now().astimezone().strftime("%d %b %Y · %H:%M:%S")
    st.markdown(
        f"<div class='reference-dashboard-footer'>SQLite live data · Refreshes every 15 seconds · Updated {escape(updated)} · Estimated net company loss: {escape(_currency(float(kpis['financial_impact']), currency))}</div>",
        unsafe_allow_html=True,
    )
