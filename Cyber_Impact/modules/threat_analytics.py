"""Incident and alert analytics calculated from the local SQLite dataset."""
from __future__ import annotations

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from modules.database import get_alerts, get_dashboard_snapshot
from modules.ui import page_header, section_heading


CHART_LAYOUT = {
    "template": "plotly_dark",
    "paper_bgcolor": "rgba(0,0,0,0)",
    "plot_bgcolor": "rgba(0,0,0,0)",
    "font": {"family": "Inter, Arial, sans-serif", "color": "#E8E7E1"},
    "margin": dict(l=18, r=18, t=40, b=18),
}


def _style_chart(fig, height: int = 300):
    layout = dict(CHART_LAYOUT)
    layout["template"] = "plotly_dark"
    layout["font"] = {"color": "#E8E7E1"}
    fig.update_layout(**layout, height=height)
    fig.update_xaxes(gridcolor="rgba(212,175,90,.12)", zerolinecolor="rgba(212,175,90,.16)")
    fig.update_yaxes(gridcolor="rgba(212,175,90,.12)", zerolinecolor="rgba(212,175,90,.16)")
    return fig


def _render_incident_analytics(snapshot: dict) -> None:
    kpis = snapshot["kpis"]
    section_heading("Incident Analytics", "Charts and trends calculated from saved incident cases")
    avg_hours = kpis.get("average_resolution_hours")
    kpi_cols = st.columns(4)
    kpi_cols[0].metric("Total incidents", f"{int(kpis['total_cases']):,}")
    kpi_cols[1].metric("Active incidents", f"{int(kpis['active_incidents']):,}")
    kpi_cols[2].metric("Awaiting company impact calculation", f"{int(kpis['incidents_awaiting_financial']):,}")
    kpi_cols[3].metric("Average resolution time", f"{avg_hours:.1f} hours" if avg_hours is not None else "—")

    if int(kpis["total_cases"]) == 0:
        st.info("Create an incident case to populate incident analytics.")
        return

    left, right = st.columns(2)
    with left:
        section_heading("Incidents by Severity", "Incident priority assigned by the analyst")
        frame = pd.DataFrame(snapshot["incident_severity"], columns=["label", "value"])
        if frame.empty:
            st.info("No incident priority data is available.")
        else:
            order = ["Critical", "High", "Medium", "Low", "Normal"]
            frame["label"] = pd.Categorical(frame["label"], categories=order, ordered=True)
            frame = frame.sort_values("label")
            fig = px.bar(frame, x="label", y="value", color="label", text="value",
                         color_discrete_map={"Critical": "#E36B6B", "High": "#E49A5B", "Medium": "#D4AF5A", "Low": "#81B992", "Normal": "#9399A3"})
            fig.update_layout(xaxis_title="Priority", yaxis_title="Incidents", showlegend=False)
            st.plotly_chart(_style_chart(fig), use_container_width=True, config={"displayModeBar": False})
    with right:
        section_heading("Incidents by Status", "Current case-management workflow")
        frame = pd.DataFrame(snapshot["case_status"], columns=["label", "value"])
        if frame.empty:
            st.info("No incident status data is available.")
        else:
            fig = px.pie(frame, names="label", values="value", hole=.5)
            st.plotly_chart(_style_chart(fig), use_container_width=True, config={"displayModeBar": False})

    left, right = st.columns(2)
    with left:
        section_heading("Incidents Over Time", "Based on incident creation dates")
        frame = pd.DataFrame(snapshot["incident_activity"], columns=["day", "value"])
        if frame.empty:
            st.info("No incident creation dates are available.")
        else:
            fig = px.line(frame, x="day", y="value", markers=True)
            fig.update_traces(line={"color": "#D4AF5A", "width": 3})
            fig.update_layout(xaxis_title="Date", yaxis_title="Incidents created")
            st.plotly_chart(_style_chart(fig), use_container_width=True, config={"displayModeBar": False})
    with right:
        section_heading("Net Company Loss by Incident", "Company-based engine outputs; estimated, not verified accounting losses")
        frame = pd.DataFrame(snapshot["financial_by_case"], columns=["case_id", "title", "total_impact"])
        if frame.empty:
            st.info("No financial assessments have been saved yet.")
        else:
            frame["display_label"] = frame.apply(lambda row: f"{row['case_id']} · {row['title']}", axis=1)
            fig = px.bar(frame, x="total_impact", y="display_label", orientation="h", text="total_impact")
            fig.update_traces(marker_color="#D4AF5A", texttemplate="%{x:,.2f}", textposition="outside", cliponaxis=False)
            fig.update_layout(xaxis_title="Estimated impact (configured currency)", yaxis_title=None)
            st.plotly_chart(_style_chart(fig, height=max(260, min(430, 70 + len(frame) * 34))), use_container_width=True, config={"displayModeBar": False})

    left, right = st.columns(2)
    with left:
        section_heading("Incidents by Attack Category", "Derived from categories on linked alerts")
        frame = pd.DataFrame(snapshot["incident_categories"], columns=["label", "value"])
        if frame.empty:
            st.info("No linked alert categories are available for incidents.")
        else:
            fig = px.bar(frame.sort_values("value"), x="value", y="label", orientation="h", text="value")
            fig.update_traces(marker_color="#D4AF5A")
            fig.update_layout(xaxis_title="Incidents", yaxis_title=None)
            st.plotly_chart(_style_chart(fig, height=max(260, min(430, 70 + len(frame) * 34))), use_container_width=True, config={"displayModeBar": False})
    with right:
        section_heading("Incidents by Affected System", "Distinct incidents per linked host")
        frame = pd.DataFrame(snapshot["incident_systems"], columns=["label", "value"])
        if frame.empty:
            st.info("No linked affected systems are available for incidents.")
        else:
            fig = px.bar(frame.sort_values("value"), x="value", y="label", orientation="h", text="value")
            fig.update_traces(marker_color="#C5A354")
            fig.update_layout(xaxis_title="Incidents", yaxis_title=None)
            st.plotly_chart(_style_chart(fig, height=max(260, min(430, 70 + len(frame) * 34))), use_container_width=True, config={"displayModeBar": False})



def _render_alert_analytics(alerts: pd.DataFrame) -> None:
    section_heading("Alert Analytics", "Supporting alert-level views")
    if alerts.empty:
        st.info("No alert records are available yet.")
        return

    total = len(alerts)
    confirmed = int((alerts["classification"] == "True Positive").sum())
    needs_review = int((alerts["classification"] == "Needs Review").sum())
    false_positive = int((alerts["classification"] == "False Positive").sum())
    adjudicated = confirmed + false_positive
    false_positive_rate = false_positive / adjudicated if adjudicated else None
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Alerts analyzed", total)
    c2.metric("True positives", confirmed)
    c3.metric("False positives", false_positive)
    c4.metric("False-positive rate", f"{false_positive_rate * 100:.1f}%" if false_positive_rate is not None else "—")
    c5.metric("Awaiting review", needs_review)

    left, right = st.columns(2)
    with left:
        section_heading("Alert Severity Distribution", "Stored alert severity")
        severity = alerts["severity"].value_counts().reindex(["Critical", "High", "Medium", "Low", "Normal"], fill_value=0).reset_index()
        severity.columns = ["Severity", "Alerts"]
        fig = px.bar(severity, x="Severity", y="Alerts", color="Severity",
                     color_discrete_map={"Critical": "#E36B6B", "High": "#E49A5B", "Medium": "#D4AF5A", "Low": "#81B992", "Normal": "#9399A3"}, text="Alerts")
        fig.update_layout(**CHART_LAYOUT, showlegend=False, height=300, yaxis_title="Alert count", xaxis_title=None)
        st.plotly_chart(fig, use_container_width=True)
    with right:
        section_heading("Alert Classification Mix", "Analyst triage decisions")
        classifications = alerts["classification"].value_counts().reindex(["True Positive", "False Positive", "Needs Review"], fill_value=0).reset_index()
        classifications.columns = ["Classification", "Alerts"]
        fig = px.pie(classifications, names="Classification", values="Alerts", hole=.55,
                     color="Classification", color_discrete_map={"True Positive": "#E36B6B", "False Positive": "#81B992", "Needs Review": "#D4AF5A"})
        st.plotly_chart(_style_chart(fig), use_container_width=True)

    section_heading("Alert Categories", "Most frequently detected categories")
    category = alerts["category"].fillna("General").value_counts().head(10).sort_values().reset_index()
    category.columns = ["Category", "Alerts"]
    fig = px.bar(category, x="Alerts", y="Category", orientation="h", text="Alerts")
    fig.update_traces(marker_color="#D4AF5A")
    fig.update_layout(**CHART_LAYOUT, height=330, xaxis_title="Alert count", yaxis_title=None)
    st.plotly_chart(fig, use_container_width=True)


def render_threat_analytics() -> None:
    page_header("Threat & Incident Analytics", "Explore incident trends, financial impact and supporting alert patterns")
    snapshot = get_dashboard_snapshot(company_id=st.session_state.get("active_company_id"), viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    _render_incident_analytics(snapshot)
    st.markdown("---")
    _render_alert_analytics(get_alerts(company_id=st.session_state.get("active_company_id"), viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id")))
