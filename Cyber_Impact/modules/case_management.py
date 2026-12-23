"""SOC incident case management UI."""
from __future__ import annotations

import streamlit as st

from config import CASE_PRIORITIES, CASE_STATUSES
from modules.database import (
    add_case_note,
    create_case,
    get_alerts,
    get_case,
    get_case_alerts,
    get_case_notes,
    get_case_timeline,
    get_cases,
    get_setting,
    set_case_status,
    update_case,
)
from modules.ui import page_header, section_heading
from modules.utils import display_timestamp
from modules.correlation import (
    auto_correlate_alerts, get_correlation_benchmark,
    get_case_correlation_audit, get_case_correlation_summary,
)
from modules.company_case_workspace import render_company_case_workspace


def _analyst_name(default: str = "SOC Analyst") -> str:
    value = st.session_state.get("triage_analyst") or default
    return str(value).strip() or "SOC Analyst"


def _case_table(case_df):
    section_heading("Case Register", f"{len(case_df):,} incident case(s)")
    visible = [
        "case_id", "title", "company_name", "owner", "priority", "status",
        "linked_alert_count", "created_at", "updated_at",
    ]
    st.dataframe(
        case_df[visible],
        use_container_width=True,
        hide_index=True,
        column_config={
            "case_id": st.column_config.TextColumn("Case ID", width="small"),
            "title": st.column_config.TextColumn("Incident", width="large"),
            "company_name": st.column_config.TextColumn("Organization", width="medium"),
            "owner": st.column_config.TextColumn("Owner"),
            "priority": st.column_config.TextColumn("Priority"),
            "status": st.column_config.TextColumn("Status"),
            "linked_alert_count": st.column_config.NumberColumn("Linked alerts", format="%d"),
            "created_at": st.column_config.TextColumn("Created"),
            "updated_at": st.column_config.TextColumn("Last updated"),
        },
    )


def _render_create_case(
    alert_ids: list[str], case_df, company_id: str, alert_display_names: dict[str, str] | None = None
) -> None:
    with st.expander("＋ Create a new incident case", expanded=case_df.empty):
        with st.form("create_case_form", clear_on_submit=True):
            title = st.text_input("Case title", placeholder="e.g. Suspected account compromise")
            description = st.text_area(
                "Case description",
                placeholder="Describe the incident, suspected scope and initial observations…",
                height=100,
            )
            columns = st.columns(3)
            with columns[0]:
                owner = st.text_input(
                    "Case owner",
                    value=get_setting("default_case_owner", "SOC Analyst") or "SOC Analyst",
                )
            with columns[1]:
                priority = st.selectbox("Priority", CASE_PRIORITIES, index=2)
            with columns[2]:
                status = st.selectbox("Initial status", CASE_STATUSES)
            next_review_action = st.text_area(
                "Next review action",
                placeholder="e.g. Validate endpoint isolation and review identity-provider logs by the next checkpoint…",
                height=70,
            )
            response_cols = st.columns(2)
            with response_cols[0]:
                containment_actions = st.text_area(
                    "Containment actions",
                    placeholder="Document actions taken to limit the incident's spread…",
                    height=85,
                )
            with response_cols[1]:
                remediation_actions = st.text_area(
                    "Remediation actions",
                    placeholder="Document restoration, removal and recovery actions…",
                    height=85,
                )
            selected_alerts = st.multiselect(
                "Associate alerts",
                options=alert_ids,
                format_func=lambda value: (alert_display_names or {}).get(value, value),
            )
            analyst = st.text_input("Created by / analyst", value=_analyst_name(owner if owner else "SOC Analyst"))
            submitted = st.form_submit_button(
                "Create incident case",
                type="primary",
                use_container_width=True,
            )
        if submitted:
            if not title.strip() or not owner.strip():
                st.error("Case title and case owner are required.")
            else:
                try:
                    new_id = create_case(
                        title=title,
                        description=description,
                        owner=owner,
                        status=status,
                        alert_ids=selected_alerts,
                        priority=priority,
                        analyst=analyst,
                        next_review_action=next_review_action,
                        containment_actions=containment_actions,
                        remediation_actions=remediation_actions,
                        company_id=company_id,
                        actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"),
                    )
                    st.success(f"Created {new_id}. Case details and alert links are saved in SQLite.")
                    st.rerun()
                except (ValueError, RuntimeError) as exc:
                    st.error(f"The case could not be created: {exc}")
                except Exception as exc:
                    st.error(f"Unexpected error while creating the case: {exc}")


def _render_case_overview(case: dict, linked_df, company_id: str) -> None:
    section_heading(f"{case['case_id']} · {case['title']}", f"{case['status']} · {case.get('priority', 'Medium')} priority")
    correlation_state = get_case_correlation_summary(case["case_id"], company_id)
    metric_columns = st.columns(5)
    metric_columns[0].metric("Case owner", case["owner"])
    metric_columns[1].metric("Priority", case.get("priority", "Medium"))
    metric_columns[2].metric("Linked alerts", len(linked_df))
    metric_columns[3].metric("Composite risk", f"{correlation_state['risk_score']:.1f}/100" if correlation_state else "Not calculated")
    metric_columns[4].metric("Created", display_timestamp(case.get("created_at")))
    if correlation_state:
        tactics = correlation_state.get("tactic_sequence", [])
        st.caption(
            f"Primary alert: {correlation_state.get('primary_alert_id') or 'Not set'} · "
            f"Deduplicated occurrences: {correlation_state.get('occurrence_count', 0)} · "
            f"MITRE tactics observed: {', '.join(tactics) if tactics else 'Not supplied'}"
        )
        if correlation_state.get("previous_case_id"):
            st.caption(f"Historical context linked from closed incident {correlation_state['previous_case_id']}.")
    st.write(case.get("description") or "No case description has been added.")
    st.markdown("**Next review action**")
    st.write(case.get("next_review_action") or "Not specified")
    action_cols = st.columns(2)
    with action_cols[0]:
        st.markdown("**Containment actions**")
        st.write(case.get("containment_actions") or "No containment actions recorded.")
    with action_cols[1]:
        st.markdown("**Remediation actions**")
        st.write(case.get("remediation_actions") or "No remediation actions recorded.")
    st.caption(f"Last updated: {display_timestamp(case.get('updated_at'))}")
    if case.get("approved_for_company"):
        st.success(f"Sent to the linked organization on {display_timestamp(case.get('finalized_at'))}. The case is now read-only in the SOC workflow.")
    else:
        st.info("Workflow: review the case → add investigation notes → complete the NIST assessment → Send to Company.")

def _render_linked_alerts(case_id: str, linked_df) -> None:
    section_heading("Linked Security Alerts", f"{len(linked_df)} associated alert(s)")
    if linked_df.empty:
        st.info("No alerts are currently linked to this case. Use Edit Case to associate alerts.")
        return
    columns = [
        "source_alert_id", "timestamp", "source", "event_type", "host", "username",
        "severity", "classification", "status", "source_ip", "description",
    ]
    available = [column for column in columns if column in linked_df.columns]
    st.dataframe(
        linked_df[available],
        use_container_width=True,
        hide_index=True,
        column_config={
            "source_alert_id": "Alert ID",
            "timestamp": "Detected (UTC)",
            "source": "Source",
            "event_type": "Event",
            "severity": "Severity",
            "classification": "Classification",
            "status": "Investigation status",
            "host": "Host",
            "username": "Username",
            "source_ip": "Source IP",
            "description": "Description",
        },
    )


def _render_edit_case(
    case: dict, alert_ids: list[str], linked_df, company_id: str,
    alert_display_names: dict[str, str] | None = None,
) -> None:
    if case.get("approved_for_company") or case.get("status") == "Sent to Organization":
        st.caption("Case editing is locked after it has been sent to the organization. Revoke organization access first to make controlled changes.")
        return
    current_linked = linked_df["alert_id"].astype(str).tolist() if not linked_df.empty else []
    current_priority = case.get("priority") or "Medium"
    if current_priority not in CASE_PRIORITIES:
        current_priority = "Medium"
    current_status = case.get("status") if case.get("status") in CASE_STATUSES else "Open"
    with st.expander("✎ Edit case details and alert associations"):
        with st.form(f"edit_case_form_{case['case_id']}"):
            edit_title = st.text_input("Case title", value=case["title"])
            edit_description = st.text_area("Case description", value=case.get("description") or "", height=100)
            columns = st.columns(3)
            with columns[0]:
                edit_owner = st.text_input("Case owner", value=case["owner"])
            with columns[1]:
                edit_priority = st.selectbox("Priority", CASE_PRIORITIES, index=CASE_PRIORITIES.index(current_priority))
            with columns[2]:
                edit_status = st.selectbox("Case status", CASE_STATUSES, index=CASE_STATUSES.index(current_status))
            edit_next_review_action = st.text_area(
                "Next review action",
                value=case.get("next_review_action") or "",
                height=70,
            )
            response_cols = st.columns(2)
            with response_cols[0]:
                edit_containment_actions = st.text_area(
                    "Containment actions",
                    value=case.get("containment_actions") or "",
                    height=85,
                )
            with response_cols[1]:
                edit_remediation_actions = st.text_area(
                    "Remediation actions",
                    value=case.get("remediation_actions") or "",
                    height=85,
                )
            edit_alerts = st.multiselect(
                "Linked alerts",
                options=alert_ids,
                default=[value for value in current_linked if value in alert_ids],
                format_func=lambda value: (alert_display_names or {}).get(value, value),
            )
            analyst = st.text_input("Updated by / analyst", value=_analyst_name(case["owner"]), key=f"edit_analyst_{case['case_id']}")
            save_case = st.form_submit_button("Save case changes", type="primary", use_container_width=True)
        if save_case:
            if not edit_title.strip() or not edit_owner.strip():
                st.error("Case title and case owner are required.")
            else:
                try:
                    update_case(
                        case_id=case["case_id"],
                        title=edit_title,
                        description=edit_description,
                        owner=edit_owner,
                        status=edit_status,
                        alert_ids=edit_alerts,
                        priority=edit_priority,
                        analyst=analyst,
                        next_review_action=edit_next_review_action,
                        containment_actions=edit_containment_actions,
                        remediation_actions=edit_remediation_actions,
                        company_id=company_id,
                        actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"),
                    )
                    st.success(f"Updated {case['case_id']}. Changes and link history are saved.")
                    st.rerun()
                except (ValueError, RuntimeError) as exc:
                    st.error(f"Could not update the case: {exc}")
                except Exception as exc:
                    st.error(f"Unexpected error while updating the case: {exc}")


def _render_correlation_explainability(case_id: str, company_id: str) -> None:
    audit_rows = get_case_correlation_audit(case_id, company_id)
    if not audit_rows:
        return
    with st.expander("Correlation Explainability & Audit Trail", expanded=False):
        st.dataframe(
            audit_rows,
            use_container_width=True,
            hide_index=True,
            column_config={
                "alert_id": "Alert ID",
                "matched_rule_id": "Matched rule",
                "matched_keys": "Matched keys",
                "match_timestamp": "Match timestamp (UTC)",
                "alert_role": "Alert role",
            },
        )


def _render_notes(case: dict, company_id: str) -> None:
    case_id = case["case_id"]
    read_only = bool(case.get("approved_for_company")) or case.get("status") == "Sent to Organization"
    section_heading("Investigation Notes", "Internal SOC notes with analyst identity and UTC timestamp")
    if not read_only:
        with st.form(f"add_case_note_form_{case_id}", clear_on_submit=True):
            note_author = st.text_input("Analyst", value=_analyst_name(case["owner"]))
            note_text = st.text_area(
                "Investigation note",
                placeholder="Record evidence reviewed, analysis, containment actions or next steps…",
                height=100,
            )
            submitted = st.form_submit_button("＋ Add investigation note", type="primary")
        if submitted:
            try:
                add_case_note(case_id, note_text, note_author, company_id=company_id, actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
                st.success("Investigation note saved to SQLite and added to the case timeline.")
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
    else:
        st.caption("This case has been sent to the organization. Internal notes are locked against further edits.")

    notes = get_case_notes(case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    if notes:
        for note in notes:
            with st.container(border=True):
                st.markdown(f"**{note['author']}** · {display_timestamp(note.get('created_at'))}")
                st.write(note["note"])
    else:
        st.caption("No investigation notes have been recorded for this case yet.")

def _render_timeline(case_id: str, company_id: str) -> None:
    timeline = get_case_timeline(case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    section_heading("Incident Timeline", f"{len(timeline)} chronological event(s)")
    if not timeline:
        st.info("No timeline activity is available for this case yet.")
        return

    for event in timeline:
        with st.container(border=True):
            time_col, event_col = st.columns([1.25, 4])
            with time_col:
                if event.get("timestamp_missing"):
                    st.warning("Timestamp unavailable")
                else:
                    st.caption(display_timestamp(event.get("created_at")))
                if event.get("alert_id"):
                    st.caption(event["alert_id"])
            with event_col:
                st.markdown(f"**{event['event_type']}**")
                st.write(event["description"])
                st.caption(f"Recorded by {event.get('actor') or 'System'} · Source: {event.get('source', 'case')}")


def render_case_management(page_title: str = "Incident Case Management") -> None:
    page_header(
        page_title,
        "Investigate alerts and manage distinct cases for the selected organization",
    )
    company_id = st.session_state.get("active_company_id")
    if not company_id:
        st.warning("Select a target organization in the SOC sidebar before opening or creating incident cases.")
        return
    correlate_col = st.columns([1])[0]
    with correlate_col:
        if st.button("Run automatic alert correlation", type="primary", use_container_width=True):
            try:
                result = auto_correlate_alerts(window_minutes=30, company_id=company_id, actor_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
                st.success(f"Correlation complete for this organization: {result['new_cases']} new case(s); {result['alerts_grouped']} alert(s) assigned; {result['single_alert_cases']} unrelated alert(s) kept in separate cases; {result['linked_to_open_cases']} linked to existing open cases.")
                st.rerun()
            except Exception as exc:
                st.error(f"Automatic correlation failed: {exc}")

    benchmark = get_correlation_benchmark(company_id)
    if benchmark.get("benchmark_alerts"):
        section_heading("Synthetic Correlation Benchmark", "Ground-truth labels are evaluated after grouping and are never used by the correlation rules")
        metric_cols = st.columns(4)
        def _percent(value):
            return f"{value * 100:.1f}%" if value is not None else "—"
        metric_cols[0].metric("Campaign fragmentation", _percent(benchmark.get("fragmentation_rate")))
        metric_cols[1].metric("Incident collision", _percent(benchmark.get("collision_rate")))
        metric_cols[2].metric("Noise reduction", _percent(benchmark.get("noise_reduction_ratio")))
        metric_cols[3].metric("Labeled alerts", f"{benchmark.get('benchmark_alerts', 0):,}")

    case_df = get_cases(company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    alert_df = get_alerts(company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    alert_ids = alert_df["alert_id"].astype(str).tolist() if not alert_df.empty else []
    alert_display_names = (
        {
            str(row.alert_id): str(row.source_alert_id or row.alert_id)
            for row in alert_df.itertuples()
        }
        if not alert_df.empty else {}
    )

    _render_create_case(alert_ids, case_df, company_id, alert_display_names)
    case_df = get_cases(company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    if case_df.empty:
        st.info("No incident cases exist yet. Create a case to begin an investigation.")
        return

    _case_table(case_df)
    case_ids = case_df["case_id"].astype(str).tolist()
    current_selection = st.session_state.get("active_case_id")
    if current_selection not in case_ids:
        st.session_state["active_case_id"] = case_ids[0]
    selected_case_id = st.selectbox("Open incident case", case_ids, key="active_case_id")
    case = get_case(selected_case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    if not case:
        st.error("The selected case could not be found. Refresh the application and try again.")
        return

    linked_df = get_case_alerts(selected_case_id, company_id=company_id, viewer_user_id=st.session_state.get("authenticated_user", {}).get("user_id"))
    st.markdown("---")
    _render_case_overview(case, linked_df, company_id)
    _render_linked_alerts(selected_case_id, linked_df)
    _render_correlation_explainability(selected_case_id, company_id)
    _render_notes(case, company_id)
    _render_edit_case(case, alert_ids, linked_df, company_id, alert_display_names)
    st.markdown("---")
    with st.expander("NIST Risk Assessment & Company Financial Engine", expanded=True):
        render_company_case_workspace(case)
    st.markdown("---")
    _render_timeline(selected_case_id, company_id)
