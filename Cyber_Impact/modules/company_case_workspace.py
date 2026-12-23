"""SOC-only NIST assessment, case handoff and read-only financial result view.

Company financial datasets remain owned and edited only by Organization users.
SOC Analysts may record incident facts before handoff and may view calculation
outputs after the Organization has generated them.
"""
from __future__ import annotations

import pandas as pd
import streamlit as st

from modules.database import get_case_notes
from modules.tenancy import (
    get_case_risk_for_analyst,
    get_financial_workflow_for_analyst,
    approve_case_for_company,
    revoke_case_company_access,
)
from modules.financial_engine import get_saved_financial_result
from modules.ui import section_heading
from modules.utils import money


def render_company_case_workspace(case: dict) -> None:
    """Render generated assessment outputs; no NIST or financial calculation forms."""
    case_id = str(case["case_id"])
    user = st.session_state.get("authenticated_user") or {}
    user_id = user.get("user_id")
    actor = str(user.get("username") or "SOC Analyst")
    company_id = str(case.get("company_id") or st.session_state.get("active_company_id") or "")
    sent_to_company = bool(case.get("approved_for_company")) or case.get("status") == "Sent to Organization"
    if not company_id:
        st.warning("Assign this incident to an organization before viewing its automated assessment.")
        return

    risk = get_case_risk_for_analyst(case_id, company_id=company_id, viewer_user_id=user_id) or {}
    details = risk.get("automated_details") or {}
    if not details:
        st.info("The automated assessment is queued for local processing. No manual form or calculation action is required.")
        return

    st.markdown("### NIST SP 800-30 Rev. 1 — Automated Risk Assessment")
    st.caption(
        f"{details.get('assessment_timestamp', risk.get('updated_at') or 'timestamp unavailable')} · "
        f"Methodology {details.get('methodology_version', 'not recorded')}"
    )
    metric_cols = st.columns(4)
    metric_cols[0].metric("Inherent risk", details.get("inherent_risk", risk.get("overall_risk", "Unknown")))
    metric_cols[1].metric("Likelihood", f"{details.get('likelihood_score', '—')}/5")
    metric_cols[2].metric("Impact", f"{details.get('impact_score', '—')}/5")
    metric_cols[3].metric("Confidence", details.get("confidence_level", risk.get("confidence_level", "Unknown")))

    left, right = st.columns(2)
    with left:
        st.markdown("**Threat scenario**")
        st.write(details.get("threat_event") or risk.get("threat_event") or "Not established from current evidence.")
        st.markdown("**Threat source / actor category**")
        st.write(details.get("threat_source") or risk.get("threat_source") or "Unknown")
        st.markdown("**Potential threat objectives**")
        for objective in details.get("threat_objectives", []) or ["Unknown"]:
            st.write(f"• {objective}")
        st.markdown("**Observed attack behaviours**")
        st.write(", ".join(details.get("attack_behaviours", [])) or "No behaviour group identified")
    with right:
        st.markdown("**Inherent risk calculation**")
        st.write(details.get("risk_explanation") or "Risk calculation explanation unavailable.")
        st.markdown("**Residual risk**")
        st.write(details.get("residual_risk") or "Not calculated — verified control effectiveness is unknown.")
        st.markdown("**Control effectiveness**")
        st.write(details.get("control_effectiveness_status", "Unknown"))
        st.markdown("**Affected assets**")
        st.write(", ".join(details.get("affected_assets", [])) or "No asset identifiers extracted")

    st.markdown("**Potential impact across CIA and business operations**")
    dimensions = details.get("impact_dimensions", {}) or {}
    impact_frame = pd.DataFrame([
        {"Impact dimension": label, "Score (1–5)": dimensions.get(key, 1)}
        for key, label in (("confidentiality", "Confidentiality"), ("integrity", "Integrity"),
                           ("availability", "Availability"), ("business_and_asset", "Business / asset consequence"))
    ])
    st.dataframe(impact_frame, use_container_width=True, hide_index=True)
    st.caption(details.get("impact_summary", ""))

    with st.expander("Vulnerability indicators and predisposing conditions", expanded=False):
        for item in details.get("vulnerability_indicators", []) or []:
            st.write(f"**{item.get('status', 'Unknown')}** — {item.get('indicator', '')}")
        for item in details.get("predisposing_conditions", []) or []:
            st.write(f"• {item}")
    with st.expander("Evidence references and threat timeline", expanded=False):
        evidence = details.get("evidence_references", []) or []
        if evidence:
            st.dataframe(pd.DataFrame([{
                "Alert ID": item.get("alert_id"), "Timestamp": item.get("timestamp"),
                "Classification": item.get("classification"), "Severity": item.get("severity"),
                "Event": item.get("event"), "Playbook": item.get("playbook"),
                "Confidence": item.get("playbook_confidence"),
            } for item in evidence]), use_container_width=True, hide_index=True)
        else:
            st.info("No linked alert evidence is available.")
        st.markdown("**Assessment reasoning**")
        st.write(details.get("likelihood_reason", ""))
        st.write(details.get("risk_explanation", ""))
    with st.expander("Methodology and confidence details", expanded=False):
        st.json(details.get("confidence_basis", {}))
        st.write(details.get("attack_technique_note", ""))
    
    workflow = get_financial_workflow_for_analyst(case_id, company_id, user_id) if user_id else {"status": "Not Submitted"}
    financial_status = workflow.get("status", "Not Submitted")
    result = get_saved_financial_result(case_id, company_id=company_id, viewer_user_id=user_id)
    st.markdown("### Company Financial Impact")
    st.write(f"**Financial assessment status:** {financial_status}")
    if result:
        metadata = result.get("metadata", {}) or {}
        currency = metadata.get("currency", "USD")
        financial_cols = st.columns(3)
        financial_cols[0].metric("Estimated gross loss", money(result.get("gross_incident_loss", 0), currency))
        financial_cols[1].metric("Insurance recovery", money(result.get("insurance_recovery", 0), currency))
        financial_cols[2].metric("Estimated net loss", money(result.get("net_company_loss", 0), currency))
        st.caption(
            f"Calculation time: {result.get('computed_at') or 'not available'} · "
            f"Assessment version: {metadata.get('assessment_version') or 'not recorded'}"
        )
        methods = result.get("assessment_results", {}) or {}
        bia = methods.get("business_impact_analysis", {}) or {}
        fair = methods.get("fair_loss_magnitude", {}) or {}
        mam = methods.get("fair_mam_materiality", {}) or {}
        monte = methods.get("monte_carlo_simulation", {}) or {}
        with st.expander("1. Cost-Based Accounting", expanded=False):
            st.write({"Gross loss": money(result.get("gross_incident_loss", 0), currency),
                      "Insurance recovery": money(result.get("insurance_recovery", 0), currency),
                      "Net loss": money(result.get("net_company_loss", 0), currency)})
        with st.expander("2. Business Impact Analysis (BIA)", expanded=False):
            st.write({key: money(value, currency) for key, value in (bia.get("cumulative_loss") or {}).items()})
            st.write("Observed-duration loss: " + money(bia.get("actual_incident_duration_loss", 0), currency))
        with st.expander("3. FAIR Loss Magnitude", expanded=False):
            st.write(fair.get("total_loss_magnitude_range", {}))
        with st.expander("4. FAIR-MAM Materiality", expanded=False):
            st.write("Classification: " + str(mam.get("materiality_classification", "Unknown")))
            st.write("Weighted value: " + money(mam.get("weighted_materiality_value", 0), currency))
        with st.expander("5. Monte Carlo Simulation", expanded=False):
            st.write({"Mean": money(monte.get("mean_financial_loss", 0), currency),
                      "Standard deviation": money(monte.get("standard_deviation", 0), currency),
                      "P50": money(monte.get("P50"), currency),
                      "P90": money(monte.get("P90"), currency),
                      "P95": money(monte.get("P95"), currency),
                      "Iterations": monte.get("simulation_iteration_count")})
    else:
        if sent_to_company:
            st.info("The financial result is pending. The Organization must generate or upload its financial dataset and submit it for this incident.")
        else:
            st.info("Financial impact becomes available after the case is shared and the Organization submits its financial dataset.")

    notes = get_case_notes(case_id, company_id=company_id, viewer_user_id=user_id)
    has_summary = bool((risk.get("approved_summary") or "").strip())
    ready = has_summary
    if sent_to_company:
        st.success(f"Case shared with the organization on {case.get('finalized_at') or 'the recorded handoff date'}. Financial assessment status: {financial_status}.")
        if st.button("Revoke Organization Access", key=f"revoke_company_case_{case_id}"):
            try:
                revoke_case_company_access(case_id, actor, actor_user_id=user_id, company_id=company_id)
                st.success("Organization access revoked. The case returned to In Progress for controlled updates.")
                st.rerun()
            except Exception as exc:
                st.error(f"Could not revoke organization access: {exc}")
    else:
        if st.button("Send Automated Assessment to Company", type="primary", disabled=not ready, key=f"send_to_company_{case_id}"):
            try:
                approve_case_for_company(case_id, actor, actor_user_id=user_id, company_id=company_id)
                st.success("The approved incident case was shared. Financial impact is now awaiting the Organization dataset.")
                st.rerun()
            except Exception as exc:
                st.error(f"Could not send the case to the organization: {exc}")
