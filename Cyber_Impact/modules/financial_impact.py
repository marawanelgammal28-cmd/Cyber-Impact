"""Read-only SOC view of approved per-incident financial assessment outputs."""
from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from modules.database import get_cases
from modules.financial_engine import get_saved_financial_result
from modules.tenancy import get_financial_workflow_for_analyst
from modules.ui import page_header, section_heading
from modules.utils import money


def render_financial_impact() -> None:
    page_header(
        "Financial Impact",
    )
    company_id = st.session_state.get("active_company_id")
    if not company_id:
        st.warning("Select a target organization in the sidebar before viewing its calculated results.")
        return

    viewer_user_id = st.session_state.get("authenticated_user", {}).get("user_id")
    cases = get_cases(company_id=company_id, viewer_user_id=viewer_user_id)
    if cases.empty:
        st.info("No incident cases exist for this organization yet.")
        return

    results = []
    workflow_rows = []
    for case in cases.to_dict(orient="records"):
        workflow = get_financial_workflow_for_analyst(str(case["case_id"]), company_id, viewer_user_id)
        workflow_rows.append({
            "Case ID": case["case_id"], "Incident": case.get("title") or "Incident",
            "Financial status": workflow.get("status", "Not Submitted"),
            "Completed": workflow.get("calculation_completed_at") or "—",
        })
        saved = get_saved_financial_result(
            str(case["case_id"]), company_id=company_id, viewer_user_id=viewer_user_id
        )
        if saved:
            results.append((case, saved))

    st.dataframe(pd.DataFrame(workflow_rows), use_container_width=True, hide_index=True)
    if not results:
        st.info("No financial results are available yet. Each incident remains pending until its Organization submits a valid financial dataset.")
        return

    labels = {
        str(case["case_id"]): f"{case['case_id']} · {case.get('title') or 'Incident'}"
        for case, _ in results
    }
    selected_id = st.selectbox(
        "Calculated incident", list(labels), format_func=lambda x: labels[x], key="soc_financial_result_case"
    )
    case, result = next(pair for pair in results if str(pair[0]["case_id"]) == selected_id)
    metadata = result.get("metadata", {}) or {}
    methods = result.get("assessment_results", {}) or {}
    currency = str(metadata.get("currency") or "USD")

    section_heading("Calculated Incident Result", str(case.get("title") or selected_id))
    kpi_cols = st.columns(3)
    kpi_cols[0].metric("Gross incident loss", money(result.get("gross_incident_loss", 0), currency))
    kpi_cols[1].metric("Insurance recovery", money(result.get("insurance_recovery", 0), currency))
    kpi_cols[2].metric("Net company loss", money(result.get("net_company_loss", 0), currency))

    st.caption(
        f"Calculation timestamp: {result.get('computed_at') or 'not available'} · "
        f"Assessment version: {metadata.get('assessment_version') or 'not recorded'}"
    )

    # Method 1: headline outputs only; no company-owned component rates or invoices.
    cost = methods.get("cost_based_accounting", {}) or {}
    with st.expander("1. Cost-Based Accounting", expanded=True):
        c1, c2, c3 = st.columns(3)
        c1.metric("Gross incident loss", money(cost.get("gross_incident_loss", result.get("gross_incident_loss", 0)), currency))
        c2.metric("Insurance recovery", money(result.get("insurance_recovery", 0), currency))
        c3.metric("Net company loss", money(result.get("net_company_loss", 0), currency))

    # Method 2: BIA outcomes are safe to share; asset rates and policy assumptions are not.
    bia = methods.get("business_impact_analysis", {}) or {}
    with st.expander("2. Time-Phased Business Impact Analysis (BIA)", expanded=True):
        horizons = bia.get("cumulative_loss", {}) or {}
        if horizons:
            frame = pd.DataFrame([{"Horizon": label, "Cumulative loss": value} for label, value in horizons.items()])
            impact_chart = px.line(
                frame, x="Horizon", y="Cumulative loss", markers=True,
                title="Cumulative time-phased business impact", template="plotly_dark",
            )
            impact_chart.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)")
            impact_chart.update_traces(line={"color": "#D4AF5A", "width": 3}, marker={"color": "#D4AF5A", "size": 8})
            impact_chart.update_xaxes(gridcolor="rgba(212,175,90,.12)")
            impact_chart.update_yaxes(gridcolor="rgba(212,175,90,.12)")
            st.plotly_chart(impact_chart, use_container_width=True)
            st.dataframe(
                pd.DataFrame([{"Horizon": label, "Cumulative loss": money(value, currency)} for label, value in horizons.items()]),
                use_container_width=True, hide_index=True,
            )
        b1, b2 = st.columns(2)
        b1.metric("Observed-duration BIA loss", money(bia.get("actual_incident_duration_loss", 0), currency))
        b2.metric("Observed disruption hours", f"{float(bia.get('actual_incident_duration_hours', 0) or 0):,.2f}")
        st.write("**Recovery-objective breaches:**", bia.get("recovery_objective_breaches", []))

    # Method 3: loss ranges, without revealing the Organization's range inputs.
    fair = methods.get("fair_loss_magnitude", {}) or {}
    with st.expander("3. FAIR Loss Magnitude", expanded=True):
        range_rows = []
        for label, key in (("Primary loss", "primary_loss_range"), ("Secondary loss", "secondary_loss_range"), ("Total loss magnitude", "total_loss_magnitude_range")):
            values = fair.get(key, {}) or {}
            range_rows.append({
                "Loss range": label,
                "Minimum": money(values.get("minimum", 0), currency),
                "Most likely": money(values.get("most_likely", 0), currency),
                "Maximum": money(values.get("maximum", 0), currency),
            })
        if range_rows:
            st.dataframe(pd.DataFrame(range_rows), use_container_width=True, hide_index=True)

    # Method 4: the classification and calculated value are visible; policy thresholds remain private.
    mam = methods.get("fair_mam_materiality", {}) or {}
    with st.expander("4. FAIR-MAM Materiality Assessment", expanded=True):
        m1, m2, m3 = st.columns(3)
        m1.metric("Materiality classification", mam.get("materiality_classification", "Not available"))
        m2.metric("Weighted materiality value", money(mam.get("weighted_materiality_value", 0), currency))
        m3.metric("Aggregated materiality value", money(mam.get("aggregated_materiality_value", 0), currency))
        st.caption(
            f"Related-incident aggregation: {money(mam.get('related_incident_aggregated_loss', 0), currency)} · "
            f"Window: {int(mam.get('aggregation_window_hours', 0) or 0)} hours"
        )

    # Method 5: show distribution outcomes and a histogram, not the seed or assumptions.
    monte = methods.get("monte_carlo_simulation", {}) or {}
    with st.expander("5. Monte Carlo Simulation", expanded=True):
        mc1, mc2, mc3 = st.columns(3)
        mc1.metric("Mean financial loss", money(monte.get("mean_financial_loss", 0), currency))
        mc2.metric("Standard deviation", money(monte.get("standard_deviation", 0), currency))
        mc3.metric("Simulation iterations", f"{int(monte.get('simulation_iteration_count', 0) or 0):,}")
        percentile_rows = [
            {"Percentile": key, "Estimated loss": money((monte.get("percentiles") or {}).get(key, monte.get(key, 0)), currency)}
            for key in ("P50", "P90", "P95")
        ]
        st.dataframe(pd.DataFrame(percentile_rows), use_container_width=True, hide_index=True)
        probability_cols = st.columns(2)
        probability_cols[0].metric("Deductible exceedance probability", f"{float(monte.get('deductible_exceedance_probability', 0) or 0) * 100:.2f}%")
        materiality_probability = monte.get("materiality_exceedance_probability")
        probability_cols[1].metric(
            "Materiality exceedance probability",
            f"{float(materiality_probability) * 100:.2f}%" if materiality_probability is not None else "Threshold not configured",
        )
        distribution = monte.get("loss_distribution", {}) or {}
        edges, counts = distribution.get("bin_edges", []), distribution.get("counts", [])
        if len(edges) == len(counts) + 1 and counts:
            hist = pd.DataFrame({
                "Loss range": [f"{money(edges[i], currency)} – {money(edges[i + 1], currency)}" for i in range(len(counts))],
                "Simulation count": counts,
            })
            st.bar_chart(hist.set_index("Loss range"), y="Simulation count")

    st.info(
        "The SOC Analyst can view all five completed method outputs and the final incident totals. "
        "The Organization account retains exclusive access to the underlying financial dataset, "
        "rates, invoice and settlement records, detailed cost inputs, and policy assumptions."
    )
