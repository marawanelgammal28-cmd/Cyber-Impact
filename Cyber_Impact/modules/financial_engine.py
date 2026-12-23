"""Transparent single-incident financial calculation primitives.

The automated_assessment service now orchestrates these calculations locally from
incident evidence and company-owned data; the authorization-aware read helpers below
continue to control which role may see detailed financial outputs.
"""
from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from typing import Any

from modules.database import get_connection, utc_now
from modules.financial_methods import calculate_five_methods


METHODOLOGY_VERSION = "per_incident_v3_auto"


def _num(value: Any, default: float = 0.0) -> float:
    try:
        result = float(value)
        if not math.isfinite(result) or result < 0:
            return default
        return result
    except (TypeError, ValueError, OverflowError):
        return default


def _text_list(value: Any) -> list[str]:
    if isinstance(value, str):
        values = value.split(",")
    elif isinstance(value, (list, tuple, set)):
        values = list(value)
    else:
        values = []
    return list(dict.fromkeys(str(item).strip() for item in values if str(item).strip()))


def get_incident_inputs(case_id: str, company_id: str, viewer_user_id: str) -> dict[str, Any]:
    """Return operational facts to an authorized SOC Analyst for the selected tenant."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT role FROM app_users WHERE user_id=? AND is_active=1", (viewer_user_id,)
        ).fetchone()
        case = conn.execute("SELECT company_id FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not user or user["role"] != "SOC Analyst" or not case or case["company_id"] != company_id:
            raise PermissionError("Only the selected organization's SOC Analyst may access internal incident operational inputs.")
        row = conn.execute("SELECT inputs_json FROM incident_cost_inputs WHERE case_id=?", (case_id,)).fetchone()
        raw = json.loads(row[0]) if row else {}
        # Never return Organization-entered financial amounts through the SOC fact reader.
        allowed = {
            "downtime_hours", "degraded_hours", "cloud_failover_hours", "external_dfir_hours",
            "internal_overtime_hours", "legal_hours", "data_loss_hours", "exposure_status", "confirmed_exposed_records",
            "restore_asset_ids", "replace_asset_ids", "non_overlapping_states_confirmed",
            "confirmed_sla_penalties", "confirmed_sla_rebates", "confirmed_regulatory_fine",
            "expedited_logistics_cost",
        }
        facts = {key: raw[key] for key in allowed if key in raw}
        facts.setdefault("exposure_status", "Confirmed" if raw.get("confirmed_exposure") else "No Evidence")
        facts.setdefault("confirmed_exposed_records", raw.get("exposed_records", 0))
        if facts["exposure_status"] == "No Evidence":
            facts["confirmed_exposed_records"] = 0
        return facts
    finally:
        conn.close()


def _load_incident_inputs_for_engine(case_id: str) -> dict[str, Any]:
    """Private engine-only read of SOC-recorded operational facts."""
    conn = get_connection()
    try:
        row = conn.execute("SELECT inputs_json FROM incident_cost_inputs WHERE case_id=?", (case_id,)).fetchone()
        raw = json.loads(row[0]) if row else {}
        allowed = {
            "downtime_hours", "degraded_hours", "cloud_failover_hours", "external_dfir_hours",
            "internal_overtime_hours", "legal_hours", "data_loss_hours", "exposure_status", "confirmed_exposed_records",
            "restore_asset_ids", "replace_asset_ids", "non_overlapping_states_confirmed",
            "confirmed_sla_penalties", "confirmed_sla_rebates", "confirmed_regulatory_fine",
            "expedited_logistics_cost",
        }
        facts = {key: raw[key] for key in allowed if key in raw}
        facts.setdefault("exposure_status", "Confirmed" if raw.get("confirmed_exposure") else "No Evidence")
        facts.setdefault("confirmed_exposed_records", raw.get("exposed_records", 0))
        if facts["exposure_status"] == "No Evidence":
            facts["confirmed_exposed_records"] = 0
        return facts
    finally:
        conn.close()


def save_incident_inputs(
    case_id: str,
    values: dict[str, Any],
    analyst: str,
    actor_user_id: str,
    company_id: str,
) -> None:
    """Save non-financial incident facts; company rates and monetary calculations are not accepted."""
    supplied = dict(values or {})

    # Accept legacy field names on read/update so existing cases can be migrated safely.
    exposure_status = str(
        supplied.get("exposure_status")
        or ("Confirmed" if supplied.get("confirmed_exposure") else "No Evidence")
    ).strip()
    if exposure_status not in {"Confirmed", "No Evidence"}:
        raise ValueError("Exposure Status must be Confirmed or No Evidence.")

    clean: dict[str, Any] = {"exposure_status": exposure_status}
    for target in (
        "downtime_hours", "degraded_hours", "cloud_failover_hours", "external_dfir_hours",
        "internal_overtime_hours", "legal_hours", "data_loss_hours", "confirmed_exposed_records",
        "confirmed_sla_penalties", "confirmed_sla_rebates", "confirmed_regulatory_fine",
        "expedited_logistics_cost",
    ):
        value = _num(supplied.get(target, 0), -1)
        if value < 0:
            raise ValueError(f"{target.replace('_', ' ').title()} must be a non-negative number.")
        clean[target] = value
    records = clean["confirmed_exposed_records"]
    if not float(records).is_integer():
        raise ValueError("Confirmed exposed records must be a whole number.")
    clean["confirmed_exposed_records"] = (
        clean["confirmed_exposed_records"] if exposure_status == "Confirmed" else 0
    )
    clean["restore_asset_ids"] = _text_list(supplied.get("restore_asset_ids", []))
    clean["replace_asset_ids"] = _text_list(supplied.get("replace_asset_ids", []))
    clean["non_overlapping_states_confirmed"] = bool(supplied.get("non_overlapping_states_confirmed", False))
    active_state_count = sum(clean[key] > 0 for key in ("downtime_hours", "degraded_hours", "cloud_failover_hours"))
    if active_state_count > 1 and not clean["non_overlapping_states_confirmed"]:
        raise ValueError("Confirm that outage, degraded-operation and failover durations do not overlap before saving; this prevents double-counting.")

    conn = get_connection()
    try:
        case = conn.execute(
            "SELECT company_id,status,approved_for_company FROM cases WHERE case_id=?", (case_id,)
        ).fetchone()
        if not case:
            raise ValueError("Incident case not found.")
        actor = conn.execute(
            "SELECT role FROM app_users WHERE user_id=? AND is_active=1", (actor_user_id,)
        ).fetchone()
        if not actor or actor["role"] != "SOC Analyst" or case["company_id"] != company_id:
            raise PermissionError("Only the selected organization's authenticated SOC Analyst may save incident operational inputs.")
        if case["status"] == "Sent to Organization" or case["approved_for_company"]:
            raise PermissionError("Incident inputs are locked after the case has been sent to the organization. Revoke access before making changes.")
        conn.execute(
            "UPDATE cases SET approved_for_company=0,finalized_at=NULL,updated_at=? WHERE case_id=?",
            (utc_now(), case_id),
        )
        conn.execute("DELETE FROM financial_engine_results WHERE case_id=?", (case_id,))
        conn.execute(
            "INSERT INTO incident_cost_inputs(case_id,inputs_json,updated_by,updated_at) VALUES(?,?,?,?) "
            "ON CONFLICT(case_id) DO UPDATE SET inputs_json=excluded.inputs_json,updated_by=excluded.updated_by,updated_at=excluded.updated_at",
            (case_id, json.dumps(clean, ensure_ascii=False), analyst, utc_now()),
        )
        conn.commit()
    finally:
        conn.close()


def _company_case_context(case_id: str) -> tuple[str, dict[str, Any], list[str]]:
    """Load the owning company's private profile and case-linked asset identifiers."""
    conn = get_connection()
    try:
        case = conn.execute("SELECT company_id FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not case:
            raise ValueError("Incident case not found.")
        company_id = case["company_id"]
        if not company_id:
            raise ValueError("Link this incident case to an organization before calculating company-based financial impact.")
        profile_row = conn.execute(
            "SELECT profile_json FROM company_financial_profiles WHERE company_id=?", (company_id,)
        ).fetchone()
        if not profile_row:
            raise ValueError("The selected organization has no financial dataset. Ask the company user to upload one.")
        risk = conn.execute(
            "SELECT affected_assets_json FROM case_risk_assessments WHERE case_id=?", (case_id,)
        ).fetchone()
        try:
            affected_assets = _text_list(json.loads(risk["affected_assets_json"] or "[]")) if risk else []
        except (TypeError, ValueError, json.JSONDecodeError):
            affected_assets = []
        return company_id, json.loads(profile_row[0]), affected_assets
    finally:
        conn.close()


def calculate_per_incident_components(
    values: dict[str, Any],
    profile: dict[str, Any],
    affected_asset_ids: list[str] | None = None,
    company_expenses: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Pure five-category incident calculation, suitable for repeatable unit tests."""
    values = dict(values or {})
    company_expenses = dict(company_expenses or {})
    finance = profile.get("corporate_finance", {}) or {}
    response = profile.get("response_legal_sla", {}) or {}
    insurance = profile.get("cyber_insurance", {}) or {}
    assets = profile.get("assets", []) or []
    currency = str(profile.get("company_profile", {}).get("currency") or "USD").upper()

    # Organization-owned financial rates. A zero downtime rate means derive it
    # from annual revenue, working days and contribution margin in the same currency.
    workforce_rate = _num(
        finance.get("blended_hourly_labor_rate", response.get("internal_it_overtime_rate", 0))
    )
    downtime_rate = _num(finance.get("hourly_downtime_loss_rate", 0))
    if downtime_rate <= 0:
        annual_revenue = _num(finance.get("annual_revenue", 0))
        operating_days = max(1.0, _num(finance.get("operating_days_per_year", 365), 365))
        contribution_margin = _num(
            finance.get("contribution_margin_pct", 1 - _num(finance.get("variable_cost_pct", 0)))
        )
        downtime_rate = (annual_revenue / operating_days / 24.0) * contribution_margin

    dfir_rate = _num(response.get("external_dfir_hourly_rate", 0))
    legal_rate = _num(response.get("external_legal_hourly_rate", 0))
    if "cost_per_record" in response:
        cost_per_record = _num(response.get("cost_per_record", 0))
    else:
        # Compatibility for older organization datasets that pre-date the explicit field.
        cost_per_record = (
            _num(response.get("notification_cost_per_record", 0))
            + _num(response.get("monitoring_cost_per_record", 0))
            * min(1.0, _num(response.get("monitoring_enrollment_pct", 0)))
        )

    downtime_hours = _num(values.get("downtime_hours", 0))
    degraded_hours = _num(values.get("degraded_hours", 0))
    workforce_hours = _num(values.get("internal_overtime_hours", 0))
    external_dfir_hours = _num(values.get("external_dfir_hours", 0))
    legal_hours = _num(values.get("legal_hours", 0))
    cloud_hours = _num(values.get("cloud_failover_hours", 0))

    workforce_cost = workforce_hours * workforce_rate
    # Treat outage, degraded-operation and failover windows as separate, verified
    # durations; the analyst UI explicitly prevents overlap to avoid double counting.
    business_impact_hours = downtime_hours + degraded_hours + cloud_hours
    business_downtime_cost = business_impact_hours * downtime_rate

    exposure_status = str(
        values.get("exposure_status")
        or ("Confirmed" if values.get("confirmed_exposure") else "No Evidence")
    ).strip()
    if exposure_status not in {"Confirmed", "No Evidence"}:
        exposure_status = "No Evidence"
    exposed_records = _num(
        values.get("confirmed_exposed_records", values.get("exposed_records", 0))
    ) if exposure_status == "Confirmed" else 0.0
    data_exposure_cost = exposed_records * cost_per_record

    # Only affected asset IDs with a corresponding organization asset-register
    # entry receive restoration/replacement/cloud cost values.
    asset_map = {str(item.get("asset_id", "")): item for item in assets if item.get("asset_id")}
    restore_ids = set(_text_list(values.get("restore_asset_ids", [])))
    replace_ids = set(_text_list(values.get("replace_asset_ids", [])))
    linked_ids = set(_text_list(affected_asset_ids or []))
    unregistered_asset_ids = sorted((restore_ids | replace_ids | linked_ids) - set(asset_map))

    restoration_cost = sum(
        _num(asset_map[item].get("standard_restoration_cost", 0))
        for item in restore_ids if item in asset_map
    )
    replacement_cost = sum(
        min(
            _num(asset_map[item].get("replacement_value", 0)),
            _num((values.get("replacement_costs") or {}).get(item, asset_map[item].get("replacement_value", 0))),
        )
        for item in replace_ids if item in asset_map
    )
    cloud_asset_ids = (restore_ids | replace_ids | linked_ids) & set(asset_map)
    cloud_hourly_rate = sum(
        _num(asset_map[item].get("emergency_cloud_hourly_rate", 0)) for item in cloud_asset_ids
    )
    # SOC-approved operational facts take precedence for confirmed penalties, fines
    # and logistics. Organization-side legacy entries remain a compatibility fallback.
    logistics_cost = _num(values.get("expedited_logistics_cost", company_expenses.get("expedited_logistics_cost", 0)))
    estimated_recovery_cost = restoration_cost + replacement_cost + cloud_hours * cloud_hourly_rate + logistics_cost

    dfir_cost = external_dfir_hours * dfir_rate
    legal_cost = legal_hours * legal_rate
    sla_penalties = _num(values.get("confirmed_sla_penalties", company_expenses.get("confirmed_sla_penalties", 0)))
    sla_rebates = _num(values.get("confirmed_sla_rebates", company_expenses.get("confirmed_sla_rebates", 0)))
    confirmed_fine = _num(values.get("confirmed_regulatory_fine", company_expenses.get("confirmed_regulatory_fine", 0)))
    estimated_dfir_cost = dfir_cost
    estimated_legal_cost = legal_cost
    invoice_overrides = company_expenses.get("invoice_overrides") or {}
    applied_invoice_overrides = {}
    for invoice_key, amount_key in (("dfir", "dfir_cost"), ("legal", "legal_cost"), ("recovery", "recovery_cost"), ("logistics", "logistics_cost")):
        invoice = invoice_overrides.get(invoice_key) or {}
        if str(invoice.get("approval_status", "Pending")) == "Approved" and invoice.get("amount") is not None:
            if amount_key == "dfir_cost":
                dfir_cost = _num(invoice.get("amount"))
            elif amount_key == "legal_cost":
                legal_cost = _num(invoice.get("amount"))
            elif amount_key == "recovery_cost":
                estimated_recovery_cost = _num(invoice.get("amount"))
            elif amount_key == "logistics_cost":
                logistics_cost = _num(invoice.get("amount"))
            applied_invoice_overrides[invoice_key] = invoice
    recovery_cost = estimated_recovery_cost
    if "logistics" in applied_invoice_overrides and "recovery" not in applied_invoice_overrides:
        recovery_cost = restoration_cost + replacement_cost + cloud_hours * cloud_hourly_rate + logistics_cost
    incident_response_cost = max(0.0, dfir_cost + legal_cost + sla_penalties + confirmed_fine - sla_rebates)

    categories = {
        "Workforce Cost": round(workforce_cost, 2),
        "Business Downtime Cost": round(business_downtime_cost, 2),
        "Incident Response Cost": round(incident_response_cost, 2),
        "Recovery Cost": round(recovery_cost, 2),
        "Data Exposure Cost": round(data_exposure_cost, 2),
    }
    calculated_gross = round(sum(categories.values()), 2)
    gross_loss_override = _num(
        company_expenses.get("gross_loss_override", 0)
    )
    gross = round(gross_loss_override if gross_loss_override > 0 else calculated_gross, 2)
    override_reason = str(company_expenses.get("gross_loss_override_reason") or "").strip()

    policy_active = bool(insurance.get("policy_active", False))
    deductible = _num(insurance.get("retention_deductible", 0))
    coverage_limit = _num(insurance.get("aggregate_limit", 0))
    excluded = {str(x).strip().lower() for x in (insurance.get("coverage_exclusions") or [])}
    eligible_categories = {
        "Workforce Cost": categories["Workforce Cost"],
        "Business Downtime Cost": categories["Business Downtime Cost"],
        "Incident Response Cost": categories["Incident Response Cost"],
        "Recovery Cost": categories["Recovery Cost"],
        "Data Exposure Cost": categories["Data Exposure Cost"],
    }
    exclusion_map = {
        "workforce": "Workforce Cost", "business_interruption": "Business Downtime Cost",
        "incident_response": "Incident Response Cost", "recovery": "Recovery Cost", "data_exposure": "Data Exposure Cost",
    }
    for exclusion in excluded:
        category = exclusion_map.get(exclusion)
        if category:
            eligible_categories[category] = 0.0
    has_policy_detail = bool(excluded) or "sublimit_forensics" in insurance or "sublimit_notification" in insurance
    if has_policy_detail:
        eligible_categories["Incident Response Cost"] = min(
            eligible_categories["Incident Response Cost"], _num(insurance.get("sublimit_forensics", eligible_categories["Incident Response Cost"]))
        ) if "incident_response" not in excluded else 0.0
        eligible_categories["Data Exposure Cost"] = min(
            eligible_categories["Data Exposure Cost"], _num(insurance.get("sublimit_notification", eligible_categories["Data Exposure Cost"]))
        ) if "data_exposure" not in excluded else 0.0
        eligible_loss = round(sum(eligible_categories.values()), 2)
    else:
        # Compatibility with datasets that only define deductible and aggregate limit.
        eligible_loss = gross
    coinsurance_pct = min(1.0, _num(insurance.get("coinsurance_pct", 0)))
    calculated_insurance_recovery = (
        min(coverage_limit, max(0.0, eligible_loss - deductible)) * (1.0 - coinsurance_pct) if policy_active else 0.0
    )
    settlement = invoice_overrides.get("insurance_settlement") or {}
    if policy_active and str(settlement.get("approval_status", "Pending")) == "Approved" and settlement.get("amount") is not None:
        insurance_recovery = min(gross, _num(settlement.get("amount")))
        insurance_settlement_override = settlement
    else:
        insurance_recovery = min(gross, calculated_insurance_recovery)
        insurance_settlement_override = None
    insurance_recovery = round(insurance_recovery, 2)
    net_company_loss = round(gross - insurance_recovery, 2)

    component_breakdown = {
        "workforce": {"hours": workforce_hours, "hourly_rate": workforce_rate, "cost": categories["Workforce Cost"]},
        "business_downtime": {
            "business_downtime_hours": downtime_hours,
            "degraded_operation_hours": degraded_hours,
            "emergency_cloud_failover_hours": cloud_hours,
            "total_non_overlapping_impact_hours": business_impact_hours,
            "hourly_loss_rate": downtime_rate,
            "cost": categories["Business Downtime Cost"],
        },
        "incident_response": {
            "external_dfir_hours": external_dfir_hours, "external_dfir_hourly_rate": dfir_rate,
            "external_dfir_estimated_cost": round(estimated_dfir_cost, 2),
            "external_dfir_cost": round(dfir_cost, 2), "external_legal_hours": legal_hours,
            "external_legal_hourly_rate": legal_rate, "external_legal_estimated_cost": round(estimated_legal_cost, 2),
            "external_legal_cost": round(legal_cost, 2),
            "confirmed_sla_penalties": sla_penalties, "confirmed_sla_rebates": sla_rebates,
            "confirmed_regulatory_fine": confirmed_fine,
            "approved_invoice_overrides": {k: {"amount": _num(v.get("amount")), "reference": v.get("reference"), "approval_status": v.get("approval_status"), "approved_by": v.get("approved_by"), "approved_at": v.get("approved_at")} for k, v in applied_invoice_overrides.items() if k in {"dfir", "legal"}},
            "cost": categories["Incident Response Cost"],
        },
        "recovery": {
            "restoration_asset_ids": sorted(restore_ids), "replacement_asset_ids": sorted(replace_ids),
            "restoration_cost": round(restoration_cost, 2), "replacement_cost": round(replacement_cost, 2),
            "cloud_failover_hours": cloud_hours, "cloud_hourly_rate": round(cloud_hourly_rate, 2),
            "cloud_failover_cost": round(cloud_hours * cloud_hourly_rate, 2),
            "expedited_logistics_cost": logistics_cost, "estimated_recovery_cost": round(estimated_recovery_cost, 2),
            "approved_invoice_overrides": {k: {"amount": _num(v.get("amount")), "reference": v.get("reference"), "approval_status": v.get("approval_status"), "approved_by": v.get("approved_by"), "approved_at": v.get("approved_at")} for k, v in applied_invoice_overrides.items()},
            "cost": categories["Recovery Cost"],
        },
        "data_exposure": {
            "exposure_status": exposure_status, "confirmed_exposed_records": int(exposed_records),
            "cost_per_record": cost_per_record, "cost": categories["Data Exposure Cost"],
        },
    }

    metadata = {
        "methodology_version": METHODOLOGY_VERSION,
        "currency": currency,
        "calculated_gross_incident_loss": calculated_gross,
        "gross_loss_override": gross_loss_override if gross_loss_override > 0 else None,
        "gross_loss_override_reason": override_reason if gross_loss_override > 0 else None,
        "eligible_loss": eligible_loss,
        "policy_active": policy_active,
        "policy_deductible": deductible,
        "coverage_limit": coverage_limit,
        "coinsurance_pct": coinsurance_pct,
        "eligible_categories": {k: round(v, 2) for k, v in eligible_categories.items()},
        "calculated_insurance_recovery": round(calculated_insurance_recovery, 2),
        "insurance_settlement_override": ({"amount": _num(insurance_settlement_override.get("amount")), "reference": insurance_settlement_override.get("reference"), "approved_by": insurance_settlement_override.get("approved_by"), "approved_at": insurance_settlement_override.get("approved_at")} if insurance_settlement_override else None),
        "potential_regulatory_exposure": _num(company_expenses.get("potential_regulatory_exposure", 0)),
        "exposure_status": exposure_status,
        "confirmed_exposed_records": int(exposed_records),
        "unregistered_asset_ids_not_costed": unregistered_asset_ids,
        "component_breakdown": component_breakdown,
        "formula_notes": [
            "Gross Incident Loss = Workforce Cost + Business Downtime Cost + Incident Response Cost + Recovery Cost + Data Exposure Cost, unless an audited gross-loss override is supplied.",
            "Workforce Cost = Internal IT overtime hours × organization blended hourly labor rate. External responders are excluded from workforce cost.",
            "Business Downtime Cost = (Business downtime hours + non-overlapping degraded-operation hours + non-overlapping emergency cloud failover hours) × organization hourly downtime loss rate. A zero configured rate is derived from annual revenue, operating days and contribution margin.",
            "Incident Response Cost = External DFIR hours × DFIR rate + External legal hours × legal rate + confirmed SLA penalties + confirmed regulatory fines − confirmed SLA rebates, floored at zero.",
            "Recovery Cost = registered asset restoration costs + registered asset replacement costs + emergency cloud failover cost + expedited logistics cost.",
            "Data Exposure Cost = Confirmed exposed records × organization cost per record. It is USD 0.00 (or the organization's currency equivalent) when Exposure Status is No Evidence.",
            "Insurance Recovery = min(Policy Coverage Limit, max(0, Eligible Loss after exclusions and sub-limits − Policy Deductible)) × (1 − company co-insurance share). An approved insurer settlement replaces the estimated recovery.",
            "Approved DFIR, legal, recovery and logistics invoices replace their corresponding estimated costs. Pending or rejected invoices do not alter the calculation.",
            "Net Company Loss = Gross Incident Loss − Insurance Recovery. No annualized frequency multiplier or multi-year projection is applied.",
            "All financial rates, costs, deductible and coverage limit are read from the organization-owned dataset and use the organization's configured currency.",
        ],
    }
    return {
        "categories": categories,
        "gross_incident_loss": gross,
        "calculated_gross_incident_loss": calculated_gross,
        "insurance_recovery": insurance_recovery,
        "net_company_loss": net_company_loss,
        "metadata": metadata,
    }


def validate_financial_assessment_dataset(
    profile: dict[str, Any], facts: dict[str, Any], affected_asset_ids: list[str],
) -> list[str]:
    """Validate the complete financial dataset and SOC-to-asset mapping before calculation."""
    from modules.tenancy import validate_company_profile

    errors = list(validate_company_profile(profile))
    assets = {str(item.get("asset_id")): item for item in (profile.get("assets") or []) if item.get("asset_id")}
    restore_ids = set(_text_list(facts.get("restore_asset_ids", [])))
    replace_ids = set(_text_list(facts.get("replace_asset_ids", [])))
    linked_ids = set(_text_list(affected_asset_ids or []))
    referenced = restore_ids | replace_ids | linked_ids
    unknown = sorted(referenced - set(assets))
    if unknown:
        errors.append(
            "Every asset referenced by the SOC case must have a matching row in the Organization "
            "Asset & BIA Inventory's Asset ID field. Missing Asset IDs: " + ", ".join(unknown)
        )
    for asset_id in restore_ids:
        if asset_id in assets and _num(assets[asset_id].get("standard_restoration_cost")) <= 0:
            errors.append(f"Asset {asset_id} requires restoration but has no positive restoration price in the Organization inventory.")
    for asset_id in replace_ids:
        if asset_id in assets and _num(assets[asset_id].get("replacement_value")) <= 0:
            errors.append(f"Asset {asset_id} requires replacement but has no positive replacement price in the Organization inventory.")
    if facts.get("exposure_status") == "No Evidence" and _num(facts.get("confirmed_exposed_records")) != 0:
        errors.append("Confirmed exposed records must be zero when Exposure Status is No Evidence.")
    durations = [_num(facts.get(k)) for k in ("downtime_hours", "degraded_hours", "cloud_failover_hours")]
    if sum(value > 0 for value in durations) > 1 and not facts.get("non_overlapping_states_confirmed"):
        errors.append("SOC must confirm that outage, degraded and failover durations do not overlap.")
    # If exact windows were recorded, enforce non-overlap independently of the SOC attestation.
    windows = facts.get("operational_windows") or {}
    parsed = []
    for state, raw in windows.items():
        if not isinstance(raw, dict) or not raw.get("start") or not raw.get("end"):
            continue
        try:
            start = datetime.fromisoformat(str(raw["start"]).replace("Z", "+00:00"))
            end = datetime.fromisoformat(str(raw["end"]).replace("Z", "+00:00"))
            if end <= start:
                errors.append(f"Operational window {state} must end after it starts.")
            else:
                parsed.append((start, end, state))
        except ValueError:
            errors.append(f"Operational window {state} must use a valid ISO date-time.")
    parsed.sort(key=lambda item: item[0])
    for left, right in zip(parsed, parsed[1:]):
        if right[0] < left[1]:
            errors.append(f"Operational windows {left[2]} and {right[2]} overlap; overlapping states cannot be counted twice.")
    return errors


def _related_incident_loss(case_id: str, company_id: str, window_hours: int) -> float:
    """Sum prior approved, calculated losses for the same tenant inside the aggregation window."""
    if window_hours <= 0:
        return 0.0
    conn = get_connection()
    try:
        current = conn.execute("SELECT created_at FROM cases WHERE case_id=? AND company_id=?", (case_id, company_id)).fetchone()
        if not current:
            return 0.0
        try:
            current_at = datetime.fromisoformat(str(current["created_at"]).replace("Z", "+00:00"))
            if current_at.tzinfo is None:
                current_at = current_at.replace(tzinfo=timezone.utc)
        except ValueError:
            return 0.0
        rows = conn.execute(
            "SELECT f.gross_incident_loss,c.created_at FROM financial_engine_results f JOIN cases c ON c.case_id=f.case_id "
            "WHERE f.company_id=? AND f.case_id<>? AND c.finalized_at IS NOT NULL AND c.approved_for_company=1",
            (company_id, case_id),
        ).fetchall()
        total = 0.0
        for row in rows:
            try:
                created = datetime.fromisoformat(str(row["created_at"]).replace("Z", "+00:00"))
                if created.tzinfo is None:
                    created = created.replace(tzinfo=timezone.utc)
                if abs((current_at - created).total_seconds()) <= window_hours * 3600:
                    total += _num(row["gross_incident_loss"])
            except ValueError:
                continue
        return round(total, 2)
    finally:
        conn.close()


def calculate_company_incident(
    case_id: str,
    values: dict[str, Any] | None = None,
    save: bool = True,
    actor_user_id: str | None = None,
) -> dict[str, Any]:
    """Calculate one finalized incident for the authenticated owning Organization user."""
    if not actor_user_id:
        raise PermissionError("An authenticated Organization account is required to trigger financial calculations.")
    conn = get_connection()
    try:
        actor = conn.execute(
            "SELECT role,company_id,username FROM app_users WHERE user_id=? AND is_active=1", (actor_user_id,)
        ).fetchone()
        case_access = conn.execute(
            "SELECT c.company_id,c.finalized_at,c.approved_for_company,w.status,w.dataset_version_id "
            "FROM cases c LEFT JOIN case_financial_workflow w ON w.case_id=c.case_id WHERE c.case_id=?",
            (case_id,),
        ).fetchone()
        if not actor or actor["role"] != "Organization (Company User)":
            raise PermissionError("SOC Analysts cannot trigger or edit company financial calculations.")
        if not case_access or actor["company_id"] != case_access["company_id"]:
            raise PermissionError("This finalized incident does not belong to your organization.")
        if not case_access["finalized_at"] or not case_access["approved_for_company"]:
            raise PermissionError("Financial evaluation is available only for finalized cases approved for your organization.")
        if not case_access["dataset_version_id"] or case_access["status"] not in {
            "Dataset Submitted", "Calculation In Progress", "Recalculation Required", "Calculation Failed",
        }:
            raise PermissionError("Submit a valid Organization financial dataset for this incident before calculating.")
    finally:
        conn.close()

    if values is not None:
        raise PermissionError("Organization users cannot edit SOC-recorded incident facts through the financial calculation request.")
    company_id, profile, affected_asset_ids = _company_case_context(case_id)
    incident_values = _load_incident_inputs_for_engine(case_id)
    conn = get_connection()
    try:
        expense_row = conn.execute(
            "SELECT inputs_json FROM company_incident_financial_inputs WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        company_expenses = json.loads(expense_row[0]) if expense_row else {}
    finally:
        conn.close()
    validation_errors = validate_financial_assessment_dataset(profile, incident_values, affected_asset_ids)
    if validation_errors:
        raise ValueError("Financial dataset validation failed. Correct the following before calculation:\n- " + "\n- ".join(validation_errors))

    calculation = calculate_per_incident_components(
        incident_values, profile, affected_asset_ids, company_expenses=company_expenses
    )
    financial_assessment_config = profile.get("financial_assessment", {}) or {}
    aggregation_window = int(_num((financial_assessment_config.get("materiality") or {}).get("aggregation_window_hours", 168), 168))
    related_loss = _related_incident_loss(case_id, company_id, aggregation_window)
    assessment_results = calculate_five_methods(
        categories=calculation["categories"],
        component_breakdown=calculation["metadata"].get("component_breakdown", {}),
        facts=incident_values,
        profile=profile,
        company_expenses=company_expenses,
        affected_asset_ids=affected_asset_ids,
        gross_incident_loss=calculation["gross_incident_loss"],
        deductible=calculation["metadata"].get("policy_deductible", 0),
        insurance_recovery=calculation["insurance_recovery"],
        net_company_loss=calculation["net_company_loss"],
        related_incident_loss=related_loss,
    )
    dataset_json = json.dumps(profile, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    dataset_version = hashlib.sha256(dataset_json.encode("utf-8")).hexdigest()[:16]
    conn = get_connection()
    try:
        dataset_row = conn.execute(
            "SELECT source_file,updated_at FROM company_financial_profiles WHERE company_id=?", (company_id,)
        ).fetchone()
    finally:
        conn.close()
    calculation["metadata"].update({
        "assessment_results": assessment_results,
        "dataset_version": dataset_version,
        "dataset_reference": (dataset_row["source_file"] if dataset_row else "Organization financial dataset"),
        "dataset_updated_at": (dataset_row["updated_at"] if dataset_row else None),
        "assessment_version": f"{METHODOLOGY_VERSION}-{dataset_version}",
        "dataset_version_id": case_access["dataset_version_id"],
        "financial_workflow_status": "Financial Impact Ready",
        "related_incident_loss_in_aggregation_window": related_loss,
        "validation_status": "Passed",
        "assessment_methods": [
            "Cost-Based Accounting", "Time-Phased Business Impact Analysis (BIA)",
            "FAIR Loss Magnitude", "FAIR-MAM Materiality Assessment", "Monte Carlo Simulation",
        ],
    })
    result = {
        "case_id": case_id,
        "company_id": company_id,
        **calculation,
        "assessment_results": assessment_results,
        "computed_at": utc_now(),
    }

    if save:
        conn = get_connection()
        try:
            conn.execute(
                "INSERT INTO financial_engine_results("
                "case_id,company_id,gross_incident_loss,insurance_recovery,net_company_loss,"
                "annualized_loss_exposure,churn_npv,renewal_surcharge_3yr,recurrence_count,is_repeat,"
                "category_json,metadata_json,computed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(case_id) DO UPDATE SET company_id=excluded.company_id,"
                "gross_incident_loss=excluded.gross_incident_loss,insurance_recovery=excluded.insurance_recovery,"
                "net_company_loss=excluded.net_company_loss,annualized_loss_exposure=0,churn_npv=0,"
                "renewal_surcharge_3yr=0,recurrence_count=0,is_repeat=0,category_json=excluded.category_json,"
                "metadata_json=excluded.metadata_json,computed_at=excluded.computed_at",
                (
                    case_id, company_id, result["gross_incident_loss"], result["insurance_recovery"],
                    result["net_company_loss"], 0.0, 0.0, 0.0, 0, 0,
                    json.dumps(result["categories"], ensure_ascii=False),
                    json.dumps(result["metadata"], ensure_ascii=False), result["computed_at"],
                ),
            )
            conn.execute(
                "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
                (actor_user_id, company_id, "Five-method financial assessment calculated",
                 f"Calculated all five financial assessment methods for finalized case {case_id}; assessment version {calculation['metadata'].get('assessment_version')}.", utc_now()),
            )
            conn.execute(
                "UPDATE case_financial_workflow SET status='Financial Impact Ready',calculation_completed_at=?,last_error='',updated_at=? "
                "WHERE case_id=? AND company_id=?",
                (result["computed_at"], result["computed_at"], case_id, company_id),
            )
            conn.commit()
        finally:
            conn.close()
    return result


def get_saved_financial_result(case_id: str, company_id: str, viewer_user_id: str) -> dict[str, Any] | None:
    """Return per-incident outputs to an assigned SOC Analyst or the owning Organization user."""
    conn = get_connection()
    try:
        actor = conn.execute(
            "SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (viewer_user_id,)
        ).fetchone()
        case = conn.execute(
            "SELECT c.company_id,c.finalized_at,c.approved_for_company,w.status,w.dataset_version_id "
            "FROM cases c LEFT JOIN case_financial_workflow w ON w.case_id=c.case_id WHERE c.case_id=?",
            (case_id,),
        ).fetchone()
        if not actor or not case or case["company_id"] != company_id:
            raise PermissionError("The requested financial result is outside the selected organization.")
        if actor["role"] == "SOC Analyst":
            # Draft / in-progress incidents are expected to have no company
            # financial assessment yet. Treat that workflow state as "no result",
            # not as an authorization error, so the case-management page can
            # continue rendering the investigation and handoff controls.
            if not case["finalized_at"] or not case["approved_for_company"]:
                return None
            if case["status"] != "Financial Impact Ready" or not case["dataset_version_id"]:
                return None
        elif actor["role"] == "Organization (Company User)" and actor["company_id"] == company_id:
            if case["status"] != "Financial Impact Ready" or not case["dataset_version_id"]:
                return None
        else:
            raise PermissionError("This account cannot view the requested financial output.")
        row = conn.execute("SELECT * FROM financial_engine_results WHERE case_id=?", (case_id,)).fetchone()
        if not row:
            return None
        out = dict(row)
        categories = json.loads(out.pop("category_json") or "{}")
        metadata = json.loads(out.pop("metadata_json") or "{}")
        if metadata.get("methodology_version") != METHODOLOGY_VERSION:
            # Earlier one-method calculations remain in the audit store but are not
            # represented as completed five-method assessments.
            return None
        for legacy_key in (
            "annualized_loss_exposure", "churn_npv", "renewal_surcharge_3yr",
            "recurrence_count", "is_repeat",
        ):
            out.pop(legacy_key, None)
        if actor["role"] == "SOC Analyst":
            # Analysts can view completed method outputs, but not company inputs,
            # component-rate breakdowns, policy terms or calculation assumptions.
            full_methods = metadata.get("assessment_results", {}) or {}
            bia = full_methods.get("business_impact_analysis", {}) or {}
            fair = full_methods.get("fair_loss_magnitude", {}) or {}
            mam = full_methods.get("fair_mam_materiality", {}) or {}
            monte = full_methods.get("monte_carlo_simulation", {}) or {}
            safe_methods = {
                "cost_based_accounting": {
                    "gross_incident_loss": out.get("gross_incident_loss"),
                    "insurance_recovery": out.get("insurance_recovery"),
                    "net_company_loss": out.get("net_company_loss"),
                    "purpose": "Deterministic and auditable incident cost accounting.",
                },
                "business_impact_analysis": {
                    key: bia.get(key) for key in (
                        "cumulative_loss", "actual_incident_duration_hours", "actual_incident_duration_loss",
                        "time_phased_vs_flat_rate_difference", "recovery_objective_breaches",
                    ) if key in bia
                },
                "fair_loss_magnitude": {
                    key: fair.get(key) for key in (
                        "primary_loss_range", "secondary_loss_range", "total_loss_magnitude_range",
                    ) if key in fair
                },
                "fair_mam_materiality": {
                    key: mam.get(key) for key in (
                        "weighted_materiality_value", "related_incident_aggregated_loss", "aggregated_materiality_value",
                        "materiality_classification",
                    ) if key in mam
                },
                "monte_carlo_simulation": {
                    key: monte.get(key) for key in (
                        "mean_financial_loss", "standard_deviation", "percentiles", "P50", "P90", "P95",
                        "deductible_exceedance_probability", "materiality_exceedance_probability",
                        "loss_distribution", "simulation_iteration_count",
                    ) if key in monte
                },
            }
            categories = {}
            metadata = {
                "methodology_version": metadata.get("methodology_version"),
                "currency": metadata.get("currency", "USD"),
                "assessment_version": metadata.get("assessment_version"),
                "dataset_version": metadata.get("dataset_version"),
                "dataset_reference": "Organization-approved financial data (private source details withheld)",
                "financial_baseline_label": metadata.get("financial_baseline_label"),
                "financial_confidence": metadata.get("financial_confidence"),
                "computed_at": metadata.get("computed_at"),
                "insurance_status": "Verified policy evidence" if metadata.get("insurance_status") == "Verified policy evidence supplied" else "No recovery assumed; policy status not verified",
                "assessment_results": safe_methods,
            }
        elif not conn.execute(
            "SELECT 1 FROM cases WHERE case_id=? AND finalized_at IS NOT NULL AND approved_for_company=1",
            (case_id,),
        ).fetchone():
            raise PermissionError("Organization users can only view financial results for finalized cases shared with them.")
        out["categories"] = categories
        out["metadata"] = metadata
        out["assessment_results"] = metadata.get("assessment_results", {})
        return out
    finally:
        conn.close()
