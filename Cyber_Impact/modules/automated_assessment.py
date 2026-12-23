"""Offline, evidence-led NIST SP 800-30 and five-method incident assessment automation.

The service is idempotent: a case is recalculated only when its case/alert evidence,
company financial profile, or assessment methodology changes. Company financial inputs
remain tenant-restricted; this module runs server-side and persists outputs behind the
existing authorization checks.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from typing import Any

from modules.database import get_connection, utc_now
from modules.financial_engine import (
    METHODOLOGY_VERSION,
    calculate_per_incident_components,
    _related_incident_loss,
)
from modules.financial_methods import calculate_five_methods
from modules.tenancy import DEFAULT_COMPANY_PROFILE

NIST_METHODOLOGY_VERSION = "nist_sp800_30_rev1_auto_v1"
AUTOMATION_VERSION = "incident_assessment_automation_v1"
BASELINE_LABEL = "SYSTEM-GENERATED ESTIMATE — NOT VERIFIED COMPANY FINANCIAL DATA"

_SEVERITY = {"normal": 1, "low": 1, "medium": 2, "high": 3, "critical": 4}

_BEHAVIOURS: dict[str, tuple[str, ...]] = {
    "authentication": ("login", "logon", "authentication", "password", "credential", "mfa", "brute force", "failed sign-in", "failed login"),
    "privilege escalation": ("privilege escalation", "privilege", "admin", "administrator", "sudo", "role change", "token elevation"),
    "malware execution": ("malware", "ransomware", "trojan", "virus", "payload", "process injection", "suspicious process"),
    "lateral movement": ("lateral movement", "remote service", "psexec", "remote execution", "east-west", "pass-the-hash"),
    "command and control": ("command and control", "c2", "beacon", "callback", "dns tunnel", "botnet"),
    "data access": ("database", "sql", "sensitive file", "file access", "customer data", "pii", "records accessed", "bulk download"),
    "data exfiltration": ("exfiltration", "exfiltrated", "data theft", "data exported", "outbound transfer", "confirmed exposure"),
    "availability disruption": ("denial of service", "dos", "service unavailable", "service outage", "host down", "ransomware", "resource exhaustion", "availability impact"),
    "integrity modification": ("tampering", "modified system file", "unauthorized change", "integrity violation", "configuration changed", "file altered"),
    "phishing and social engineering": ("phishing", "credential harvest", "malicious attachment", "malicious link", "social engineering"),
}


def _json(value: Any, fallback: Any) -> Any:
    if value in (None, ""):
        return copy.deepcopy(fallback)
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError, json.JSONDecodeError):
        return copy.deepcopy(fallback)


def _number(value: Any, default: float = 0.0) -> float:
    try:
        result = float(value)
        return result if math.isfinite(result) and result >= 0 else default
    except (TypeError, ValueError, OverflowError):
        return default


def _truthy(value: Any) -> bool:
    return str(value or "").strip().casefold() in {"1", "true", "yes", "confirmed", "detected", "exposed"}


def _parse_dt(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _stable_hash(value: Any) -> str:
    serialized = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _normalize_payload(row: dict[str, Any]) -> dict[str, Any]:
    merged = dict(row)
    for field in ("original_data_json", "automation_evidence_json"):
        decoded = _json(row.get(field), {})
        if isinstance(decoded, dict):
            for key, value in decoded.items():
                norm = str(key).strip().lower().replace(" ", "_").replace("-", "_")
                if merged.get(norm) in (None, ""):
                    merged[norm] = value
        elif isinstance(decoded, list) and field == "automation_evidence_json":
            merged["automation_evidence"] = decoded
    return merged


def _alert_text(row: dict[str, Any]) -> str:
    keys = (
        "title", "description", "category", "event_type", "automation_playbook",
        "automation_findings", "automation_explanation", "source", "vendor", "rule_name",
    )
    return " ".join(str(row.get(key) or "") for key in keys).casefold()


def _behaviour_groups(rows: list[dict[str, Any]]) -> set[str]:
    found: set[str] = set()
    combined = " ".join(_alert_text(row) for row in rows)
    for label, phrases in _BEHAVIOURS.items():
        if any(phrase in combined for phrase in phrases):
            found.add(label)
    # Preserve names of the local playbook rules even when a description uses
    # different wording; the rule name itself is the evidence reference.
    return found


def _confirmed_exposure(rows: list[dict[str, Any]]) -> tuple[str, int, list[str]]:
    """Only explicit incident fields establish confirmed exposure/counts."""
    confirmed = False
    counts: list[int] = []
    evidence: list[str] = []
    for row in rows:
        status = str(row.get("exposure_status") or "").strip().casefold()
        if status in {"confirmed", "exposed"}:
            confirmed = True
            evidence.append(f"{row.get('alert_id')}: explicit exposure_status={status}")
        for key in (
            "confirmed_exposure", "exposure_confirmed", "data_exfiltration_detected",
            "exfiltration_detected", "confirmed_data_exposure", "record_exposure_confirmed",
        ):
            if _truthy(row.get(key)):
                confirmed = True
                evidence.append(f"{row.get('alert_id')}: explicit {key}={row.get(key)}")
        for key in ("confirmed_exposed_records", "records_exposed", "exfiltrated_records"):
            try:
                count = int(float(row.get(key) or 0))
            except (TypeError, ValueError, OverflowError):
                count = 0
            if count > 0:
                confirmed = True
                counts.append(count)
                evidence.append(f"{row.get('alert_id')}: explicit {key}={count}")
    return ("Confirmed" if confirmed else "No Evidence", max(counts, default=0), evidence)


def _asset_rows(profile: dict[str, Any], hosts: list[str], rows: list[dict[str, Any]], baseline: bool) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    """Resolve known inventory assets and add transparent per-case estimated assets when missing."""
    existing = [dict(item) for item in (profile.get("assets") or []) if isinstance(item, dict)]
    by_alias: dict[str, dict[str, Any]] = {}
    for asset in existing:
        for alias in (asset.get("asset_id"), asset.get("hostname"), asset.get("name")):
            if alias:
                by_alias[str(alias).strip().casefold()] = asset
    behaviour = _behaviour_groups(rows)
    severity = max((_SEVERITY.get(str(row.get("severity") or row.get("severity_hint") or "low").casefold(), 1) for row in rows), default=1)
    critical_terms = ("prod", "production", "database", "db-", "domain controller", "dc-", "finance", "erp", "core")
    estimated_assets: list[dict[str, Any]] = []
    asset_ids: list[str] = []
    for host in hosts:
        match = by_alias.get(host.casefold())
        if match:
            asset_id = str(match.get("asset_id") or host)
            if asset_id not in asset_ids:
                asset_ids.append(asset_id)
            continue
        asset_id = host
        if asset_id in asset_ids:
            continue
        is_critical = any(term in host.casefold() for term in critical_terms)
        tier = "Critical" if is_critical else "High" if severity >= 3 else "Medium"
        base_hourly = _number((profile.get("corporate_finance") or {}).get("hourly_downtime_loss_rate"))
        if base_hourly <= 0:
            revenue = _number((profile.get("corporate_finance") or {}).get("annual_revenue"))
            base_hourly = revenue / 250.0 / 8.0 * 0.30 if revenue else 100.0
        tier_factor = {"Critical": 1.0, "High": 0.65, "Medium": 0.35}[tier]
        is_compromised = bool(behaviour.intersection({"malware execution", "integrity modification", "privilege escalation"}))
        asset = {
            "asset_id": asset_id,
            "hostname": host,
            "criticality_tier": tier,
            "materiality_weight": {"Critical": 1.35, "High": 1.15, "Medium": 1.0}[tier],
            "business_process": "Inferred business service; mapping not verified",
            "hourly_loss_rates": {
                "1h": round(base_hourly * tier_factor, 2),
                "4h": round(base_hourly * tier_factor * 1.10, 2),
                "8h": round(base_hourly * tier_factor * 1.20, 2),
                "24h": round(base_hourly * tier_factor * 1.35, 2),
            },
            "operational_state_weights": {"outage": 1.0, "degraded": 0.5, "failover": 0.35},
            "rto_hours": 0, "rpo_hours": 0, "mtd_hours": 0,
            "replacement_value": 0,
            "standard_restoration_cost": round(_number((profile.get("response_legal_sla") or {}).get("internal_it_overtime_rate"), 35) * 24, 2) if is_compromised else 0,
            "emergency_cloud_hourly_rate": 0,
            "asset_source": "System-generated estimate from affected host telemetry; not a verified asset register entry",
            "stores_pii": None,
            "max_records": 0,
        }
        existing.append(asset)
        estimated_assets.append(asset)
        asset_ids.append(asset_id)
    return existing, asset_ids, estimated_assets


def _make_baseline(company: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Generate illustrative assumptions without asserting actual company financial data."""
    profile = copy.deepcopy(DEFAULT_COMPANY_PROFILE)
    employees = int(_number(company.get("employee_count"), 0))
    known_employee_count = employees > 0
    employees = employees if known_employee_count else 100
    currency = str(company.get("currency") or "USD").upper()
    annual_revenue = float(employees) * 150000.0
    profile["company_profile"].update({
        "industry_sector": str(company.get("industry_sector") or "Unspecified"),
        "jurisdiction": str(company.get("jurisdiction") or "Not specified"),
        "currency": currency,
        "fiscal_year": int(_number(company.get("fiscal_year"), datetime.now(timezone.utc).year)),
        "employee_count": employees,
        "data_status": "Illustrative, not verified",
    })
    profile["corporate_finance"].update({
        "annual_revenue": annual_revenue,
        "operating_days_per_year": 250,
        "contribution_margin_pct": 0.30,
        "variable_cost_pct": 0.70,
        "blended_hourly_labor_rate": 35.0,
        "hourly_downtime_loss_rate": annual_revenue / 250.0 / 8.0 * 0.30,
    })
    profile["response_legal_sla"].update({
        "internal_it_overtime_rate": 35.0,
        "external_dfir_hourly_rate": 175.0,
        "external_legal_hourly_rate": 225.0,
        "cost_per_record": 25.0,
    })
    # A generated baseline must never fabricate an insurance policy or recovery.
    profile["cyber_insurance"].update({
        "policy_active": False,
        "aggregate_limit": 0,
        "retention_deductible": 0,
        "sublimit_forensics": 0,
        "sublimit_notification": 0,
        "coinsurance_pct": 0,
        "coverage_exclusions": [],
    })
    profile["assets"] = []
    profile["business_units"] = []
    profile["financial_assessment"]["uncertainty"].update({
        "distribution_type": "triangular",
        "simulation_iterations": 10000,
    })
    assumptions = {
        "label": BASELINE_LABEL,
        "company_employee_count": int(_number(company.get("employee_count"), 0)) if known_employee_count else None,
        "employee_count_used": employees,
        "employee_count_source": "Company metadata" if known_employee_count else "Illustrative default of 100 employees",
        "annual_revenue_assumption": "employee_count_used × 150,000 currency units; illustrative proxy only",
        "blended_hourly_labor_rate": 35.0,
        "external_dfir_hourly_rate": 175.0,
        "external_legal_hourly_rate": 225.0,
        "cost_per_record": 25.0,
        "downtime_rate_assumption": "Illustrative annual revenue × 30% contribution margin ÷ 250 operating days ÷ 8 hours",
        "insurance_assumption": "No policy assumed; insurance recovery is zero until policy information is supplied by the organization",
        "currency_assumption": f"Amounts use company-configured currency {currency}; no currency conversion is performed",
        "asset_assumption": "Affected hosts not found in an asset register are modelled as estimated assets for scenario BIA only",
        "uncertainty_assumption": "FAIR ranges use configured minimum/most-likely/maximum factors from the project profile",
    }
    return profile, assumptions


def _deep_default_merge(base: dict[str, Any], supplied: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in (supplied or {}).items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_default_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _load_context(case_id: str) -> dict[str, Any] | None:
    conn = get_connection()
    try:
        case_row = conn.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not case_row or not case_row["company_id"]:
            return None
        company_id = str(case_row["company_id"])
        company_row = conn.execute("SELECT * FROM companies WHERE company_id=? AND is_active=1", (company_id,)).fetchone()
        if not company_row:
            return None
        alerts = conn.execute(
            "SELECT a.*,ca.linked_at FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.alert_id "
            "WHERE ca.case_id=? AND ca.unlinked_at IS NULL AND a.company_id=? ORDER BY a.timestamp,a.alert_id",
            (case_id, company_id),
        ).fetchall()
        profile_row = conn.execute(
            "SELECT profile_json,source_file,updated_at,updated_by FROM company_financial_profiles WHERE company_id=?",
            (company_id,),
        ).fetchone()
        workflow_row = conn.execute(
            "SELECT case_id,company_id,status,requested_at,requested_by,dataset_version_id,"
            "calculation_completed_at,last_error,updated_at FROM case_financial_workflow WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        dataset_version_row = None
        if workflow_row and workflow_row["dataset_version_id"]:
            dataset_version_row = conn.execute(
                "SELECT dataset_version_id,version_number,source_type,source_file,profile_json,dataset_hash,"
                "currency,submitted_by,submitted_at FROM company_financial_dataset_versions "
                "WHERE dataset_version_id=? AND company_id=?",
                (workflow_row["dataset_version_id"], company_id),
            ).fetchone()
            # Use the exact version submitted for this case rather than whatever
            # dataset happens to be current in the company-wide profile table.
            if dataset_version_row:
                profile_row = {
                    "profile_json": dataset_version_row["profile_json"],
                    "source_file": dataset_version_row["source_file"],
                    "updated_at": dataset_version_row["submitted_at"],
                    "updated_by": dataset_version_row["submitted_by"],
                    "dataset_version_id": dataset_version_row["dataset_version_id"],
                    "version_number": dataset_version_row["version_number"],
                    "source_type": dataset_version_row["source_type"],
                    "dataset_hash": dataset_version_row["dataset_hash"],
                    "currency": dataset_version_row["currency"],
                }
        incident_row = conn.execute("SELECT inputs_json,updated_at FROM incident_cost_inputs WHERE case_id=?", (case_id,)).fetchone()
        expense_row = conn.execute(
            "SELECT inputs_json,updated_at FROM company_incident_financial_inputs WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        selected_timeline = conn.execute(
            "SELECT event_type,description,created_at FROM case_timeline WHERE case_id=? "
            "AND event_type IN ('Case status changed','Alert linked','Alert unlinked','Case created') ORDER BY created_at,event_id",
            (case_id,),
        ).fetchall()
        return {
            "case": dict(case_row),
            "company": dict(company_row),
            "alerts": [_normalize_payload(dict(row)) for row in alerts],
            "profile_row": dict(profile_row) if profile_row else None,
            "profile": _json(profile_row["profile_json"], {}) if profile_row else None,
            "financial_workflow": dict(workflow_row) if workflow_row else None,
            "dataset_version": dict(dataset_version_row) if dataset_version_row else None,
            "incident_facts": _json(incident_row["inputs_json"], {}) if incident_row else {},
            "incident_facts_updated_at": incident_row["updated_at"] if incident_row else None,
            "company_expenses": _json(expense_row["inputs_json"], {}) if expense_row else {},
            "company_expenses_updated_at": expense_row["updated_at"] if expense_row else None,
            "timeline": [dict(row) for row in selected_timeline],
        }
    finally:
        conn.close()


def _asset_inventory_lookup(profile: dict[str, Any]) -> dict[str, dict[str, Any]]:
    output: dict[str, dict[str, Any]] = {}
    for item in profile.get("assets", []) or []:
        if not isinstance(item, dict):
            continue
        for alias in (item.get("asset_id"), item.get("hostname"), item.get("name")):
            if alias:
                output[str(alias).strip().casefold()] = item
    return output


def _extract_hostnames(rows: list[dict[str, Any]]) -> list[str]:
    hosts: list[str] = []
    for row in rows:
        for key in ("host", "hostname", "computer", "computer_name", "device_name", "target_host", "asset_id", "asset"):
            value = str(row.get(key) or "").strip()
            if value and value.casefold() not in {"unknown", "none", "null", "n/a", "-"} and value not in hosts:
                hosts.append(value)
    return hosts[:50]


def _source_category(rows: list[dict[str, Any]], behaviours: set[str]) -> tuple[str, str]:
    sources = " ".join(str(row.get("source") or row.get("vendor") or "") for row in rows).casefold()
    source_ips = list(dict.fromkeys(str(row.get("source_ip") or "").strip() for row in rows if str(row.get("source_ip") or "").strip()))
    if any(term in sources for term in ("supplier", "vendor", "third party", "integration")):
        return "Third-party or integration source indicated by telemetry; actor identity unknown", "Third-party source category"
    public_ip = False
    private_ip = False
    for value in source_ips:
        try:
            ip = ipaddress.ip_address(value)
            public_ip = public_ip or ip.is_global
            private_ip = private_ip or (ip.is_private or ip.is_loopback or ip.is_link_local)
        except ValueError:
            continue
    if public_ip:
        return "External source IP observed; attribution is not established", "External source category; un-attributed"
    if "authentication" in behaviours or "privilege escalation" in behaviours:
        return "Potentially compromised or misused account; account holder / actor not established", "Account-based threat source category"
    if private_ip:
        return "Private or internal source address observed; origin and actor remain unverified", "Internal-network source category; un-attributed"
    return "Unknown threat source; available evidence does not support attribution", "Unknown"


def _risk_band(score: int) -> str:
    if score >= 17:
        return "Critical"
    if score >= 10:
        return "High"
    if score >= 5:
        return "Moderate"
    return "Low"


def _assess_nist(context: dict[str, Any]) -> dict[str, Any]:
    case = context["case"]
    rows = context["alerts"]
    behaviours = _behaviour_groups(rows)
    hosts = _extract_hostnames(rows)
    exposure_status, exposed_records, exposure_evidence = _confirmed_exposure(rows)
    source_description, actor_category = _source_category(rows, behaviours)
    true_positive = sum(str(row.get("classification") or "").casefold() == "true positive" for row in rows)
    false_positive = sum(str(row.get("classification") or "").casefold() == "false positive" for row in rows)
    needs_review = sum(str(row.get("classification") or "").casefold() == "needs review" for row in rows)
    actionable = true_positive + 0.35 * needs_review
    timestamps = [_parse_dt(row.get("timestamp")) for row in rows]
    timestamps = [stamp for stamp in timestamps if stamp]
    span_hours = (max(timestamps) - min(timestamps)).total_seconds() / 3600 if len(timestamps) > 1 else 0.0
    playbook_confidence = [_number(row.get("automation_confidence")) for row in rows if row.get("automation_confidence") is not None]
    mean_confidence = sum(playbook_confidence) / len(playbook_confidence) if playbook_confidence else 0.0
    evidence_completeness = sum(bool(row.get("alert_id") and (row.get("timestamp") or row.get("created_at")) and (row.get("event_type") or row.get("title") or row.get("description"))) for row in rows)
    evidence_ratio = evidence_completeness / max(1, len(rows))

    # NIST SP 800-30 qualitative likelihood is context-derived, not severity-only.
    likelihood_score = 1
    if true_positive:
        likelihood_score += 1
    if true_positive >= 3:
        likelihood_score += 1
    if len(behaviours) >= 2:
        likelihood_score += 1
    if len(rows) >= 4 and (span_hours >= 0.25 or not timestamps):
        likelihood_score += 1
    if true_positive and mean_confidence >= 0.85 and len(behaviours) >= 2:
        likelihood_score += 1
    likelihood_score = max(1, min(5, likelihood_score))
    likelihood_labels = {1: "Very Low", 2: "Low", 3: "Moderate", 4: "High", 5: "Very High"}

    combined = " ".join(_alert_text(row) for row in rows)
    c_score = 1
    i_score = 1
    a_score = 1
    if "data access" in behaviours:
        c_score = 4
    if "data exfiltration" in behaviours:
        c_score = 5 if exposure_status == "Confirmed" else 4
    if "privilege escalation" in behaviours or "malware execution" in behaviours or "integrity modification" in behaviours:
        i_score = 4
    if "availability disruption" in behaviours:
        a_score = 5 if "ransomware" in combined or "denial of service" in combined else 4
    # NIST risk is deliberately independent from the private Organization
    # financial dataset. Only evidence in this incident is used here; verified
    # asset-financial assumptions are consumed later by the gated finance engine.
    inventory = _asset_inventory_lookup({"assets": []})
    criticality_scores = []
    for host in hosts:
        asset = inventory.get(host.casefold())
        if asset:
            tier = str(asset.get("criticality_tier") or "").casefold()
            criticality_scores.append({"critical": 5, "high": 4, "medium": 3, "low": 2}.get(tier, 2))
    asset_impact = max(criticality_scores, default=2 if not hosts else 3)
    if len(hosts) >= 5:
        asset_impact = min(5, asset_impact + 1)
    business_score = max(asset_impact, 3 if actionable > 0 else 2)
    impact_score = max(c_score, i_score, a_score, business_score)
    risk_score = likelihood_score * impact_score
    risk_level = _risk_band(risk_score)

    if not rows:
        evidence_confidence = "Low"
    elif evidence_ratio >= 0.9 and mean_confidence >= 0.8 and (true_positive or behaviours):
        evidence_confidence = "High"
    elif evidence_ratio >= 0.6 and (true_positive or behaviours):
        evidence_confidence = "Moderate"
    else:
        evidence_confidence = "Low"

    event_names = list(dict.fromkeys(str(row.get("event_type") or row.get("title") or row.get("category") or "Security activity") for row in rows))
    playbooks = list(dict.fromkeys(str(row.get("automation_playbook") or "") for row in rows if row.get("automation_playbook")))
    sources = list(dict.fromkeys(str(row.get("source") or "") for row in rows if row.get("source")))
    evidence_refs = []
    for row in rows:
        evidence_refs.append({
            "alert_id": str(row.get("source_alert_id") or row.get("alert_id") or ""),
            "timestamp": row.get("timestamp") or row.get("created_at"),
            "classification": row.get("classification") or "Needs Review",
            "severity": row.get("severity") or row.get("severity_hint") or "Unknown",
            "event": row.get("event_type") or row.get("title") or row.get("category") or "Unknown",
            "playbook": row.get("automation_playbook") or "Not recorded",
            "playbook_disposition": row.get("automation_disposition") or "Not recorded",
            "playbook_confidence": row.get("automation_confidence"),
            "evidence": _json(row.get("automation_evidence_json"), row.get("automation_evidence", [])),
        })

    vulnerability_indicators = []
    for behaviour, text in (
        ("authentication", "Authentication / credential-protection weakness is suspected from observed authentication activity; not verified."),
        ("privilege escalation", "Privilege management or privilege-boundary weakness is suspected; not verified."),
        ("malware execution", "Endpoint protection or execution-control weakness is suspected from malware-like activity; not verified."),
        ("lateral movement", "Network segmentation or remote-administration control weakness is suspected; not verified."),
        ("data access", "Access-control or data-governance weakness is suspected from data-access telemetry; not verified."),
        ("availability disruption", "Resilience or availability-control weakness is suspected; not verified."),
    ):
        if behaviour in behaviours:
            vulnerability_indicators.append({"indicator": text, "status": "Suspected; unverified", "evidence_behaviour": behaviour})
    if not vulnerability_indicators:
        vulnerability_indicators.append({"indicator": "No specific vulnerability or control weakness established by the available alert evidence.", "status": "Unknown"})

    objectives = []
    if c_score >= 4:
        objectives.append("Access or obtain sensitive information")
    if i_score >= 4:
        objectives.append("Modify systems, data, or security privileges")
    if a_score >= 4:
        objectives.append("Disrupt service availability")
    if not objectives:
        objectives.append("Objective cannot be determined from current evidence")
    impact_summary = (
        f"Confidentiality {c_score}/5; Integrity {i_score}/5; Availability {a_score}/5; "
        f"business / asset consequence {business_score}/5. Potential impact is assessed from observed behaviours and inventory context."
    )
    likelihood_reason = (
        f"Likelihood score {likelihood_score}/5 considers {true_positive} True Positive, {needs_review} Needs Review, "
        f"{false_positive} False Positive alert(s), {len(behaviours)} distinct observed behaviour group(s), "
        f"{len(rows)} linked alert(s), observed time span {span_hours:.2f} hours, and mean playbook confidence {mean_confidence:.2f}."
    )
    risk_reason = (
        f"Project risk matrix: likelihood {likelihood_score}/5 × impact {impact_score}/5 = {risk_score}/25, "
        f"classified {risk_level}. This is a documented project implementation of the NIST SP 800-30 Rev. 1 "
        "likelihood-impact risk determination approach; the numeric scale and thresholds are project-defined."
    )
    recommendations = []
    if "authentication" in behaviours:
        recommendations.append("Review affected account authentication, revoke suspicious sessions, and validate MFA and credential-reset telemetry.")
    if "privilege escalation" in behaviours:
        recommendations.append("Review privileged-account changes and confirm least-privilege boundaries using identity and host audit logs.")
    if "malware execution" in behaviours:
        recommendations.append("Isolate affected endpoints where operationally approved and review endpoint detection and response evidence.")
    if "lateral movement" in behaviours:
        recommendations.append("Review east-west traffic and remote administration paths; validate segmentation and service-account use.")
    if "data access" in behaviours or "data exfiltration" in behaviours:
        recommendations.append("Preserve database, file-access, and egress logs; do not treat suspicious access as confirmed exfiltration without direct evidence.")
    if "availability disruption" in behaviours:
        recommendations.append("Check service health, failover state, and recovery telemetry for the affected business service.")
    if not recommendations:
        recommendations.append("Continue evidence collection and validate the alert context before changing incident disposition.")

    threat_event = ", ".join(event_names[:5]) if event_names else "No linked security alerts; insufficient evidence for a specific threat event"
    if hosts:
        threat_event += "; affected host/asset indicators: " + ", ".join(hosts[:8])
    if timestamps:
        threat_event += f"; observed alert window: {min(timestamps).isoformat()} to {max(timestamps).isoformat()}"
    else:
        threat_event += "; event timestamps unavailable or unverified"

    safe_summary = (
        f"Automated incident assessment for {case.get('title') or case.get('case_id')}: {risk_level} inherent risk "
        f"({likelihood_labels[likelihood_score]} likelihood, {impact_score}/5 impact) based on {len(rows)} linked alert(s). "
        "This assessment is system-generated and should be interpreted with its evidence confidence and assumptions."
    )
    technical = (
        f"Observed behaviour groups: {', '.join(sorted(behaviours)) or 'none classified'}. "
        f"Playbooks: {', '.join(playbooks) or 'none recorded'}. "
        f"Source products: {', '.join(sources) or 'not recorded'}. "
        f"Exposure: {exposure_status}; confirmed records: {exposed_records}. "
        f"Attribution: {source_description}."
    )
    return {
        "methodology_version": NIST_METHODOLOGY_VERSION,
        "threat_source": source_description,
        "threat_actor_category": actor_category,
        "threat_event": threat_event,
        "threat_objectives": objectives,
        "attack_behaviours": sorted(behaviours),
        "attack_technique_ids": [],
        "attack_technique_note": "No ATT&CK technique identifier is asserted unless it is explicitly present in the source telemetry/playbook evidence.",
        "vulnerability_indicators": vulnerability_indicators,
        "predisposing_conditions": [
            "Affected asset criticality is taken from the organization inventory when a matching asset exists; otherwise asset criticality is estimated.",
            "Preventive and detective control effectiveness is unknown because no verified control-effectiveness telemetry was supplied.",
        ],
        "affected_assets": hosts,
        "exposure_status": exposure_status,
        "confirmed_exposed_records": exposed_records,
        "exposure_evidence": exposure_evidence,
        "likelihood": likelihood_labels[likelihood_score],
        "likelihood_score": likelihood_score,
        "likelihood_reason": likelihood_reason,
        "impact_score": impact_score,
        "impact_dimensions": {"confidentiality": c_score, "integrity": i_score, "availability": a_score, "business_and_asset": business_score},
        "impact_summary": impact_summary,
        "inherent_risk_score": risk_score,
        "inherent_risk": risk_level,
        "residual_risk_score": None,
        "residual_risk": "Not calculated — control effectiveness is unknown",
        "control_effectiveness_status": "Unknown",
        "confidence_level": evidence_confidence,
        "confidence_basis": {
            "evidence_completeness_ratio": round(evidence_ratio, 3),
            "mean_playbook_confidence": round(mean_confidence, 3),
            "linked_alert_count": len(rows),
            "true_positive_count": true_positive,
            "needs_review_count": needs_review,
            "false_positive_count": false_positive,
        },
        "risk_explanation": risk_reason,
        "recommended_actions": recommendations,
        "threat_timeline": [
            {"alert_id": row.get("source_alert_id") or row.get("alert_id"), "timestamp": row.get("timestamp") or row.get("created_at"), "event": row.get("event_type") or row.get("title"), "severity": row.get("severity") or row.get("severity_hint"), "classification": row.get("classification")}
            for row in rows
        ],
        "evidence_references": evidence_refs,
        "auto_alert_count": len(rows),
        "auto_threat_source": source_description,
        "auto_threat_event": threat_event,
        "auto_affected_assets": hosts,
        "likelihood_label": likelihood_labels[likelihood_score],
        "overall_risk": risk_level,
        "approved_summary": safe_summary,
        "technical_findings": technical,
        "confirmed_incident": bool(true_positive > 0),
    }


def _financial_facts(context: dict[str, Any], risk: dict[str, Any], asset_ids: list[str], profile: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    rows = context["alerts"]
    # Legacy analyst-entered cost forms are deliberately not calculation inputs.
    # Operational duration is only inferred from alert telemetry and system rules.
    legacy: dict[str, Any] = {}
    behaviours = _behaviour_groups(rows)
    true_positive = sum(str(row.get("classification") or "").casefold() == "true positive" for row in rows)
    needs_review = sum(str(row.get("classification") or "").casefold() == "needs review" for row in rows)
    actionable = max(0.0, true_positive + 0.35 * needs_review)
    compromised = bool(behaviours.intersection({"malware execution", "integrity modification", "privilege escalation"}))
    confirmed_records = int(risk.get("confirmed_exposed_records") or 0) if risk.get("exposure_status") == "Confirmed" else 0

    # Preserve non-zero historic SOC facts as evidence, but fill all missing inputs
    # from bounded local estimates. The assessment never requires a manual form.
    internal_hours = _number(legacy.get("internal_overtime_hours"))
    if internal_hours <= 0 and actionable > 0:
        internal_hours = min(40.0, max(0.5, actionable * 0.75))
    dfir_hours = _number(legacy.get("external_dfir_hours"))
    if dfir_hours <= 0 and (compromised or "command and control" in behaviours or "lateral movement" in behaviours):
        dfir_hours = min(40.0, max(1.0, actionable * 1.25))
    elif dfir_hours <= 0 and true_positive:
        dfir_hours = min(8.0, true_positive * 0.5)
    legal_hours = _number(legacy.get("legal_hours"))
    if legal_hours <= 0 and risk.get("exposure_status") == "Confirmed":
        legal_hours = 1.0

    downtime = _number(legacy.get("downtime_hours"))
    degraded = _number(legacy.get("degraded_hours"))
    failover = _number(legacy.get("cloud_failover_hours"))
    if sum(value > 0 for value in (downtime, degraded, failover)) > 1 and not legacy.get("non_overlapping_states_confirmed"):
        # Existing historic durations without a non-overlap attestation are not
        # combined. Keep the largest observed duration to avoid double counting.
        durations = {"downtime_hours": downtime, "degraded_hours": degraded, "cloud_failover_hours": failover}
        selected = max(durations, key=durations.get)
        for key in durations:
            if key != selected:
                durations[key] = 0.0
        downtime, degraded, failover = durations["downtime_hours"], durations["degraded_hours"], durations["cloud_failover_hours"]

    raw_restore_ids = legacy.get("restore_asset_ids") or []
    raw_replace_ids = legacy.get("replace_asset_ids") or []
    if isinstance(raw_restore_ids, str):
        raw_restore_ids = [raw_restore_ids]
    if isinstance(raw_replace_ids, str):
        raw_replace_ids = [raw_replace_ids]
    restore_ids = [value for value in raw_restore_ids if value in asset_ids]
    if not restore_ids and compromised:
        restore_ids = list(asset_ids)
    replace_ids = [value for value in raw_replace_ids if value in asset_ids]
    facts = {
        "downtime_hours": downtime,
        "degraded_hours": degraded,
        "cloud_failover_hours": failover,
        "internal_overtime_hours": internal_hours,
        "external_dfir_hours": dfir_hours,
        "legal_hours": legal_hours,
        "data_loss_hours": _number(legacy.get("data_loss_hours")),
        "exposure_status": risk.get("exposure_status", "No Evidence"),
        "confirmed_exposed_records": confirmed_records,
        "restore_asset_ids": restore_ids,
        "replace_asset_ids": replace_ids,
        "non_overlapping_states_confirmed": True,
        "confirmed_sla_penalties": _number(legacy.get("confirmed_sla_penalties")),
        "confirmed_sla_rebates": _number(legacy.get("confirmed_sla_rebates")),
        "confirmed_regulatory_fine": _number(legacy.get("confirmed_regulatory_fine")),
        "expedited_logistics_cost": _number(legacy.get("expedited_logistics_cost")),
    }
    source_map = {
        "internal_overtime_hours": "Existing incident fact" if _number(legacy.get("internal_overtime_hours")) > 0 else "System estimate: 0.75 internal labour hour per actionable alert; 0.5-hour minimum",
        "external_dfir_hours": "Existing incident fact" if _number(legacy.get("external_dfir_hours")) > 0 else "System estimate from malware, command-and-control, lateral-movement, privilege, or true-positive indicators",
        "legal_hours": "Existing incident fact" if _number(legacy.get("legal_hours")) > 0 else "One-hour estimate only when exposure evidence is explicitly confirmed" if legal_hours else "Unknown / no legal effort evidence",
        "downtime_hours": "Existing incident fact" if _number(legacy.get("downtime_hours")) > 0 else "No observed downtime evidence; zero actual downtime assumed",
        "bia_time_scenarios": "System-generated hypothetical full-outage scenarios at +1h, +4h, +8h and +24h using affected-asset loss curves; not confirmed downtime and excluded from gross incident loss",
        "confirmed_exposed_records": "Explicit alert telemetry" if confirmed_records else "Unknown; confirmed count remains zero",
        "recovery_cost": "Estimated asset restoration cost only for malware, integrity modification, or privilege-compromise affected assets" if restore_ids else "No confirmed restoration/replacement event; zero actual recovery cost assumed",
    }
    facts_meta = {
        "facts_status": {key: ("Confirmed" if source.startswith("Existing incident fact") or source == "Explicit alert telemetry" else "Estimated" if "estimate" in source.lower() or "scenario" in source.lower() else "Unknown") for key, source in source_map.items()},
        "data_sources": source_map,
        "assumptions": [
            "Open-case elapsed time is not treated as business downtime.",
            "BIA +1h, +4h, +8h and +24h values are hypothetical full-outage scenarios, not observed downtime and not included in Cost-Based Accounting gross loss.",
            "Suspicious database or file access alone does not establish data exfiltration or exposed record counts.",
            "No unverified regulatory fine, SLA penalty, customer compensation, legal claim, or insurance settlement is assumed.",
            "Asset restoration is estimated only for hosts associated with malware, integrity-modification, or privilege-compromise indicators.",
            "Legacy manual incident-cost entries, company expense overrides, and user-entered calculation overrides are not consumed by this automated engine.",
        ],
    }
    return facts, facts_meta


def _load_company_expenses(context: dict[str, Any]) -> dict[str, Any]:
    """Disable legacy manual expense/override inputs in automated incident runs."""
    return {}


def _build_financial_result(context: dict[str, Any], risk: dict[str, Any], input_hash: str) -> tuple[dict[str, Any], dict[str, Any]]:
    company = context["company"]
    profile_row = context.get("profile_row")
    supplied_profile = context.get("profile")
    if not supplied_profile or not context.get("dataset_version"):
        raise ValueError("An Organization-submitted financial dataset version is required before calculation.")
    baseline_assumptions: dict[str, Any] = {}
    profile = json.loads(json.dumps(supplied_profile))
    profile_source = "Organization-generated illustrative dataset" if context["dataset_version"].get("source_type") == "generated" else "Organization-uploaded financial dataset"
    source_file = str(profile_row.get("source_file") or "Organization financial profile")
    generated_only = context["dataset_version"].get("source_type") == "generated"
    insurance = profile.get("cyber_insurance") or {}
    verification_status = str(insurance.get("verification_status") or "").strip().casefold()
    verification_reference = str(
        insurance.get("verification_reference") or insurance.get("policy_evidence_reference") or ""
    ).strip()
    insurance_verified = verification_status in {"verified", "confirmed"} and bool(verification_reference)
    if generated_only or not insurance_verified:
        profile.setdefault("cyber_insurance", {}).update({
            "policy_active": False, "aggregate_limit": 0, "retention_deductible": 0,
            "sublimit_forensics": 0, "sublimit_notification": 0,
        })
        insurance_status = "Policy information not verified; no recovery assumed"
    else:
        profile["cyber_insurance"]["policy_active"] = bool(insurance.get("policy_active"))
        insurance_status = "Verified policy evidence supplied"
    baseline_label = BASELINE_LABEL if generated_only else "ORGANIZATION-SUPPLIED FINANCIAL DATA — NOT INDEPENDENTLY VERIFIED"
    profile_version = _stable_hash({
        "profile": supplied_profile,
        "dataset_hash": context["dataset_version"].get("dataset_hash"),
        "dataset_version_id": context["dataset_version"].get("dataset_version_id"),
    })

    hosts = risk.get("affected_assets") or []
    asset_inventory, affected_asset_ids, estimated_assets = _asset_rows(profile, hosts, context["alerts"], baseline=(baseline_label == BASELINE_LABEL))
    profile["assets"] = asset_inventory
    facts, facts_meta = _financial_facts(context, risk, affected_asset_ids, profile)
    expenses = _load_company_expenses(context)
    # When using an illustrative baseline, insurance is always inactive unless a
    # separate organization-owned, non-generated profile provides policy details.
    components = calculate_per_incident_components(facts, profile, affected_asset_ids, company_expenses=expenses)
    financial_config = profile.get("financial_assessment", {}) or {}
    materiality_config = financial_config.get("materiality", {}) or {}
    aggregation_window = int(_number(materiality_config.get("aggregation_window_hours"), 168))
    related_loss = _related_incident_loss(str(context["case"]["case_id"]), str(company["company_id"]), aggregation_window)
    five_methods = calculate_five_methods(
        categories=components["categories"],
        component_breakdown=components["metadata"].get("component_breakdown", {}),
        facts=facts,
        profile=profile,
        company_expenses=expenses,
        affected_asset_ids=affected_asset_ids,
        gross_incident_loss=components["gross_incident_loss"],
        deductible=components["metadata"].get("policy_deductible", 0),
        insurance_recovery=components["insurance_recovery"],
        net_company_loss=components["net_company_loss"],
        related_incident_loss=related_loss,
    )
    currency = str((profile.get("company_profile") or {}).get("currency") or company.get("currency") or "USD").upper()
    profile_data_hash = profile_version
    assessment_version = f"{METHODOLOGY_VERSION}-{profile_data_hash[:12]}-{input_hash[:12]}"
    financial_confidence = "Low" if baseline_label == BASELINE_LABEL else ("Moderate" if facts_meta["facts_status"] else "Moderate")
    potential_exposure = None
    if risk.get("exposure_status") != "Confirmed" and "data access" in _behaviour_groups(context["alerts"]):
        assets_by_alias = _asset_inventory_lookup(profile)
        possible_records = max((_number(assets_by_alias.get(str(host).casefold(), {}).get("max_records")) for host in hosts), default=0)
        record_cost = _number((profile.get("response_legal_sla") or {}).get("cost_per_record"))
        if possible_records > 0 and record_cost > 0:
            potential_exposure = {
                "status": "Scenario only — not confirmed exposure",
                "potential_records_scenario": int(possible_records),
                "potential_data_exposure_cost": round(possible_records * record_cost, 2),
                "inclusion_in_gross_loss": False,
            }

    metadata = dict(components.get("metadata") or {})
    case_started = _parse_dt(context["case"].get("created_at"))
    case_ended = _parse_dt(context["case"].get("closed_at"))
    lifecycle_hours = (
        round(max(0.0, (case_ended - case_started).total_seconds() / 3600.0), 3)
        if case_started and case_ended else None
    )
    metadata.update({
        "formula_notes": [
            "Gross incident loss is calculated from the automated workforce, evidence-supported downtime, incident-response, recovery, and confirmed data-exposure cost categories; legacy manual loss overrides and invoice uploads are not consumed.",
            "Workforce and response costs are estimated from incident telemetry and the active financial profile or the labelled system-generated baseline; estimated values are not verified payroll or invoice records.",
            "Cost-Based Accounting includes business downtime only where observed outage or service-disruption duration is evidenced. Open-case age and incident lifecycle duration are context only, not downtime.",
            "BIA time-horizon figures are hypothetical full-outage scenarios at +1h, +4h, +8h and +24h, independent of confirmed disruption duration; they are not added to gross loss.",
            "Recovery costs are estimated only for affected assets with relevant restoration or replacement indicators; an inferred asset or estimate is not a verified purchase or repair cost.",
            "Data exposure cost uses confirmed exposed-record evidence only. Suspicious access without confirmed exfiltration produces zero confirmed exposed records; any potential exposure scenario is separately labelled and excluded from gross loss.",
            "Insurance recovery is zero unless the organization profile includes an explicitly verified policy status and a policy evidence reference. No policy, deductible, limit, or settlement is invented.",
            "Net company loss equals gross incident loss minus eligible, verified insurance recovery. No annualized frequency multiplier is applied.",
            "BIA time scenarios use +1, +4, +8, and +24 hours. Actual-duration impact is based on observed disruption duration, not case age.",
            "FAIR loss magnitude is a single-incident minimum, most-likely, and maximum estimate; it is not multiplied by annual event frequency.",
            "FAIR-MAM materiality follows the model configured in this application and is not a universally standardized FAIR-MAM formula.",
            "Monte Carlo uses the application's configured distribution and random seed; identical incident inputs and configuration reproduce the same result.",
        ],
        "methodology_version": METHODOLOGY_VERSION,
        "automation_version": AUTOMATION_VERSION,
        "assessment_version": assessment_version,
        "dataset_version": profile_data_hash[:16],
        "dataset_version_id": context["dataset_version"].get("dataset_version_id"),
        "dataset_reference": source_file,
        "dataset_updated_at": profile_row.get("updated_at") if profile_row else None,
        "financial_baseline_label": baseline_label,
        "financial_profile_source": profile_source,
        "currency": currency,
        "input_hash": input_hash,
        "computed_at": utc_now(),
        "incident_lifecycle_context": {
            "start_timestamp": context["case"].get("created_at"),
            "end_timestamp": context["case"].get("closed_at"),
            "elapsed_hours": lifecycle_hours,
            "status": "Closed incident lifecycle" if lifecycle_hours is not None else "Open or end timestamp unavailable",
            "usage_note": "Case lifecycle elapsed time is contextual only and is not treated as service downtime without outage telemetry.",
        },
        "financial_confidence": financial_confidence,
        "facts_status": facts_meta["facts_status"],
        "data_sources": facts_meta["data_sources"],
        "assumptions": facts_meta["assumptions"] + list(baseline_assumptions.values()) if baseline_assumptions else facts_meta["assumptions"],
        "estimated_assets": [asset.get("asset_id") for asset in estimated_assets],
        "asset_evidence_status": "Inventory matched" if not estimated_assets else "Includes system-generated host-level asset estimates",
        "potential_exposure_scenario": potential_exposure,
        "insurance_status": insurance_status if supplied_profile else "No verified policy information; no insurance recovery assumed",
        "related_incident_loss_in_aggregation_window": related_loss,
        "assessment_methods": [
            "Cost-Based Accounting", "Business Impact Analysis (BIA)", "FAIR Loss Magnitude",
            "FAIR-MAM Materiality Assessment (project-configured model)", "Monte Carlo Simulation",
        ],
        "assessment_results": five_methods,
        "data_quality": {
            "confirmed_information": [key for key, status in facts_meta["facts_status"].items() if status == "Confirmed"],
            "estimated_information": [key for key, status in facts_meta["facts_status"].items() if status == "Estimated"],
            "unknown_information": [key for key, status in facts_meta["facts_status"].items() if status == "Unknown"],
        },
    })
    result = {
        "case_id": str(context["case"]["case_id"]),
        "company_id": str(company["company_id"]),
        "gross_incident_loss": components["gross_incident_loss"],
        "insurance_recovery": components["insurance_recovery"],
        "net_company_loss": components["net_company_loss"],
        "categories": components["categories"],
        "assessment_results": five_methods,
        "metadata": metadata,
        "computed_at": metadata["computed_at"],
    }
    return result, {"facts": facts, "facts_metadata": facts_meta, "profile": profile, "baseline_assumptions": baseline_assumptions, "profile_source": profile_source, "source_file": source_file, "profile_version": profile_version}


def _input_payload(context: dict[str, Any]) -> dict[str, Any]:
    case = context["case"]
    return {
        "automation_version": AUTOMATION_VERSION,
        "nist_methodology_version": NIST_METHODOLOGY_VERSION,
        "financial_methodology_version": METHODOLOGY_VERSION,
        "case": {key: case.get(key) for key in ("case_id", "company_id", "title", "description", "priority", "status", "created_at", "closed_at", "next_review_action", "containment_actions", "remediation_actions")},
        "alerts": [
            {key: row.get(key) for key in (
                "alert_id", "timestamp", "timestamp_valid", "title", "description", "source_ip",
                "destination_ip", "hostname", "host", "username", "category", "event_type",
                "severity", "severity_hint", "classification", "status", "source", "exposure_status",
                "original_data_json", "automation_disposition", "automation_playbook", "automation_findings",
                "automation_explanation", "automation_evidence_json", "automation_confidence", "automation_version",
                "linked_at",
            )}
            for row in context["alerts"]
        ],
        "company": {"company_id": context["company"].get("company_id")},
        # NIST risk assessment is deliberately independent from the Organization
        # financial dataset and mutable company financial metadata.
        # Legacy analyst-entered incident and company expense forms are intentionally ignored.
        "timeline": context.get("timeline"),
    }


def _already_current(
    case_id: str,
    company_id: str,
    risk_input_hash: str,
    financial_input_hash: str | None = None,
) -> bool:
    """Check NIST and financial freshness independently."""
    conn = get_connection()
    try:
        state = conn.execute(
            "SELECT input_hash,methodology_version FROM automated_case_assessments WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        risk = conn.execute(
            "SELECT assessment_input_hash,methodology_version FROM case_risk_assessments WHERE case_id=?",
            (case_id,),
        ).fetchone()
        risk_current = bool(
            state and risk
            and state["input_hash"] == risk_input_hash
            and risk["assessment_input_hash"] == risk_input_hash
            and state["methodology_version"] == AUTOMATION_VERSION
            and risk["methodology_version"] == NIST_METHODOLOGY_VERSION
        )
        if not risk_current:
            return False
        if financial_input_hash is None:
            # A case without an Organization-submitted dataset has no financial
            # calculation to complete; NIST may still be fully current.
            return True
        financial = conn.execute(
            "SELECT input_hash,methodology_version,metadata_json FROM financial_engine_results "
            "WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        if not financial or financial["input_hash"] != financial_input_hash:
            return False
        if financial["methodology_version"] != METHODOLOGY_VERSION:
            return False
        try:
            metadata = json.loads(financial["metadata_json"] or "{}")
        except (TypeError, ValueError, json.JSONDecodeError):
            return False
        return bool(metadata.get("dataset_version_id"))
    finally:
        conn.close()


def _persist(
    context: dict[str, Any],
    risk_input_hash: str,
    risk: dict[str, Any],
    financial: dict[str, Any] | None = None,
    financial_context: dict[str, Any] | None = None,
    financial_input_hash: str | None = None,
) -> None:
    """Persist NIST independently; persist financial output only for an assigned dataset."""
    case = context["case"]
    company_id = str(context["company"]["company_id"])
    case_id = str(case["case_id"])
    now = utc_now()
    risk_details = dict(risk)
    risk_details.update({
        "automation_version": AUTOMATION_VERSION,
        "input_hash": risk_input_hash,
        "assessment_timestamp": now,
        "assessment_status": "Automatically generated",
        "control_effectiveness_status": "Unknown",
    })
    summary: dict[str, Any] = {
        "nist_risk": risk.get("inherent_risk"),
        "financial_status": "Awaiting Organization Dataset" if financial is None else "Financial Impact Ready",
    }
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO case_risk_assessments("
            "case_id,threat_source,threat_event,vulnerability,existing_controls,control_effectiveness,likelihood,"
            "adverse_impact,overall_risk,recommended_actions,approved_summary,technical_findings,affected_assets_json,"
            "confirmed_incident,auto_threat_source,auto_threat_event,auto_affected_assets_json,exposure_status,"
            "confirmed_exposed_records,auto_likelihood,auto_overall_risk,auto_control_effectiveness,auto_alert_count,"
            "updated_by,updated_at,automated_details_json,likelihood_score,impact_score,risk_score,confidence_level,"
            "residual_risk_score,control_effectiveness_status,assessment_input_hash,methodology_version) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(case_id) DO UPDATE SET "
            "threat_source=excluded.threat_source,threat_event=excluded.threat_event,vulnerability=excluded.vulnerability,"
            "existing_controls=excluded.existing_controls,control_effectiveness=excluded.control_effectiveness,"
            "likelihood=excluded.likelihood,adverse_impact=excluded.adverse_impact,overall_risk=excluded.overall_risk,"
            "recommended_actions=excluded.recommended_actions,approved_summary=excluded.approved_summary,"
            "technical_findings=excluded.technical_findings,affected_assets_json=excluded.affected_assets_json,"
            "confirmed_incident=excluded.confirmed_incident,auto_threat_source=excluded.auto_threat_source,"
            "auto_threat_event=excluded.auto_threat_event,auto_affected_assets_json=excluded.auto_affected_assets_json,"
            "exposure_status=excluded.exposure_status,confirmed_exposed_records=excluded.confirmed_exposed_records,"
            "auto_likelihood=excluded.auto_likelihood,auto_overall_risk=excluded.auto_overall_risk,"
            "auto_control_effectiveness=excluded.auto_control_effectiveness,auto_alert_count=excluded.auto_alert_count,"
            "updated_by=excluded.updated_by,updated_at=excluded.updated_at,automated_details_json=excluded.automated_details_json,"
            "likelihood_score=excluded.likelihood_score,impact_score=excluded.impact_score,risk_score=excluded.risk_score,"
            "confidence_level=excluded.confidence_level,residual_risk_score=excluded.residual_risk_score,"
            "control_effectiveness_status=excluded.control_effectiveness_status,assessment_input_hash=excluded.assessment_input_hash,"
            "methodology_version=excluded.methodology_version",
            (
                case_id, risk["threat_source"], risk["threat_event"],
                "; ".join(item["indicator"] for item in risk["vulnerability_indicators"]),
                "Control effectiveness unknown; no verified control evidence was supplied.",
                None, risk["likelihood"], risk["impact_summary"], risk["inherent_risk"],
                " ".join(risk["recommended_actions"]), risk["approved_summary"], risk["technical_findings"],
                json.dumps(risk["affected_assets"], ensure_ascii=False), 1 if risk["confirmed_incident"] else 0,
                risk["auto_threat_source"], risk["auto_threat_event"], json.dumps(risk["auto_affected_assets"], ensure_ascii=False),
                risk["exposure_status"], risk["confirmed_exposed_records"], risk["likelihood"], risk["inherent_risk"],
                0.0, risk["auto_alert_count"], "SYSTEM_AUTOMATION", now,
                json.dumps(risk_details, ensure_ascii=False), risk["likelihood_score"], risk["impact_score"],
                risk["inherent_risk_score"], risk["confidence_level"], None, "Unknown", risk_input_hash, NIST_METHODOLOGY_VERSION,
            ),
        )

        if financial is not None:
            financial_metadata = dict(financial["metadata"])
            version = context.get("dataset_version") or {}
            financial_metadata.update({
                "dataset_version_id": version.get("dataset_version_id"),
                "dataset_version_number": version.get("version_number"),
                "dataset_source": version.get("source_type"),
                "dataset_hash": version.get("dataset_hash"),
                "financial_workflow_status": "Financial Impact Ready",
            })
            categories = financial.get("categories") or {}
            summary.update({
                "gross_incident_loss": financial["gross_incident_loss"],
                "insurance_recovery": financial["insurance_recovery"],
                "net_company_loss": financial["net_company_loss"],
                "currency": financial_metadata.get("currency"),
                "financial_confidence": financial_metadata.get("financial_confidence"),
                "dataset_version_number": version.get("version_number"),
            })
            conn.execute(
                "INSERT INTO financial_engine_results("
                "case_id,company_id,gross_incident_loss,insurance_recovery,net_company_loss,annualized_loss_exposure,"
                "churn_npv,renewal_surcharge_3yr,recurrence_count,is_repeat,category_json,metadata_json,computed_at,input_hash,methodology_version) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET "
                "company_id=excluded.company_id,gross_incident_loss=excluded.gross_incident_loss,"
                "insurance_recovery=excluded.insurance_recovery,net_company_loss=excluded.net_company_loss,"
                "annualized_loss_exposure=0,churn_npv=0,renewal_surcharge_3yr=0,recurrence_count=0,is_repeat=0,"
                "category_json=excluded.category_json,metadata_json=excluded.metadata_json,computed_at=excluded.computed_at,"
                "input_hash=excluded.input_hash,methodology_version=excluded.methodology_version",
                (case_id, company_id, financial["gross_incident_loss"], financial["insurance_recovery"], financial["net_company_loss"],
                 0.0, 0.0, 0.0, 0, 0, json.dumps(categories, ensure_ascii=False), json.dumps(financial_metadata, ensure_ascii=False),
                 now, financial_input_hash or risk_input_hash, METHODOLOGY_VERSION),
            )
            conn.execute(
                "UPDATE case_financial_workflow SET status='Financial Impact Ready',calculation_completed_at=?,"
                "last_error='',updated_at=? WHERE case_id=? AND company_id=?",
                (now, now, case_id, company_id),
            )
            conn.execute(
                "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
                (case_id, "Financial impact calculation completed",
                 f"Five-method financial assessment completed using Organization dataset version {version.get('version_number')}; SOC view is read-only.",
                 "Financial Automation", now),
            )
        conn.execute(
            "INSERT INTO automated_case_assessments(case_id,company_id,input_hash,methodology_version,assessment_json,computed_at,status) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET company_id=excluded.company_id,input_hash=excluded.input_hash,"
            "methodology_version=excluded.methodology_version,assessment_json=excluded.assessment_json,computed_at=excluded.computed_at,status='Complete'",
            (case_id, company_id, risk_input_hash, AUTOMATION_VERSION, json.dumps(risk_details, ensure_ascii=False), now, "Complete"),
        )
        conn.execute(
            "INSERT INTO automated_recalculation_history(case_id,company_id,input_hash,methodology_version,reason,summary_json,computed_at,status) "
            "VALUES(?,?,?,?,?,?,?,?)",
            (case_id, company_id, risk_input_hash, AUTOMATION_VERSION,
             "NIST evidence refreshed" if financial is None else "NIST and Organization dataset-based financial assessment refreshed",
             json.dumps(summary, ensure_ascii=False), now, "Complete"),
        )
        action = "Automated NIST risk assessment generated" if financial is None else "Automated NIST and Organization financial assessment generated"
        details = f"Case {case_id}; risk input hash {risk_input_hash}; NIST {NIST_METHODOLOGY_VERSION}."
        if financial is not None:
            details += f" Financial methodology {METHODOLOGY_VERSION}; dataset version {context.get('dataset_version', {}).get('version_number')}."
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(NULL,?,?,?,?)",
            (company_id, action, details, now),
        )
        conn.execute(
            "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
            (case_id, "Automated NIST assessment recalculated",
             "NIST SP 800-30 risk assessment was refreshed independently of company financial data.",
             "SOC Automation", now),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def process_automated_assessments(
    case_id: str | None = None, force: bool = False, company_id: str | None = None,
) -> int:
    """Run NIST from incident evidence; run financial methods only after dataset submission."""
    conn = get_connection()
    try:
        if case_id:
            candidates = [str(case_id)]
        elif company_id:
            candidates = [str(row[0]) for row in conn.execute(
                "SELECT case_id FROM cases WHERE company_id=? ORDER BY created_at,case_id", (company_id,)
            ).fetchall()]
        else:
            candidates = [str(row[0]) for row in conn.execute(
                "SELECT case_id FROM cases WHERE company_id IS NOT NULL ORDER BY created_at,case_id"
            ).fetchall()]
    finally:
        conn.close()

    processed = 0
    for selected_case_id in candidates:
        try:
            context = _load_context(selected_case_id)
            if not context:
                continue
            risk_input_hash = _stable_hash(_input_payload(context))
            workflow = context.get("financial_workflow") or {}
            dataset_version = context.get("dataset_version") or {}
            financial_requested = bool(
                context["case"].get("approved_for_company")
                and workflow.get("dataset_version_id")
                and dataset_version.get("dataset_version_id")
            )
            financial_input_hash = None
            if financial_requested:
                financial_input_hash = _stable_hash({
                    "risk_input_hash": risk_input_hash,
                    "dataset_version_id": dataset_version.get("dataset_version_id"),
                    "dataset_hash": dataset_version.get("dataset_hash"),
                    "financial_methodology_version": METHODOLOGY_VERSION,
                })

            if not force and _already_current(
                selected_case_id, str(context["company"]["company_id"]),
                risk_input_hash, financial_input_hash,
            ):
                continue

            risk = _assess_nist(context)
            financial = None
            financial_context = None
            if financial_requested:
                update_conn = get_connection()
                try:
                    update_conn.execute(
                        "UPDATE case_financial_workflow SET status='Calculation In Progress',last_error='',updated_at=? "
                        "WHERE case_id=? AND company_id=?",
                        (utc_now(), selected_case_id, context["company"]["company_id"]),
                    )
                    update_conn.commit()
                finally:
                    update_conn.close()
                financial, financial_context = _build_financial_result(context, risk, financial_input_hash or risk_input_hash)

            _persist(
                context, risk_input_hash, risk, financial, financial_context,
                financial_input_hash=financial_input_hash,
            )
            processed += 1
        except Exception as exc:
            # Preserve NIST results and mark only the Organization financial request
            # as failed when a submitted dataset could not be processed.
            error_text = f"{type(exc).__name__}: {exc}"[:1200]
            conn = get_connection()
            try:
                workflow = conn.execute(
                    "SELECT company_id,dataset_version_id FROM case_financial_workflow WHERE case_id=?",
                    (selected_case_id,),
                ).fetchone()
                if workflow and workflow["dataset_version_id"]:
                    conn.execute(
                        "UPDATE case_financial_workflow SET status='Calculation Failed',last_error=?,updated_at=? WHERE case_id=?",
                        (error_text, utc_now(), selected_case_id),
                    )
                    conn.execute(
                        "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(NULL,?,?,?,?)",
                        (workflow["company_id"], "Financial assessment failed", f"Case {selected_case_id}: {error_text}", utc_now()),
                    )
                conn.execute(
                    "INSERT INTO automated_recalculation_history(case_id,company_id,input_hash,methodology_version,reason,summary_json,computed_at,status) "
                    "VALUES(?,?,?,?,?,?,?,?)",
                    (selected_case_id, workflow["company_id"] if workflow else None, "", AUTOMATION_VERSION,
                     f"Processing failed: {error_text}", "{}", utc_now(), "Failed"),
                )
                conn.commit()
            except Exception:
                conn.rollback()
            finally:
                conn.close()
    return processed


def get_automated_assessment_status(case_id: str, company_id: str) -> dict[str, Any] | None:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT input_hash,methodology_version,computed_at,status,assessment_json FROM automated_case_assessments WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        if not row:
            return None
        output = dict(row)
        output["assessment"] = _json(output.pop("assessment_json"), {})
        return output
    finally:
        conn.close()
