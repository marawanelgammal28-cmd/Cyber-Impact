"""Regression tests for Mamdani classification, persistent statistics and review SLAs."""
from __future__ import annotations

import json

import pytest

from modules import database, tenancy
from modules.fuzzy_logic import fuzzify, infer_classification
from modules.playbook_engine import CLASSIFICATION_PLAYBOOKS, evaluate_alert
from modules.event_viewer import normalize_windows_event_records
from modules.review_sla import (
    get_classification_fuzzy_config,
    get_needs_review_sla_cycles,
    get_needs_review_sla_policies,
    get_playbook_sample_stats,
    get_playbook_sample_totals,
    get_needs_review_sla_summary,
    save_classification_fuzzy_config,
    save_needs_review_sla_policies,
    _sla_status,
)


@pytest.fixture()
def isolated_soc_db(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_PATH", tmp_path / "qa_fuzzy_sla.db")
    database.init_db()
    tenancy.init_tenant_schema()
    org_a = tenancy.register_company_user("Fuzzy Org A", "fuzzy-org-a", "Fuzzy-Org-A-Password-2026!", "Fuzzy-Org-A-Password-2026!")
    org_b = tenancy.register_company_user("Fuzzy Org B", "fuzzy-org-b", "Fuzzy-Org-B-Password-2026!", "Fuzzy-Org-B-Password-2026!")
    analyst_id = tenancy.create_user("fuzzy-soc-analyst", "Fuzzy-SOC-Password-2026!", "SOC Analyst")
    return {"org_a": org_a, "org_b": org_b, "analyst_id": analyst_id}


def _alert(alert_id: str, payload: dict, event_type: str = "Authentication login") -> dict:
    return {
        "alert_id": alert_id,
        "timestamp": "2026-12-23T10:00:00+00:00",
        "event_type": event_type,
        "source": "Unit test SIEM",
        "username": "qa.user",
        "host": "QA-WS-01",
        "source_ip": "198.51.100.20",
        "severity": "High",
        "original_data_json": json.dumps(payload),
    }




def _windows_event(event_id: int, level: str = "Information", message: str = "A normal Windows system event occurred.") -> dict:
    rows, warnings = normalize_windows_event_records([{
        "TimeCreated": "2026-12-23T10:00:00Z",
        "LogName": "System",
        "Id": event_id,
        "ProviderName": "Microsoft-Windows-Eventlog",
        "MachineName": "QA-WS-01",
        "RecordId": event_id,
        "LevelDisplayName": level,
        "UserId": "SYSTEM",
        "Message": message,
    }])
    assert not warnings
    assert len(rows) == 1
    return rows[0]


def test_windows_system_routine_event_viewer_records_are_not_sent_to_needs_review():
    routine = _windows_event(6005, "Information", "The Event log service was started.")
    routine["severity"] = "Critical"  # Severity must not drive classification.
    result = evaluate_alert(routine)
    assert result["automation_playbook_key"] == "windows_system"
    assert result["classification"] == "False Positive"
    assert result["automation_confidence_degrees"]["False Positive"] >= 0.75
    assert "non-security" in result["automation_explanation"].casefold()


def test_windows_system_service_changes_are_needs_review_until_authorized():
    service_install = _windows_event(7045, "Information", "A service was installed in the system.")
    result = evaluate_alert(service_install)
    assert result["automation_playbook_key"] == "windows_system"
    assert result["classification"] == "Needs Review"
    assert result["automation_activated_rules"]
    assert any(rule["rule_id"].startswith("NR-") for rule in result["automation_activated_rules"])

    approved = _windows_event(7045, "Information", "A service was installed in the system.")
    approved["original_data_json"] = json.dumps({
        "TimeCreated": "2026-12-23T10:00:00Z", "LogName": "System", "Id": 7045,
        "ProviderName": "Microsoft-Windows-Eventlog", "LevelDisplayName": "Information",
        "Message": "A service was installed in the system.", "approved_activity": True,
    })
    approved_result = evaluate_alert(approved)
    assert approved_result["classification"] == "False Positive"


def test_sla_lifecycle_states_are_reachable_and_should_remain_available():
    from datetime import datetime, timedelta, timezone
    now = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)

    within = {"deadline_at": (now + timedelta(hours=2)).isoformat(), "duration_minutes": 60}
    at_risk = {"deadline_at": (now + timedelta(seconds=30)).isoformat(), "duration_minutes": 60}
    breached = {"deadline_at": (now - timedelta(seconds=45)).isoformat(), "duration_minutes": 60}
    completed = {"completed_at": now.isoformat(), "deadline_at": (now + timedelta(hours=1)).isoformat(), "duration_minutes": 60}

    assert _sla_status(within, now)[0] == "Within SLA"
    assert _sla_status(at_risk, now)[0] == "At Risk"
    assert _sla_status(breached, now)[0] == "SLA Breached"
    assert _sla_status(completed, now)[0] == "Completed"


def test_needs_review_sla_summary_does_not_count_missing_cycle_as_within_sla(isolated_soc_db):
    org = isolated_soc_db["org_a"]
    analyst_id = isolated_soc_db["analyst_id"]
    database.insert_alerts([_alert("SLA-MISSING-CYCLE", {}, event_type="Unrecognized event family")], company_id=org["company_id"], actor_user_id=analyst_id)
    rows = database.get_alerts(org["company_id"], analyst_id)
    internal_id = rows.loc[rows["source_alert_id"] == "SLA-MISSING-CYCLE", "alert_id"].iloc[0]
    before = get_needs_review_sla_summary(org["company_id"], analyst_id)
    with database.connection_scope() as conn:
        conn.execute("DELETE FROM needs_review_sla_cycles WHERE company_id=? AND alert_id=?", (org["company_id"], internal_id))
    summary = get_needs_review_sla_summary(org["company_id"], analyst_id)
    assert summary["awaiting_review"] >= 1
    assert summary["no_cycle"] == before["no_cycle"] + 1
    assert summary["within_sla"] + summary["at_risk"] + summary["breached"] + summary["no_cycle"] == summary["awaiting_review"]


def test_membership_functions_have_correct_peaks_and_shoulders():
    terms = fuzzify(0.50)
    assert terms["medium"] == pytest.approx(1.0)
    assert fuzzify(0.0)["very_low"] == pytest.approx(1.0)
    assert fuzzify(1.0)["very_high"] == pytest.approx(1.0)


def test_mamdani_outputs_are_explainable_and_not_just_rule_presence():
    inputs = {
        "evidence_strength": 0.86,
        "malicious_indicator_strength": 0.85,
        "benign_activity_confidence": 0.0,
        "event_correlation_strength": 0.0,
        "behavioral_anomaly_level": 0.88,
        "event_frequency_repetition": 0.0,
        "data_quality_completeness": 1.0,
        "authorization_evidence": 0.0,
        "threat_intelligence_verdict": 0.0,
        "contextual_consistency": 0.90,
    }
    result = infer_classification(inputs)
    assert result["classification"] == "Needs Review"  # only a weakly firing TP rule
    assert result["confidence_degrees"]["True Positive"] < 0.75
    assert result["activated_rules"]
    assert all("rule_id" in row and "firing_strength" in row for row in result["activated_rules"])


def test_evidence_based_classification_and_safeguards():
    malicious = evaluate_alert(_alert("TP-1", {"threat": {"verdict": "malicious"}}))
    benign = evaluate_alert(_alert("FP-1", {"approved_activity": True}))
    undetermined = evaluate_alert(_alert("NR-1", {}))
    severity_only = _alert("SEV-1", {}, event_type="Authentication anomaly")
    severity_only["severity"] = "Critical"
    severity_only["description"] = "malicious malware attack confirmed"
    severity_only_result = evaluate_alert(severity_only)
    conflicting = evaluate_alert(_alert("CONFLICT-1", {"threat": {"verdict": "malicious"}, "approved_activity": True}))
    unsupported = evaluate_alert(_alert("UNKNOWN-1", {"threat": {"verdict": "malicious"}}, event_type="Unknown event family"))

    assert malicious["classification"] == "True Positive"
    assert malicious["automation_confidence_degrees"]["True Positive"] >= 0.75
    assert malicious["automation_activated_rules"]
    assert benign["classification"] == "False Positive"
    assert benign["automation_confidence_degrees"]["False Positive"] >= 0.75
    assert undetermined["classification"] == "Needs Review"
    assert severity_only_result["classification"] == "Needs Review"
    assert conflicting["classification"] == "Needs Review"
    assert unsupported["classification"] == "Needs Review"
    assert unsupported["automation_classification_playbook"] == CLASSIFICATION_PLAYBOOKS["Needs Review"]["name"]


def test_manual_override_is_preserved_and_sla_cycle_lifecycle_is_audited(isolated_soc_db):
    org = isolated_soc_db["org_a"]
    analyst_id = isolated_soc_db["analyst_id"]
    record = _alert("SLA-LIFECYCLE-1", {}, event_type="Unrecognized event family")
    inserted, skipped = database.insert_alerts([record], company_id=org["company_id"], actor_user_id=analyst_id)
    assert (inserted, skipped) == (1, 0)
    inserted_rows = database.get_alerts(org["company_id"], analyst_id)
    internal_id = inserted_rows.loc[inserted_rows["source_alert_id"] == "SLA-LIFECYCLE-1", "alert_id"].iloc[0]

    first = database.get_alert(internal_id, org["company_id"], analyst_id)
    assert first["classification"] == "Needs Review"
    assert first["sla_status"] in {"Within SLA", "At Risk"}
    assert first["sla_duration_minutes"] == 60  # High severity default
    cycles = get_needs_review_sla_cycles(internal_id, org["company_id"], analyst_id)
    assert len(cycles) == 1

    assert database.set_alert_classification(internal_id, "True Positive", "tester", org["company_id"], analyst_id, "Confirmed by QA evidence")
    completed = get_needs_review_sla_cycles(internal_id, org["company_id"], analyst_id)
    assert completed[0]["completed_at"]
    assert completed[0]["completion_classification"] == "True Positive"

    assert database.set_alert_classification(internal_id, "Needs Review", "tester", org["company_id"], analyst_id, "Reopened for further investigation")
    reopened = get_needs_review_sla_cycles(internal_id, org["company_id"], analyst_id)
    assert len(reopened) == 2
    assert reopened[0]["cycle_number"] == 2
    assert reopened[0]["completed_at"] is None

    conn = database.get_connection()
    try:
        manual = conn.execute("SELECT classification_source,manual_classification FROM alerts WHERE alert_id=?", (internal_id,)).fetchone()
        result_count = conn.execute("SELECT COUNT(*) FROM alert_classification_results WHERE company_id=? AND alert_id=?", (org["company_id"], internal_id)).fetchone()[0]
    finally:
        conn.close()
    assert manual["classification_source"] == "manual"
    assert manual["manual_classification"] == "Needs Review"
    assert result_count >= 1
    summary = get_needs_review_sla_summary(org["company_id"], analyst_id)
    assert summary["awaiting_review"] >= 1


def test_sla_policy_and_fuzzy_configuration_persist_per_tenant(isolated_soc_db):
    org_a, org_b = isolated_soc_db["org_a"], isolated_soc_db["org_b"]
    analyst_id = isolated_soc_db["analyst_id"]
    defaults = {row["severity"]: row["duration_minutes"] for row in get_needs_review_sla_policies(org_a["company_id"], analyst_id)}
    assert defaults == {"Critical": 15, "High": 60, "Medium": 240, "Low": 1440, "Normal": 1440}

    custom = dict(defaults)
    custom["High"] = 45
    save_needs_review_sla_policies(org_a["company_id"], custom, "qa analyst", analyst_id)
    a_policy = {row["severity"]: row["duration_minutes"] for row in get_needs_review_sla_policies(org_a["company_id"], analyst_id)}
    b_policy = {row["severity"]: row["duration_minutes"] for row in get_needs_review_sla_policies(org_b["company_id"], analyst_id)}
    assert a_policy["High"] == 45
    assert b_policy["High"] == 60

    save_classification_fuzzy_config(org_a["company_id"], 0.80, 0.20, "qa analyst", analyst_id)
    assert get_classification_fuzzy_config(org_a["company_id"], analyst_id) == {"confidence_threshold": 0.8, "ambiguity_margin": 0.2}
    assert get_classification_fuzzy_config(org_b["company_id"], analyst_id) == {"confidence_threshold": 0.75, "ambiguity_margin": 0.15}
    with pytest.raises(ValueError):
        save_classification_fuzzy_config(org_a["company_id"], 0.2, 0.1, "qa analyst", analyst_id)


def test_trusted_synthetic_sample_counts_are_persistent_and_tenant_scoped(isolated_soc_db):
    org_a, org_b = isolated_soc_db["org_a"], isolated_soc_db["org_b"]
    analyst_id = isolated_soc_db["analyst_id"]
    def fixture_alert(source_id: str) -> dict:
        return {
            "alert_id": source_id,
            "timestamp": "2026-12-23T10:00:00+00:00",
            "event_type": "Authentication login",
            "source": "Synthetic test",
            "severity": "Low",
            "original_data_json": json.dumps({"metadata": {
                "synthetic": True, "generator_batch_id": "SAMPLE-ABC", "expected_incident_id": "SCENARIO-1",
                "generator_profile": "qa-profile",
            }}),
        }
    assert database.insert_alerts([fixture_alert("SYN-1"), fixture_alert("SYN-2")], company_id=org_a["company_id"], actor_user_id=analyst_id, trusted_synthetic=True) == (2, 0)
    assert database.insert_alerts([fixture_alert("SYN-3")], company_id=org_b["company_id"], actor_user_id=analyst_id, trusted_synthetic=True) == (1, 0)
    stats_a = get_playbook_sample_stats(org_a["company_id"], analyst_id)
    stats_b = get_playbook_sample_stats(org_b["company_id"], analyst_id)
    assert sum(row["alert_count"] for row in stats_a) == 2
    assert sum(row["scenario_count"] for row in stats_a) == 1
    assert get_playbook_sample_totals(org_a["company_id"], analyst_id) == {"scenario_count": 1, "alert_count": 2}
    assert sum(row["alert_count"] for row in stats_b) == 1
    assert sum(row["alert_count"] for row in stats_a) != sum(row["alert_count"] for row in stats_b)
    assert database.insert_alerts([fixture_alert("SYN-1"), fixture_alert("SYN-2")], company_id=org_a["company_id"], actor_user_id=analyst_id, trusted_synthetic=True) == (0, 2)
    assert get_playbook_sample_totals(org_a["company_id"], analyst_id) == {"scenario_count": 1, "alert_count": 2}


def test_login_status_reports_lockout_after_fifth_failed_attempt(isolated_soc_db):
    for _ in range(tenancy.LOGIN_MAX_FAILED_ATTEMPTS):
        assert tenancy.authenticate("fuzzy-soc-analyst", "Wrong-Password", expected_role="SOC Analyst") is None
    status = tenancy.get_login_attempt_status("fuzzy-soc-analyst")
    assert status["locked"] is True
    assert 0 < status["remaining_seconds"] <= tenancy.LOGIN_LOCKOUT_MINUTES * 60


def test_sla_policy_recalculation_preserves_start_time_and_deadline_status_is_dynamic(isolated_soc_db):
    org = isolated_soc_db["org_a"]
    analyst_id = isolated_soc_db["analyst_id"]
    record = _alert("SLA-RECALC-1", {}, event_type="New unrecognized family")
    database.insert_alerts([record], company_id=org["company_id"], actor_user_id=analyst_id)
    alerts = database.get_alerts(org["company_id"], analyst_id)
    internal_id = alerts.loc[alerts["source_alert_id"] == "SLA-RECALC-1", "alert_id"].iloc[0]
    before = get_needs_review_sla_cycles(internal_id, org["company_id"], analyst_id)[0]
    policies = {row["severity"]: row["duration_minutes"] for row in get_needs_review_sla_policies(org["company_id"], analyst_id)}
    policies["High"] = 30
    save_needs_review_sla_policies(org["company_id"], policies, "qa analyst", analyst_id)
    after = get_needs_review_sla_cycles(internal_id, org["company_id"], analyst_id)[0]
    assert after["started_at"] == before["started_at"]
    assert after["duration_minutes"] == 30
    assert after["deadline_at"] != before["deadline_at"]

    conn = database.get_connection()
    try:
        conn.execute(
            "UPDATE needs_review_sla_cycles SET deadline_at='2000-01-01T00:00:00+00:00' WHERE cycle_id=?",
            (after["cycle_id"],),
        )
        conn.commit()
    finally:
        conn.close()
    breached = database.get_alert(internal_id, org["company_id"], analyst_id)
    assert breached["sla_status"] == "SLA Breached"
    assert breached["sla_overdue_seconds"] > 0



def test_built_in_synthetic_profiles_validate_and_repeat_deterministically():
    from modules.synthetic_alerts import generate_synthetic_alerts
    for profile in ("normal-operations", "brute-force-spike", "ransomware-intrusion", "mixed-shift"):
        rows = generate_synthetic_alerts(24, profile=profile, seed="qa-fuzzy-validation")
        repeated_rows = generate_synthetic_alerts(24, profile=profile, seed="qa-fuzzy-validation")
        assert [row["alert_id"] for row in rows] == [row["alert_id"] for row in repeated_rows]
        for row in rows:
            payload = json.loads(row["original_data_json"])
            expected = "False Positive" if payload.get("metadata", {}).get("expected_incident_id") == "NOISE" else "True Positive"
            evaluated = evaluate_alert({**row, "is_synthetic": 1}, rows)
            repeated = evaluate_alert({**row, "is_synthetic": 1}, rows)
            assert evaluated["classification"] == expected
            assert evaluated["classification"] == repeated["classification"]
            assert evaluated["automation_confidence_degrees"] == repeated["automation_confidence_degrees"]


def test_reprocessing_never_overwrites_manual_classification(isolated_soc_db):
    org = isolated_soc_db["org_a"]
    analyst_id = isolated_soc_db["analyst_id"]
    database.insert_alerts([_alert("MANUAL-REPROCESS-1", {}, event_type="Unknown event family")], company_id=org["company_id"], actor_user_id=analyst_id)
    rows = database.get_alerts(org["company_id"], analyst_id)
    internal_id = rows.loc[rows["source_alert_id"] == "MANUAL-REPROCESS-1", "alert_id"].iloc[0]
    database.set_alert_classification(internal_id, "True Positive", "qa analyst", org["company_id"], analyst_id, "Manual validation")
    with database.connection_scope() as conn:
        database._execute_playbooks_for_company(conn, org["company_id"], {internal_id})
    latest = database.get_alert(internal_id, org["company_id"], analyst_id)
    assert latest["classification"] == "True Positive"
    assert latest["classification_source"] == "manual"
    assert latest["manual_classification"] == "True Positive"

