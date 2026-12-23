"""Fast unit tests for pure CYBER IMPACT calculation, correlation and ingest helpers."""
from __future__ import annotations

import json
from datetime import date, datetime, timedelta, timezone
from types import SimpleNamespace

import pandas as pd
import pytest

from modules.correlation import _canonical_host, _canonical_ip, _canonical_user, _match_rule
from modules.financial_engine import calculate_per_incident_components
from modules.event_viewer import load_synthetic_alerts, normalize_windows_event_records
from modules.synthetic_alerts import generate_synthetic_alerts
from modules.utils import filter_alert_dataframe, parse_triage_alert_upload


class MemoryUpload:
    def __init__(self, name: str, content: str | bytes):
        self.name = name
        self._content = content.encode("utf-8") if isinstance(content, str) else content

    def getvalue(self) -> bytes:
        return self._content


def financial_profile() -> dict:
    return {
        "company_profile": {"currency": "EGP"},
        "corporate_finance": {
            "blended_hourly_labor_rate": 50,
            "hourly_downtime_loss_rate": 100,
        },
        "response_legal_sla": {
            "external_dfir_hourly_rate": 200,
            "external_legal_hourly_rate": 100,
            "cost_per_record": 2,
        },
        "cyber_insurance": {"policy_active": False},
        "assets": [
            {
                "asset_id": "A-1",
                "standard_restoration_cost": 300,
                "replacement_value": 900,
                "emergency_cloud_hourly_rate": 20,
            }
        ],
    }


def test_financial_components_calculate_expected_categories_and_currency():
    result = calculate_per_incident_components(
        {
            "downtime_hours": 2,
            "cloud_failover_hours": 1,
            "internal_overtime_hours": 3,
            "external_dfir_hours": 1,
            "legal_hours": 2,
            "confirmed_sla_penalties": 50,
            "confirmed_sla_rebates": 10,
            "exposure_status": "Confirmed",
            "confirmed_exposed_records": 10,
            "restore_asset_ids": ["A-1"],
        },
        financial_profile(),
        affected_asset_ids=["A-1"],
    )

    assert result["categories"] == {
        "Workforce Cost": 150.0,
        "Business Downtime Cost": 300.0,
        "Incident Response Cost": 440.0,
        "Recovery Cost": 320.0,
        "Data Exposure Cost": 20.0,
    }
    assert result["gross_incident_loss"] == 1230.0
    assert result["insurance_recovery"] == 0.0
    assert result["net_company_loss"] == 1230.0
    assert result["metadata"]["currency"] == "EGP"


def test_financial_exposure_cost_is_zero_without_evidence():
    result = calculate_per_incident_components(
        {"exposure_status": "No Evidence", "confirmed_exposed_records": 5000},
        financial_profile(),
    )
    assert result["categories"]["Data Exposure Cost"] == 0.0


def test_financial_ignores_unregistered_asset_costs():
    result = calculate_per_incident_components(
        {"restore_asset_ids": ["UNKNOWN-ASSET"]},
        financial_profile(),
        affected_asset_ids=["UNKNOWN-ASSET"],
    )
    assert result["categories"]["Recovery Cost"] == 0.0
    assert "UNKNOWN-ASSET" in result["metadata"].get("unregistered_asset_ids_not_costed", [])


def test_correlation_canonicalizes_host_user_and_ip():
    assert _canonical_host("  APP01.Example.COM. ") == "app01"
    assert _canonical_user("DOMAIN\\Alice@corp.example") == "alice"
    assert _canonical_ip("2001:0db8::1") == "2001:db8::1"


def test_correlation_matches_same_host_user_inside_rule_window():
    event_time = datetime.now(timezone.utc)
    current = {"_event_time": event_time, "host_key": "ws-01", "user_key": "alice"}
    prior = {"_event_time": event_time - timedelta(minutes=10), "host_key": "ws-01", "user_key": "bob"}
    rule = {"rule_id": "same_host_user_multi_rule", "window_minutes": 60}

    assert _match_rule(current, [prior], rule) == ["host.name=ws-01"]


def test_correlation_does_not_match_outside_rule_window():
    event_time = datetime.now(timezone.utc)
    current = {"_event_time": event_time, "host_key": "ws-01", "user_key": "alice"}
    prior = {"_event_time": event_time - timedelta(hours=3), "host_key": "ws-01", "user_key": "bob"}
    rule = {"rule_id": "same_host_user_multi_rule", "window_minutes": 60}

    assert _match_rule(current, [prior], rule) == []


def test_triage_csv_upload_normalizes_timestamp_severity_and_headers():
    upload = MemoryUpload(
        "alerts.csv",
        "Alert ID,Timestamp,Source,Username,Host,Source IP,Event Type,Description,Severity Hint\n"
        "A-100,2026-12-22T10:00:00+02:00,EDR,alice,WS-01,192.0.2.1,Process Start,Test event,critical\n",
    )
    records, errors = parse_triage_alert_upload(upload)

    assert errors == []
    assert len(records) == 1
    assert records[0]["alert_id"] == "A-100"
    assert records[0]["severity"] == "Critical"
    assert records[0]["timestamp"].endswith("+00:00")
    assert records[0]["host"] == "WS-01"


def test_triage_upload_rejects_invalid_timestamp_and_severity():
    upload = MemoryUpload(
        "bad.csv",
        "alert_id,timestamp,source,username,host,source_ip,event_type,description,severity_hint\n"
        "A-1,not-a-date,EDR,alice,WS-01,192.0.2.1,Login,Invalid time,High\n"
        "A-2,2026-12-22T10:00:00Z,EDR,bob,WS-02,192.0.2.2,Login,Bad severity,Severe\n",
    )
    records, errors = parse_triage_alert_upload(upload)

    assert records == []
    assert len(errors) == 2
    assert any("timestamp" in error.lower() for error in errors)
    assert any("unsupported severity" in error.lower() for error in errors)


def test_triage_json_wrapper_and_malformed_json():
    valid = MemoryUpload(
        "alerts.json",
        json.dumps({"alerts": [{
            "alert_id": "J-1", "timestamp": "2026-12-22T10:00:00Z", "source": "SIEM",
            "username": "alice", "host": "WS-01", "source_ip": "192.0.2.1",
            "event_type": "Login", "description": "JSON event", "severity_hint": "Low",
        }]}),
    )
    records, errors = parse_triage_alert_upload(valid)
    assert errors == []
    assert [row["alert_id"] for row in records] == ["J-1"]

    malformed = MemoryUpload("broken.json", "{not-json")
    records, errors = parse_triage_alert_upload(malformed)
    assert records == []
    assert errors and "invalid json" in errors[0].lower()


def test_triage_filtering_is_case_insensitive_and_does_not_mutate_input():
    source = pd.DataFrame([
        {"alert_id": "A-1", "timestamp": "2026-12-22T08:00:00Z", "severity": "High", "host": "WS-01", "username": "alice", "classification": "True Positive", "description": "Suspicious login"},
        {"alert_id": "A-2", "timestamp": "2026-12-22T09:00:00Z", "severity": "Low", "host": "WS-02", "username": "bob", "classification": "Needs Review", "description": "Routine event"},
    ])
    before = source.copy(deep=True)
    result = filter_alert_dataframe(source, search="SUSPICIOUS", severities=["High"], hosts=["WS-01"], usernames=["alice"], classification="True Positive")

    assert result["alert_id"].tolist() == ["A-1"]
    pd.testing.assert_frame_equal(source, before)


def test_triage_timestamp_filter_uses_utc_date_and_time_boundaries():
    source = pd.DataFrame([
        {"alert_id": "A-1", "timestamp": "2026-12-23T08:59:59Z"},
        {"alert_id": "A-2", "timestamp": "2026-12-23T09:00:00Z"},
        {"alert_id": "A-3", "timestamp": "2026-12-23T09:30:00+02:00"},
        {"alert_id": "A-4", "timestamp": "2026-12-23T10:00:01Z"},
        {"alert_id": "A-5", "timestamp": "not-a-timestamp"},
    ])
    result = filter_alert_dataframe(
        source,
        timestamp_range=(
            datetime(2026, 12, 23, 9, 0, tzinfo=timezone.utc),
            datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
        ),
    )

    # A-3 is 07:30 UTC, so only A-2 falls inside the requested UTC interval.
    assert result["alert_id"].tolist() == ["A-2"]


def test_triage_timestamp_filter_includes_exact_start_and_end_boundaries():
    source = pd.DataFrame([
        {"alert_id": "START", "timestamp": "2026-05-01T00:00:00Z"},
        {"alert_id": "MIDDLE", "timestamp": "2026-05-15T12:30:00Z"},
        {"alert_id": "END", "timestamp": "2026-05-31T23:59:59.999999Z"},
        {"alert_id": "OUTSIDE", "timestamp": "2026-06-01T00:00:00Z"},
    ])
    result = filter_alert_dataframe(
        source,
        timestamp_range=(
            datetime(2026, 5, 1, 0, 0, tzinfo=timezone.utc),
            datetime(2026, 5, 31, 23, 59, 59, 999999, tzinfo=timezone.utc),
        ),
    )

    assert result["alert_id"].tolist() == ["START", "MIDDLE", "END"]


def test_triage_timestamp_filter_returns_no_rows_for_invalid_or_reversed_range():
    source = pd.DataFrame([
        {"alert_id": "A-1", "timestamp": "2026-12-23T10:00:00Z"},
    ])
    reversed_result = filter_alert_dataframe(
        source,
        timestamp_range=(
            datetime(2026, 12, 23, 11, 0, tzinfo=timezone.utc),
            datetime(2026, 12, 23, 10, 0, tzinfo=timezone.utc),
        ),
    )
    invalid_result = filter_alert_dataframe(source, timestamp_range=("invalid", "2026-12-23T10:00:00Z"))

    assert reversed_result.empty
    assert invalid_result.empty


def test_triage_legacy_date_only_filter_remains_compatible():
    source = pd.DataFrame([
        {"alert_id": "A-1", "timestamp": "2026-12-22T23:59:59Z"},
        {"alert_id": "A-2", "timestamp": "2026-12-23T00:00:00Z"},
    ])
    result = filter_alert_dataframe(source, date_range=(date(2026, 12, 23), date(2026, 12, 23)))

    assert result["alert_id"].tolist() == ["A-2"]


def test_bundled_synthetic_alert_csv_loads_through_production_parser():
    records = load_synthetic_alerts()
    assert len(records) >= 30
    assert all(record.get("alert_id") and record.get("timestamp") for record in records)


def test_synthetic_generator_produces_unique_ids_and_timestamps():
    records = generate_synthetic_alerts(30, profile="mixed-shift", seed=42)
    assert len(records) == 30
    assert len({record["alert_id"] for record in records}) == 30
    assert len({record["timestamp"] for record in records}) == 30


def test_windows_event_normalizer_maps_severity_and_skips_invalid_rows():
    records, warnings = normalize_windows_event_records([
        {
            "TimeCreated": "2026-12-22T10:00:00Z", "LogName": "System", "Id": 4625,
            "ProviderName": "QA Provider", "MachineName": "QA-WS-01", "RecordId": 10,
            "LevelDisplayName": "Error", "UserId": "S-1-5-18",
            "Message": "Failed logon from 198.51.100.22", "ProcessId": 123,
        },
        {"TimeCreated": "invalid", "Id": 1},
    ])
    assert len(records) == 1
    assert records[0]["severity"] == "High"
    assert records[0]["source_ip"] == "198.51.100.22"
    assert len(warnings) == 1
