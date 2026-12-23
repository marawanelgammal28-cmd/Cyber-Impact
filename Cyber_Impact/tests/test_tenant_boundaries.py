"""SQLite integration tests for account roles and cross-tenant guards."""
from __future__ import annotations

import pytest

from modules import database, tenancy


@pytest.fixture()
def isolated_database(tmp_path, monkeypatch):
    database_path = tmp_path / "qa_tenant_boundary.db"
    monkeypatch.setattr(database, "DB_PATH", database_path)
    database.init_db()
    tenancy.init_tenant_schema()

    org_a = tenancy.register_company_user(
        "QA Org A", "qa-org-a", "QA-Org-A-Password-2026!", "QA-Org-A-Password-2026!"
    )
    org_b = tenancy.register_company_user(
        "QA Org B", "qa-org-b", "QA-Org-B-Password-2026!", "QA-Org-B-Password-2026!"
    )
    analyst_id = tenancy.create_user(
        "qa-soc-analyst", "QA-SOC-Password-2026!", "SOC Analyst"
    )
    return {"org_a": org_a, "org_b": org_b, "analyst_id": analyst_id}


def test_organization_users_cannot_read_each_others_company_profile(isolated_database):
    org_a = isolated_database["org_a"]
    org_b = isolated_database["org_b"]

    with pytest.raises(PermissionError):
        tenancy.get_company_profile_for_owner(org_a["company_id"], org_b["user_id"])
    with pytest.raises(PermissionError):
        tenancy.get_company_metadata_for_owner(org_a["company_id"], org_b["user_id"])


def test_organization_users_cannot_read_or_write_each_others_log_records(isolated_database):
    org_a = isolated_database["org_a"]
    org_b = isolated_database["org_b"]

    with pytest.raises(PermissionError):
        tenancy.upload_company_logs(org_a["company_id"], org_b["user_id"], [{"message": "cross-tenant"}], "qa.csv")
    with pytest.raises(PermissionError):
        tenancy.get_org_log_summary(org_a["company_id"], org_b["user_id"])

    assert tenancy.upload_company_logs(org_a["company_id"], org_a["user_id"], [{"message": "tenant A"}], "qa.csv") == 1
    assert tenancy.get_org_log_summary(org_a["company_id"], org_a["user_id"])[0] == 1
    assert tenancy.get_org_log_summary(org_b["company_id"], org_b["user_id"])[0] == 0


def test_soc_and_organization_roles_are_enforced_at_database_boundary(isolated_database):
    org_a = isolated_database["org_a"]
    analyst_id = isolated_database["analyst_id"]

    with pytest.raises(PermissionError):
        database.get_alerts(company_id=org_a["company_id"], viewer_user_id=org_a["user_id"])
    with pytest.raises(PermissionError):
        tenancy.list_companies(viewer_user_id=org_a["user_id"])
    with pytest.raises(PermissionError):
        tenancy.get_company_profile_for_owner(org_a["company_id"], analyst_id)
    with pytest.raises(PermissionError):
        database.get_alerts(viewer_user_id=analyst_id)


def test_selected_company_and_alert_ids_must_match(isolated_database):
    org_a = isolated_database["org_a"]
    org_b = isolated_database["org_b"]
    analyst_id = isolated_database["analyst_id"]

    inserted, skipped = database.insert_alerts(
        [{"alert_id": "QA-ORG-B-ALERT", "timestamp": "2026-12-22T10:00:00+00:00", "event_type": "Test", "severity": "Low"}],
        company_id=org_b["company_id"], actor_user_id=analyst_id,
    )
    assert (inserted, skipped) == (1, 0)

    org_b_alert = database.get_alerts(
        company_id=org_b["company_id"], viewer_user_id=analyst_id
    ).iloc[0]["alert_id"]
    with pytest.raises(ValueError, match="does not match"):
        database.create_case(
            title="Cross-tenant test", description="Must not link tenant B alert to A",
            owner="QA Analyst", status="Open", alert_ids=[org_b_alert],
            company_id=org_a["company_id"], actor_user_id=analyst_id,
        )


def test_alert_lookup_uses_bound_values_not_sql_fragments(isolated_database):
    org_b = isolated_database["org_b"]
    analyst_id = isolated_database["analyst_id"]
    database.insert_alerts(
        [{"alert_id": "QA-SQL-BOUNDARY", "timestamp": "2026-12-22T10:00:00+00:00", "event_type": "Test", "severity": "Low"}],
        company_id=org_b["company_id"], actor_user_id=analyst_id,
    )

    assert database.get_alert("' OR 1=1 --", company_id=org_b["company_id"], viewer_user_id=analyst_id) is None


def test_same_external_alert_id_can_exist_in_two_tenants(isolated_database):
    org_a = isolated_database["org_a"]
    org_b = isolated_database["org_b"]
    analyst_id = isolated_database["analyst_id"]
    record = {
        "alert_id": "REUSED-SOURCE-ALERT-ID",
        "timestamp": "2026-12-22T10:00:00+00:00",
        "event_type": "Authentication failure",
        "severity": "High",
    }

    assert database.insert_alerts(
        [record], company_id=org_a["company_id"], actor_user_id=analyst_id
    ) == (1, 0)
    # Expected tenant behavior: an ID collision in another tenant must not discard that tenant's alert.
    assert database.insert_alerts(
        [record], company_id=org_b["company_id"], actor_user_id=analyst_id
    ) == (1, 0)

    alerts_a = database.get_alerts(company_id=org_a["company_id"], viewer_user_id=analyst_id)
    alerts_b = database.get_alerts(company_id=org_b["company_id"], viewer_user_id=analyst_id)
    record_a = alerts_a.loc[alerts_a["source_alert_id"] == record["alert_id"]].iloc[0]
    record_b = alerts_b.loc[alerts_b["source_alert_id"] == record["alert_id"]].iloc[0]
    assert record_a["source_alert_id"] == record_b["source_alert_id"] == record["alert_id"]
    assert record_a["alert_id"] != record_b["alert_id"]

    # A duplicate within the same tenant is skipped without affecting the other tenant.
    assert database.insert_alerts(
        [record], company_id=org_a["company_id"], actor_user_id=analyst_id
    ) == (0, 1)


def test_failed_login_attempts_lock_account_and_success_resets_counter(isolated_database):
    for _ in range(tenancy.LOGIN_MAX_FAILED_ATTEMPTS):
        assert tenancy.authenticate("qa-soc-analyst", "Incorrect-Password-2026!", expected_role="SOC Analyst") is None

    # The correct password is also rejected while the account is in its lockout window.
    assert tenancy.authenticate("qa-soc-analyst", "QA-SOC-Password-2026!", expected_role="SOC Analyst") is None

    conn = database.get_connection()
    try:
        locked = conn.execute(
            "SELECT failed_attempts,locked_until FROM login_attempts WHERE username=?",
            ("qa-soc-analyst",),
        ).fetchone()
        assert locked is not None
        assert locked["failed_attempts"] >= tenancy.LOGIN_MAX_FAILED_ATTEMPTS
        assert locked["locked_until"]
        # Simulate expiry without waiting for the 15-minute production lockout.
        conn.execute(
            "UPDATE login_attempts SET locked_until=? WHERE username=?",
            ("2000-01-01T00:00:00+00:00", "qa-soc-analyst"),
        )
        conn.commit()
    finally:
        conn.close()

    authenticated = tenancy.authenticate(
        "qa-soc-analyst", "QA-SOC-Password-2026!", expected_role="SOC Analyst"
    )
    assert authenticated and authenticated["role"] == "SOC Analyst"
    conn = database.get_connection()
    try:
        assert conn.execute(
            "SELECT 1 FROM login_attempts WHERE username=?", ("qa-soc-analyst",)
        ).fetchone() is None
    finally:
        conn.close()


def test_legacy_alert_ids_and_case_links_survive_tenant_schema_migration(isolated_database):
    org_a = isolated_database["org_a"]
    analyst_id = isolated_database["analyst_id"]
    alerts = database.get_alerts(company_id=org_a["company_id"], viewer_user_id=analyst_id)
    legacy = alerts.loc[alerts["alert_id"] == "ALT-1002"].iloc[0]
    assert legacy["source_alert_id"] == "ALT-1002"

    linked = database.get_case_alerts(
        "INC-2026-001", company_id=org_a["company_id"], viewer_user_id=analyst_id
    )
    assert "ALT-1002" in linked["source_alert_id"].astype(str).tolist()
