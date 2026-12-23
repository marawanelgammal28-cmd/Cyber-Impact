"""Authentication, organization tenancy, risk reports and company dataset persistence.

All organization-facing read/write queries in this module require an explicit company_id.
The company financial profile is never returned by an analyst-facing helper.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

LOGIN_MAX_FAILED_ATTEMPTS = 5
LOGIN_ATTEMPT_WINDOW_MINUTES = 15
LOGIN_LOCKOUT_MINUTES = 15

import pandas as pd

from modules.database import DB_PATH, get_connection, utc_now, log_activity

ROLES = ("SOC Analyst", "Organization (Company User)")

def _adopt_unassigned_legacy_records(conn: sqlite3.Connection) -> int:
    """Attach pre-tenancy starter records only when exactly one active tenant exists.

    This preserves the bundled historical alerts/cases for a single-organization
    deployment without risking cross-tenant disclosure in a multi-organization DB.
    Linked case_alerts rows are unchanged because case and alert primary keys remain stable.
    """
    active = conn.execute("SELECT company_id FROM companies WHERE is_active=1 ORDER BY created_at").fetchall()
    if len(active) != 1:
        return 0
    company_id = str(active[0][0])
    alerts = conn.execute("UPDATE alerts SET company_id=? WHERE company_id IS NULL", (company_id,)).rowcount
    cases = conn.execute("UPDATE cases SET company_id=? WHERE company_id IS NULL", (company_id,)).rowcount
    return int(alerts or 0) + int(cases or 0)


DEFAULT_COMPANY_PROFILE: dict[str, Any] = {
    "company_profile": {
        "industry_sector": "Cold-Chain Logistics", "jurisdiction": "EU/Germany (GDPR/NIS2)",
        "currency": "EUR", "fiscal_year": 2026, "employee_count": 340,
    },
    "corporate_finance": {
        "annual_revenue": 68400000, "variable_cost_pct": 0.62,
        "contribution_margin_pct": 0.38, "operating_days_per_year": 312,
        "blended_hourly_labor_rate": 68, "hourly_downtime_loss_rate": 0,
    },
    "business_units": [
        {"unit_id": "BU-01", "unit_name": "Cold-Chain Dispatch", "revenue_share_pct": 0.55,
         "hourly_workaround_cost": 420, "max_tolerable_downtime_hrs": 8},
        {"unit_id": "BU-02", "unit_name": "Warehouse Management System", "revenue_share_pct": 0.30,
         "hourly_workaround_cost": 260, "max_tolerable_downtime_hrs": 12},
        {"unit_id": "BU-03", "unit_name": "ERP", "revenue_share_pct": 0.15,
         "hourly_workaround_cost": 110, "max_tolerable_downtime_hrs": 24},
    ],
    "assets": [
        {"asset_id": "AST-ERP-01", "hostname": "SAP Core", "mapped_unit_id": "BU-03",
         "replacement_value": 185000, "standard_restoration_cost": 24500,
         "emergency_cloud_hourly_rate": 95, "stores_pii": True, "max_records": 85000,
         "criticality_tier": "Critical", "materiality_weight": 1.35,
         "business_process": "ERP and finance operations", "rto_hours": 4, "rpo_hours": 1, "mtd_hours": 12,
         "hourly_loss_rates": {"1h": 1800, "4h": 2500, "8h": 3200, "24h": 4800},
         "operational_state_weights": {"outage": 1.0, "degraded": 0.55, "failover": 0.35}},
        {"asset_id": "AST-WMS-04", "hostname": "Fleet Gateway", "mapped_unit_id": "BU-01",
         "replacement_value": 64000, "standard_restoration_cost": 11200,
         "emergency_cloud_hourly_rate": 70, "stores_pii": False, "max_records": 0,
         "criticality_tier": "High", "materiality_weight": 1.0,
         "business_process": "Cold-chain dispatch and fleet operations", "rto_hours": 2, "rpo_hours": 0.5, "mtd_hours": 8,
         "hourly_loss_rates": {"1h": 1200, "4h": 1600, "8h": 2200, "24h": 2800},
         "operational_state_weights": {"outage": 1.0, "degraded": 0.6, "failover": 0.4}},
    ],
    "response_legal_sla": {
        "internal_it_overtime_rate": 68, "external_dfir_hourly_rate": 295,
        "external_legal_hourly_rate": 380, "cost_per_record": 5.81,
    },
    "cyber_insurance": {
        "policy_active": True, "aggregate_limit": 3000000,
        "retention_deductible": 50000, "sublimit_forensics": 500000,
        "sublimit_notification": 250000, "coinsurance_pct": 0.10,
        "coverage_exclusions": [],
    },
    "financial_assessment": {
        "operating_hours_basis": "working",
        "operational_state_weights": {"outage": 1.0, "degraded": 0.5, "failover": 0.35},
        "bia_breach_penalties": {"rto_breach_cost": 5000, "rpo_breach_cost": 7500, "mtd_breach_cost": 15000},
        "materiality": {
            "absolute_currency_threshold": 250000,
            "annual_revenue_pct": 0.01,
            "deductible_pct": 1.0,
            "aggregation_window_hours": 168,
        },
        "uncertainty": {
            "distribution_type": "triangular", "simulation_iterations": 10000,
            "random_seed": 20261219, "output_percentiles": [50, 90, 95],
        },
        "fair_loss_ranges": {
            "workforce": {"minimum_factor": 0.8, "most_likely_factor": 1.0, "maximum_factor": 1.5},
            "productivity": {"minimum_factor": 0.8, "most_likely_factor": 1.0, "maximum_factor": 1.6},
            "investigation": {"minimum_factor": 0.9, "most_likely_factor": 1.0, "maximum_factor": 1.4},
            "asset_recovery": {"minimum_factor": 0.75, "most_likely_factor": 1.0, "maximum_factor": 1.5},
            "regulatory": {"minimum_factor": 0.8, "most_likely_factor": 1.0, "maximum_factor": 2.0},
            "customer_compensation": {"minimum_factor": 0.8, "most_likely_factor": 1.0, "maximum_factor": 1.8},
            "legal_claims": {"minimum_factor": 0.8, "most_likely_factor": 1.0, "maximum_factor": 1.7},
            "contractual_penalties": {"minimum_factor": 0.8, "most_likely_factor": 1.0, "maximum_factor": 1.5},
            "data_exposure": {"minimum_factor": 0.75, "most_likely_factor": 1.0, "maximum_factor": 2.0},
        },
        "loss_module_weights": {
            "primary": {"workforce": 1.0, "productivity": 1.0, "investigation": 1.0, "asset_recovery": 1.0},
            "secondary": {"regulatory": 1.0, "customer_compensation": 1.0, "legal_claims": 1.0, "contractual_penalties": 1.0, "data_exposure": 1.0},
        },
    },
}


def init_tenant_schema() -> None:
    """Create the additional tenancy/auth schema and safely migrate the starter DB."""
    conn = get_connection()
    try:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS app_users (
            user_id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL, password_salt TEXT NOT NULL,
            role TEXT NOT NULL, company_id TEXT, is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL, last_login_at TEXT
        );
        CREATE TABLE IF NOT EXISTS companies (
            company_id TEXT PRIMARY KEY, company_name TEXT NOT NULL,
            industry_sector TEXT DEFAULT '', jurisdiction TEXT DEFAULT '', currency TEXT NOT NULL DEFAULT 'USD',
            fiscal_year INTEGER DEFAULT 2026, employee_count INTEGER DEFAULT 0,
            data_source TEXT NOT NULL DEFAULT 'generated', created_at TEXT NOT NULL,
            is_active INTEGER NOT NULL DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS company_financial_profiles (
            company_id TEXT PRIMARY KEY REFERENCES companies(company_id) ON DELETE CASCADE,
            profile_json TEXT NOT NULL, source_file TEXT DEFAULT '', updated_by TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS organization_log_records (
            record_id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_id TEXT NOT NULL REFERENCES companies(company_id) ON DELETE CASCADE,
            payload_json TEXT NOT NULL, source_file TEXT DEFAULT '', created_at TEXT NOT NULL,
            uploaded_by TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_org_logs_company ON organization_log_records(company_id, created_at);
        CREATE TABLE IF NOT EXISTS case_risk_assessments (
            case_id TEXT PRIMARY KEY REFERENCES cases(case_id) ON DELETE CASCADE,
            threat_source TEXT DEFAULT '', threat_event TEXT DEFAULT '', vulnerability TEXT DEFAULT '',
            existing_controls TEXT DEFAULT '', control_effectiveness REAL DEFAULT 0,
            likelihood TEXT DEFAULT 'Moderate', adverse_impact TEXT DEFAULT '',
            overall_risk TEXT DEFAULT 'Moderate', recommended_actions TEXT DEFAULT '',
            approved_summary TEXT DEFAULT '', technical_findings TEXT DEFAULT '',
            affected_assets_json TEXT DEFAULT '[]', confirmed_incident INTEGER NOT NULL DEFAULT 0,
            auto_threat_source TEXT DEFAULT '', auto_threat_event TEXT DEFAULT '',
            auto_affected_assets_json TEXT DEFAULT '[]', exposure_status TEXT DEFAULT 'No Evidence',
            confirmed_exposed_records INTEGER NOT NULL DEFAULT 0,
            auto_likelihood TEXT DEFAULT 'Moderate', auto_overall_risk TEXT DEFAULT 'Moderate',
            auto_control_effectiveness REAL NOT NULL DEFAULT 0.50, auto_alert_count INTEGER NOT NULL DEFAULT 0,
            updated_by TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS incident_cost_inputs (
            case_id TEXT PRIMARY KEY REFERENCES cases(case_id) ON DELETE CASCADE,
            inputs_json TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS company_incident_financial_inputs (
            case_id TEXT PRIMARY KEY REFERENCES cases(case_id) ON DELETE CASCADE,
            company_id TEXT NOT NULL REFERENCES companies(company_id) ON DELETE CASCADE,
            inputs_json TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS financial_engine_results (
            case_id TEXT PRIMARY KEY REFERENCES cases(case_id) ON DELETE CASCADE,
            company_id TEXT NOT NULL REFERENCES companies(company_id),
            gross_incident_loss REAL NOT NULL DEFAULT 0, insurance_recovery REAL NOT NULL DEFAULT 0,
            net_company_loss REAL NOT NULL DEFAULT 0, annualized_loss_exposure REAL NOT NULL DEFAULT 0,
            churn_npv REAL NOT NULL DEFAULT 0, renewal_surcharge_3yr REAL NOT NULL DEFAULT 0,
            recurrence_count INTEGER NOT NULL DEFAULT 0, is_repeat INTEGER NOT NULL DEFAULT 0,
            category_json TEXT NOT NULL, metadata_json TEXT NOT NULL,
            computed_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS access_audit (
            audit_id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, company_id TEXT,
            action TEXT NOT NULL, details TEXT DEFAULT '', created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_audit_company ON access_audit(company_id, created_at);
        CREATE TABLE IF NOT EXISTS company_case_adjustments (
            adjustment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_id TEXT NOT NULL REFERENCES companies(company_id),
            case_id TEXT NOT NULL,
            adjustment_type TEXT NOT NULL, category TEXT NOT NULL, amount REAL NOT NULL,
            value_status TEXT NOT NULL DEFAULT 'Actual', reference TEXT NOT NULL, notes TEXT DEFAULT '',
            source_filename TEXT NOT NULL, source_sha256 TEXT NOT NULL, attachment_blob BLOB NOT NULL,
            uploaded_by TEXT NOT NULL, uploaded_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_company_adjustments ON company_case_adjustments(company_id,case_id,uploaded_at);
        CREATE TRIGGER IF NOT EXISTS trg_company_adjustment_no_update
        BEFORE UPDATE ON company_case_adjustments BEGIN SELECT RAISE(ABORT, 'Company financial audit records are immutable'); END;
        CREATE TRIGGER IF NOT EXISTS trg_company_adjustment_no_delete
        BEFORE DELETE ON company_case_adjustments BEGIN SELECT RAISE(ABORT, 'Company financial audit records are immutable'); END;
        """)
        alert_cols = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        if "company_id" not in alert_cols:
            conn.execute("ALTER TABLE alerts ADD COLUMN company_id TEXT")
        if "source_alert_id" not in alert_cols:
            conn.execute("ALTER TABLE alerts ADD COLUMN source_alert_id TEXT")
        # Existing records used the upstream ID as their global key. Preserve that
        # identifier as source_alert_id before new records receive tenant-scoped IDs.
        conn.execute(
            "UPDATE alerts SET source_alert_id=alert_id "
            "WHERE source_alert_id IS NULL OR TRIM(source_alert_id)=''"
        )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_company_source_id "
            "ON alerts(company_id, source_alert_id)"
        )
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS login_attempts (
            username TEXT PRIMARY KEY,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            window_started_at TEXT NOT NULL,
            locked_until TEXT,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_login_attempts_updated ON login_attempts(updated_at);
        """)
        case_cols = {row[1] for row in conn.execute("PRAGMA table_info(cases)").fetchall()}
        for name, definition in {
            "company_id": "TEXT", "finalized_at": "TEXT", "approved_for_company": "INTEGER NOT NULL DEFAULT 0"
        }.items():
            if name not in case_cols:
                conn.execute(f"ALTER TABLE cases ADD COLUMN {name} {definition}")
        risk_cols = {row[1] for row in conn.execute("PRAGMA table_info(case_risk_assessments)").fetchall()}
        risk_migrations = {
            "auto_threat_source": "TEXT DEFAULT ''",
            "auto_threat_event": "TEXT DEFAULT ''",
            "auto_affected_assets_json": "TEXT DEFAULT '[]'",
            "exposure_status": "TEXT DEFAULT 'No Evidence'",
            "confirmed_exposed_records": "INTEGER NOT NULL DEFAULT 0",
            "auto_likelihood": "TEXT DEFAULT 'Moderate'",
            "auto_overall_risk": "TEXT DEFAULT 'Moderate'",
            "auto_control_effectiveness": "REAL NOT NULL DEFAULT 0.50",
            "auto_alert_count": "INTEGER NOT NULL DEFAULT 0",
        }
        for name, definition in risk_migrations.items():
            if name not in risk_cols:
                conn.execute(f"ALTER TABLE case_risk_assessments ADD COLUMN {name} {definition}")
        # Additive fields used by the automatic NIST SP 800-30 assessment service.
        risk_auto_columns = {
            "automated_details_json": "TEXT NOT NULL DEFAULT '{}'",
            "likelihood_score": "INTEGER",
            "impact_score": "INTEGER",
            "risk_score": "INTEGER",
            "confidence_level": "TEXT DEFAULT 'Unknown'",
            "residual_risk_score": "REAL",
            "control_effectiveness_status": "TEXT NOT NULL DEFAULT 'Unknown'",
            "assessment_input_hash": "TEXT NOT NULL DEFAULT ''",
            "methodology_version": "TEXT NOT NULL DEFAULT ''",
        }
        for name, definition in risk_auto_columns.items():
            if name not in risk_cols:
                conn.execute(f"ALTER TABLE case_risk_assessments ADD COLUMN {name} {definition}")
        financial_cols = {row[1] for row in conn.execute("PRAGMA table_info(financial_engine_results)").fetchall()}
        for name, definition in {
            "input_hash": "TEXT NOT NULL DEFAULT ''",
            "methodology_version": "TEXT NOT NULL DEFAULT ''",
        }.items():
            if name not in financial_cols:
                conn.execute(f"ALTER TABLE financial_engine_results ADD COLUMN {name} {definition}")
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS automated_case_assessments (
            case_id TEXT PRIMARY KEY REFERENCES cases(case_id) ON DELETE CASCADE,
            company_id TEXT NOT NULL REFERENCES companies(company_id) ON DELETE CASCADE,
            input_hash TEXT NOT NULL, methodology_version TEXT NOT NULL,
            assessment_json TEXT NOT NULL, computed_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Complete'
        );
        CREATE INDEX IF NOT EXISTS idx_automated_assessments_company ON automated_case_assessments(company_id,computed_at);
        CREATE TABLE IF NOT EXISTS automated_financial_baselines (
            company_id TEXT PRIMARY KEY REFERENCES companies(company_id) ON DELETE CASCADE,
            baseline_json TEXT NOT NULL, assumptions_json TEXT NOT NULL,
            baseline_hash TEXT NOT NULL, label TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS automated_recalculation_history (
            history_id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id TEXT NOT NULL, company_id TEXT, input_hash TEXT NOT NULL,
            methodology_version TEXT NOT NULL, reason TEXT NOT NULL,
            summary_json TEXT NOT NULL DEFAULT '{}', computed_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Complete'
        );
        CREATE INDEX IF NOT EXISTS idx_auto_history_case ON automated_recalculation_history(case_id,computed_at);
        CREATE TABLE IF NOT EXISTS company_financial_dataset_versions (
            dataset_version_id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_id TEXT NOT NULL REFERENCES companies(company_id) ON DELETE CASCADE,
            version_number INTEGER NOT NULL,
            source_type TEXT NOT NULL CHECK(source_type IN ('uploaded','generated')),
            source_file TEXT NOT NULL DEFAULT '',
            profile_json TEXT NOT NULL,
            dataset_hash TEXT NOT NULL,
            currency TEXT NOT NULL,
            submitted_by TEXT NOT NULL,
            submitted_at TEXT NOT NULL,
            UNIQUE(company_id,version_number)
        );
        CREATE INDEX IF NOT EXISTS idx_company_dataset_versions ON company_financial_dataset_versions(company_id,version_number DESC);
        CREATE TABLE IF NOT EXISTS case_financial_workflow (
            case_id TEXT PRIMARY KEY REFERENCES cases(case_id) ON DELETE CASCADE,
            company_id TEXT NOT NULL REFERENCES companies(company_id) ON DELETE CASCADE,
            status TEXT NOT NULL DEFAULT 'Awaiting Organization Dataset',
            requested_at TEXT NOT NULL,
            requested_by TEXT NOT NULL,
            dataset_version_id INTEGER REFERENCES company_financial_dataset_versions(dataset_version_id),
            calculation_completed_at TEXT,
            last_error TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_case_financial_workflow_company ON case_financial_workflow(company_id,status,updated_at);
        """)
        _adopt_unassigned_legacy_records(conn)
        # Preserve previously shared cases while normalizing their visible workflow status.
        conn.execute(
            "UPDATE cases SET status='Sent to Organization' "
            "WHERE approved_for_company=1 AND finalized_at IS NOT NULL"
        )
        # Existing handoffs are migrated into the new organization-driven financial
        # workflow. Pre-existing automatically generated baseline results are kept
        # for audit retention but are no longer treated as completed assessments.
        legacy_shared = conn.execute(
            "SELECT case_id,company_id,finalized_at FROM cases "
            "WHERE approved_for_company=1 AND finalized_at IS NOT NULL"
        ).fetchall()
        for shared in legacy_shared:
            conn.execute(
                "INSERT OR IGNORE INTO case_financial_workflow(case_id,company_id,status,requested_at,requested_by,updated_at) "
                "VALUES(?,?,'Awaiting Organization Dataset',?,'Legacy migration',?)",
                (shared["case_id"], shared["company_id"], shared["finalized_at"], utc_now()),
            )
        conn.execute(
            "UPDATE financial_engine_results SET metadata_json=? WHERE case_id IN "
            "(SELECT case_id FROM case_financial_workflow WHERE dataset_version_id IS NULL)",
            (json.dumps({"methodology_version": "stale_pre_organization_dataset", "stale_reason": "Organization dataset submission required"}),),
        )
        conn.commit()
    finally:
        conn.close()


def _password_digest(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), 310_000).hex()


def user_count(role: str | None = None) -> int:
    """Count accounts, optionally restricted to a role (used for SOC bootstrap)."""
    conn = get_connection()
    try:
        if role:
            return int(conn.execute("SELECT COUNT(*) FROM app_users WHERE role=?", (role,)).fetchone()[0])
        return int(conn.execute("SELECT COUNT(*) FROM app_users").fetchone()[0])
    finally:
        conn.close()


def bootstrap_key_details() -> tuple[str, str, str]:
    """Return the private bootstrap key plus a safe, non-secret configuration status.

    Streamlit Community Cloud Secrets are case-sensitive. Accept both the documented
    lowercase TOML key and the uppercase environment-style spelling to avoid a silent
    setup lock when owners use either convention. The value itself is never logged or
    displayed by this function.
    """
    # Environment variables are useful for local/container deployments.
    env_key = os.environ.get("SOC_BOOTSTRAP_KEY", "").strip()
    if env_key:
        return env_key, "environment variable SOC_BOOTSTRAP_KEY", ""

    try:
        import streamlit as st
        secrets_obj = st.secrets
    except Exception:
        secrets_obj = None

    if secrets_obj is not None:
        # Top-level keys are the recommended Streamlit Community Cloud format.
        for secret_name in ("soc_bootstrap_key", "SOC_BOOTSTRAP_KEY"):
            try:
                value = secrets_obj.get(secret_name)
            except Exception:
                try:
                    value = secrets_obj[secret_name]
                except Exception:
                    value = None
            if value is not None and str(value).strip():
                return str(value).strip(), f"Streamlit Secrets ({secret_name})", ""

        # Also accept common TOML sections in case the value was placed under one.
        for section_name in ("general", "bootstrap"):
            try:
                section = secrets_obj.get(section_name)
            except Exception:
                try:
                    section = secrets_obj[section_name]
                except Exception:
                    section = None
            if section is None:
                continue
            for secret_name in ("soc_bootstrap_key", "SOC_BOOTSTRAP_KEY"):
                try:
                    value = section.get(secret_name)
                except Exception:
                    try:
                        value = section[secret_name]
                    except Exception:
                        value = None
                if value is not None and str(value).strip():
                    return str(value).strip(), f"Streamlit Secrets [{section_name}] ({secret_name})", ""

        return (
            "",
            "",
            "Streamlit Secrets are available, but no non-empty soc_bootstrap_key or "
            "SOC_BOOTSTRAP_KEY was found. Put the key at the TOML root level using the "
            "exact spelling shown below, then save and reboot the app.",
        )

    return (
        "",
        "",
        "The app runtime could not load Streamlit Secrets and no SOC_BOOTSTRAP_KEY "
        "environment variable is set. Check that the secret was saved in this exact "
        "Streamlit app's Settings → Secrets, that the TOML is valid, and then reboot the app.",
    )


def bootstrap_key() -> str:
    """Backward-compatible accessor for the configured private bootstrap key."""
    key, _source, _diagnostic = bootstrap_key_details()
    return key


def create_user(username: str, password: str, role: str, company_id: str | None = None) -> str:
    username = (username or "").strip().lower()
    if len(username) < 3 or len(username) > 64:
        raise ValueError("Username must contain between 3 and 64 characters.")
    if len(password or "") < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if role not in ROLES:
        raise ValueError("Select a valid user role.")
    if role == "Organization (Company User)":
        if not company_id:
            raise ValueError("An organization account must be linked to a company.")
        conn = get_connection()
        try:
            exists = conn.execute("SELECT 1 FROM companies WHERE company_id=? AND is_active=1", (company_id,)).fetchone()
        finally:
            conn.close()
        if not exists:
            raise ValueError("The selected organization does not exist or is inactive.")
    else:
        company_id = None
    salt = secrets.token_bytes(16).hex()
    digest = _password_digest(password, salt)
    user_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO app_users(user_id,username,password_hash,password_salt,role,company_id,created_at) VALUES(?,?,?,?,?,?,?)",
            (user_id, username, digest, salt, role, company_id, utc_now()),
        )
        conn.commit()
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise ValueError("That username is already in use.") from exc
    finally:
        conn.close()
    return user_id


def _parse_login_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _record_failed_login(conn: sqlite3.Connection, username: str, now: datetime) -> None:
    """Persist per-account failed attempts and apply a short lockout threshold."""
    current = conn.execute(
        "SELECT failed_attempts, window_started_at FROM login_attempts WHERE username=?",
        (username,),
    ).fetchone()
    now_text = now.replace(microsecond=0).isoformat()
    window_start = _parse_login_timestamp(current["window_started_at"]) if current else None
    if current and window_start and now - window_start <= timedelta(minutes=LOGIN_ATTEMPT_WINDOW_MINUTES):
        failed_attempts = int(current["failed_attempts"]) + 1
        started_text = current["window_started_at"]
    else:
        failed_attempts = 1
        started_text = now_text
    locked_until = None
    if failed_attempts >= LOGIN_MAX_FAILED_ATTEMPTS:
        locked_until = (now + timedelta(minutes=LOGIN_LOCKOUT_MINUTES)).replace(microsecond=0).isoformat()
    conn.execute(
        "INSERT INTO login_attempts(username,failed_attempts,window_started_at,locked_until,updated_at) "
        "VALUES(?,?,?,?,?) ON CONFLICT(username) DO UPDATE SET "
        "failed_attempts=excluded.failed_attempts,window_started_at=excluded.window_started_at, "
        "locked_until=excluded.locked_until,updated_at=excluded.updated_at",
        (username, failed_attempts, started_text, locked_until, now_text),
    )



def get_login_attempt_status(username: str) -> dict[str, Any]:
    """Return the current persistent lockout state for the supplied username."""
    normalized_username = (username or "").strip().lower()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    if not normalized_username:
        return {"locked": False, "remaining_seconds": 0, "failed_attempts": 0, "locked_until": None}
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT failed_attempts,window_started_at,locked_until FROM login_attempts WHERE username=?",
            (normalized_username,),
        ).fetchone()
        if not row:
            return {"locked": False, "remaining_seconds": 0, "failed_attempts": 0, "locked_until": None}
        locked_until = _parse_login_timestamp(row["locked_until"])
        if locked_until and locked_until > now:
            remaining = max(0, int((locked_until - now).total_seconds()))
            return {"locked": True, "remaining_seconds": remaining, "failed_attempts": int(row["failed_attempts"]), "locked_until": locked_until.isoformat()}
        window_started = _parse_login_timestamp(row["window_started_at"])
        if (locked_until and locked_until <= now) or (window_started and now - window_started > timedelta(minutes=LOGIN_ATTEMPT_WINDOW_MINUTES)):
            conn.execute("DELETE FROM login_attempts WHERE username=?", (normalized_username,))
            conn.commit()
            return {"locked": False, "remaining_seconds": 0, "failed_attempts": 0, "locked_until": None}
        return {"locked": False, "remaining_seconds": 0, "failed_attempts": int(row["failed_attempts"]), "locked_until": None}
    finally:
        conn.close()


def authenticate(username: str, password: str, expected_role: str | None = None) -> dict[str, Any] | None:
    """Authenticate credentials with persistent per-account lockout and role enforcement."""
    normalized_username = (username or "").strip().lower()
    now = datetime.now(timezone.utc).replace(microsecond=0)
    conn = get_connection()
    try:
        # Delete stale rows opportunistically so the lockout table remains bounded.
        retention_cutoff = (now - timedelta(days=2)).isoformat()
        conn.execute("DELETE FROM login_attempts WHERE updated_at < ?", (retention_cutoff,))

        attempts = conn.execute(
            "SELECT failed_attempts,window_started_at,locked_until FROM login_attempts WHERE username=?",
            (normalized_username,),
        ).fetchone() if normalized_username else None
        locked_until = _parse_login_timestamp(attempts["locked_until"]) if attempts else None
        if locked_until and locked_until > now:
            conn.commit()
            return None

        # Expired lockouts and expired attempt windows do not carry forward.
        if attempts and (
            (locked_until and locked_until <= now)
            or (
                (window_started := _parse_login_timestamp(attempts["window_started_at"])) is not None
                and now - window_started > timedelta(minutes=LOGIN_ATTEMPT_WINDOW_MINUTES)
            )
        ):
            conn.execute("DELETE FROM login_attempts WHERE username=?", (normalized_username,))

        row = conn.execute(
            "SELECT * FROM app_users WHERE username=? AND is_active=1", (normalized_username,)
        ).fetchone()
        valid_password = False
        if row:
            candidate = _password_digest(password or "", row["password_salt"])
            valid_password = hmac.compare_digest(candidate, row["password_hash"])

        if not row or not valid_password or (expected_role and row["role"] != expected_role):
            # Keep records only for existing accounts to avoid unbounded storage from
            # arbitrary unknown usernames. The UI intentionally uses one generic error.
            if row and normalized_username:
                _record_failed_login(conn, normalized_username, now)
            conn.commit()
            return None

        conn.execute("DELETE FROM login_attempts WHERE username=?", (normalized_username,))
        conn.execute("UPDATE app_users SET last_login_at=? WHERE user_id=?", (utc_now(), row["user_id"]))
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (row["user_id"], row["company_id"], "Login", "Successful sign-in", utc_now()),
        )
        conn.commit()
        return {
            "user_id": row["user_id"], "username": row["username"], "role": row["role"],
            "company_id": row["company_id"],
        }
    finally:
        conn.close()


def get_active_user(user_id: str) -> dict[str, Any] | None:
    conn = get_connection()
    try:
        row = conn.execute("SELECT user_id,username,role,company_id FROM app_users WHERE user_id=? AND is_active=1",
                           (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _require_soc_actor(actor_user_id: str | None) -> dict[str, Any]:
    """Require a live SOC Analyst identity for administration operations."""
    if not actor_user_id:
        raise PermissionError("An authenticated SOC Analyst account is required.")
    user = get_active_user(actor_user_id)
    if not user or user.get("role") != "SOC Analyst":
        raise PermissionError("Only an authenticated SOC Analyst can perform this action.")
    return user


def list_users(viewer_user_id: str | None = None) -> pd.DataFrame:
    _require_soc_actor(viewer_user_id)
    conn = get_connection()
    try:
        return pd.read_sql_query(
            "SELECT u.user_id,u.username,u.role,u.company_id,c.company_name,u.is_active,u.created_at,u.last_login_at "
            "FROM app_users u LEFT JOIN companies c ON c.company_id=u.company_id ORDER BY u.created_at DESC", conn)
    finally:
        conn.close()


def set_user_active(user_id: str, active: bool, actor_user_id: str | None = None) -> None:
    _require_soc_actor(actor_user_id)
    conn = get_connection()
    try:
        conn.execute("UPDATE app_users SET is_active=? WHERE user_id=?", (1 if active else 0, user_id))
        conn.commit()
    finally:
        conn.close()


def list_companies(active_only: bool = True, viewer_user_id: str | None = None) -> pd.DataFrame:
    _require_soc_actor(viewer_user_id)
    conn = get_connection()
    try:
        # The SOC picker receives only organization identity labels, never company profile or finance fields.
        query = "SELECT company_id,company_name,created_at FROM companies"
        if active_only:
            query += " WHERE is_active=1"
        query += " ORDER BY company_name"
        return pd.read_sql_query(query, conn)
    finally:
        conn.close()


def create_company(company_name: str, currency: str = "USD", industry_sector: str = "", jurisdiction: str = "",
                   profile: dict[str, Any] | None = None, created_by: str = "SOC Analyst",
                   actor_user_id: str | None = None) -> str:
    """Create an empty organization shell; only the company owner may provide financial data."""
    _require_soc_actor(actor_user_id)
    if profile is not None:
        raise PermissionError("SOC Analysts cannot provide or create company financial datasets.")
    if not (company_name or "").strip():
        raise ValueError("Company name is required.")
    company_id = str(uuid.uuid4())
    cp = {"industry_sector": industry_sector, "jurisdiction": jurisdiction, "currency": currency}
    employee_count = 0
    now = utc_now()
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO companies(company_id,company_name,industry_sector,jurisdiction,currency,fiscal_year,employee_count,data_source,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (company_id, company_name.strip(), cp.get("industry_sector", industry_sector), cp.get("jurisdiction", jurisdiction), currency,
             int(datetime.now().year), employee_count, "not_provided", now),
        )
        _adopt_unassigned_legacy_records(conn)
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return company_id


def register_company_user(company_name: str, username: str, password: str, confirm_password: str,
                          industry_sector: str = "", jurisdiction: str = "", currency: str = "USD") -> dict[str, Any]:
    """Register a standalone company account and its isolated organization atomically."""
    company_name = (company_name or "").strip()
    username = (username or "").strip().lower()
    if not company_name:
        raise ValueError("Company name is required.")
    if len(username) < 3 or len(username) > 64:
        raise ValueError("Username must contain between 3 and 64 characters.")
    if len(password or "") < 12:
        raise ValueError("Password must be at least 12 characters long.")
    if password != confirm_password:
        raise ValueError("The passwords do not match.")
    if currency not in {"USD", "EGP", "EUR", "GBP"}:
        raise ValueError("Select a supported organization currency.")
    user_id = str(uuid.uuid4())
    company_id = str(uuid.uuid4())
    salt = secrets.token_bytes(16).hex()
    digest = _password_digest(password, salt)
    now = utc_now()
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO companies(company_id,company_name,industry_sector,jurisdiction,currency,fiscal_year,employee_count,data_source,created_at) VALUES(?,?,?,?,?,?,0,'not_provided',?)",
            (company_id, company_name, industry_sector.strip(), jurisdiction.strip(), currency, datetime.now().year, now),
        )
        conn.execute(
            "INSERT INTO app_users(user_id,username,password_hash,password_salt,role,company_id,created_at) VALUES(?,?,?,?,?,?,?)",
            (user_id, username, digest, salt, "Organization (Company User)", company_id, now),
        )
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (user_id, company_id, "Organization account registered", "Standalone organization registration", now),
        )
        _adopt_unassigned_legacy_records(conn)
        conn.commit()
    except sqlite3.IntegrityError as exc:
        conn.rollback()
        raise ValueError("That username is already in use. Choose another username.") from exc
    finally:
        conn.close()
    return {"user_id": user_id, "username": username, "role": "Organization (Company User)", "company_id": company_id}


def generate_company_baseline_profile(company_id: str, user_id: str) -> dict[str, Any]:
    """Generate an illustrative baseline for the authenticated owner, never for SOC users."""
    metadata = get_company_metadata_for_owner(company_id, user_id)
    profile = json.loads(json.dumps(DEFAULT_COMPANY_PROFILE))
    cp = profile["company_profile"]
    cp.update({
        "industry_sector": metadata.get("industry_sector") or "General Business",
        "jurisdiction": metadata.get("jurisdiction") or "Not specified",
        "currency": metadata.get("currency") or "USD",
        "fiscal_year": int(metadata.get("fiscal_year") or datetime.now().year),
    })
    return profile


def get_company_profile_for_owner(company_id: str, user_id: str) -> dict[str, Any] | None:
    """Read a profile only after confirming that the caller is an active company user."""
    conn = get_connection()
    try:
        user = conn.execute("SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You are not authorized to access this organization's dataset.")
        row = conn.execute("SELECT profile_json FROM company_financial_profiles WHERE company_id=?", (company_id,)).fetchone()
        conn.execute("INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
                     (user_id, company_id, "Financial dataset viewed", "Organization owner opened financial dataset", utc_now()))
        conn.commit()
        return json.loads(row[0]) if row else None
    finally:
        conn.close()


def get_company_metadata_for_owner(company_id: str, user_id: str) -> dict[str, Any]:
    conn = get_connection()
    try:
        user = conn.execute("SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You are not authorized to access this organization.")
        row = conn.execute("SELECT * FROM companies WHERE company_id=? AND is_active=1", (company_id,)).fetchone()
        if not row:
            raise ValueError("Organization not found.")
        return dict(row)
    finally:
        conn.close()


def validate_company_profile(profile: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    def number(group: str, key: str, min_v: float | None = None, max_v: float | None = None):
        try:
            value = float(profile.get(group, {}).get(key))
            if not pd.notna(value):
                raise ValueError
            if min_v is not None and value < min_v: raise ValueError
            if max_v is not None and value > max_v: raise ValueError
        except (TypeError, ValueError):
            bounds = "" if min_v is None and max_v is None else f" (allowed: {min_v} to {max_v})"
            errors.append(f"{group}.{key} must be a valid number{bounds}.")

    cp = profile.get("company_profile", {})
    for key in ("industry_sector", "jurisdiction", "currency", "fiscal_year", "employee_count"):
        if key not in cp or str(cp.get(key, "")).strip() == "":
            errors.append(f"company_profile.{key} is required.")
    if cp.get("currency") and (len(str(cp.get("currency"))) != 3 or not str(cp.get("currency")).isalpha()):
        errors.append("company_profile.currency must be a three-letter ISO-4217 currency code.")
    if "fiscal_year" in cp:
        try:
            if int(cp["fiscal_year"]) < 2000 or int(cp["fiscal_year"]) > 2100: raise ValueError
        except (TypeError, ValueError): errors.append("company_profile.fiscal_year must be between 2000 and 2100.")
    if "employee_count" in cp:
        try:
            if int(cp["employee_count"]) < 0: raise ValueError
        except (TypeError, ValueError): errors.append("company_profile.employee_count must be a non-negative integer.")

    finance_group = profile.get("corporate_finance", {}) or {}
    try:
        configured_downtime_rate = float(finance_group.get("hourly_downtime_loss_rate", 0) or 0)
    except (TypeError, ValueError):
        configured_downtime_rate = 0.0
    if configured_downtime_rate <= 0:
        # A direct hourly loss rate is preferred; revenue-based derivation is the
        # documented fallback and therefore requires all three source inputs.
        for key, bounds in {
            "annual_revenue": (0.01, None),
            "variable_cost_pct": (0.10, 0.85),
            "operating_days_per_year": (250, 365),
        }.items():
            number("corporate_finance", key, *bounds)
    else:
        for key, bounds in {
            "annual_revenue": (0, None),
            "variable_cost_pct": (0, 1),
            "operating_days_per_year": (1, 366),
        }.items():
            if key in finance_group:
                number("corporate_finance", key, *bounds)
    if "blended_hourly_labor_rate" not in finance_group and "internal_it_overtime_rate" not in profile.get("response_legal_sla", {}):
        errors.append("Supply corporate_finance.blended_hourly_labor_rate (or the legacy response_legal_sla.internal_it_overtime_rate).")
    for key in ("blended_hourly_labor_rate", "hourly_downtime_loss_rate", "wacc_discount_rate", "cyber_liquidity_reserve", "deferred_recovery_factor"):
        if key in profile.get("corporate_finance", {}):
            number("corporate_finance", key, 0, 1 if key == "deferred_recovery_factor" else None)

    units = profile.get("business_units")
    if not isinstance(units, list) or not units:
        errors.append("business_units must contain at least one business unit.")
    else:
        unit_ids = [str(x.get("unit_id", "")).strip() for x in units if isinstance(x, dict)]
        if len(unit_ids) != len(units) or any(not x for x in unit_ids):
            errors.append("Each business unit must be an object with a non-empty unit_id.")
        if len(set(unit_ids)) != len(unit_ids):
            errors.append("Business unit IDs must be unique.")
        try:
            shares = sum(float(x.get("revenue_share_pct", 0)) for x in units)
            if shares <= 0 or shares > 1.000001:
                errors.append("Business unit revenue_share_pct values must total more than 0 and no more than 1.00.")
        except (TypeError, ValueError, AttributeError):
            errors.append("Each business unit must have a valid revenue_share_pct.")
        for i, unit in enumerate(units, 1):
            if not isinstance(unit, dict):
                errors.append(f"business_units[{i}] must be an object.")
                continue
            for key in ("unit_id", "unit_name", "revenue_share_pct", "hourly_workaround_cost", "max_tolerable_downtime_hrs"):
                if key not in unit: errors.append(f"business_units[{i}].{key} is required.")
            for key, low, high in (
                ("revenue_share_pct", 0, 1), ("hourly_workaround_cost", 0, None),
                ("max_tolerable_downtime_hrs", 0, None),
                ("avg_contract_years", 0, None), ("repeat_incident_churn_pct", 0, 1),
            ):
                if key not in unit:
                    continue
                try:
                    v = float(unit.get(key))
                    if v < low or (high is not None and v > high): raise ValueError
                except (TypeError, ValueError):
                    errors.append(f"business_units[{i}].{key} is outside its allowed range.")

    assets = profile.get("assets")
    if not isinstance(assets, list):
        errors.append("assets must be a JSON array (it may be empty).")
    else:
        asset_ids = [str(x.get("asset_id", "")).strip() for x in assets if isinstance(x, dict)]
        if len(asset_ids) != len(assets) or any(not x for x in asset_ids):
            errors.append("Each asset must be an object with a non-empty asset_id.")
        if len(set(asset_ids)) != len(asset_ids):
            errors.append("Asset IDs must be unique.")
        for i, asset in enumerate(assets, 1):
            if not isinstance(asset, dict):
                errors.append(f"assets[{i}] must be an object.")
                continue
            for key in ("asset_id", "hostname", "mapped_unit_id", "replacement_value", "standard_restoration_cost", "emergency_cloud_hourly_rate", "stores_pii", "max_records"):
                if key not in asset: errors.append(f"assets[{i}].{key} is required.")
            for key in ("replacement_value", "standard_restoration_cost", "emergency_cloud_hourly_rate", "max_records"):
                try:
                    if float(asset.get(key)) < 0: raise ValueError
                except (TypeError, ValueError):
                    errors.append(f"assets[{i}].{key} must be a non-negative number.")
            if not isinstance(asset.get("stores_pii"), bool):
                errors.append(f"assets[{i}].stores_pii must be true or false.")
            if str(asset.get("mapped_unit_id", "")) not in set(unit_ids if isinstance(units, list) else []):
                errors.append(f"assets[{i}].mapped_unit_id must reference a defined business unit.")
            for key in ("criticality_tier", "business_process"):
                if not str(asset.get(key, "")).strip():
                    errors.append(f"assets[{i}].{key} is required for the BIA inventory.")
            for key in ("materiality_weight", "rto_hours", "rpo_hours", "mtd_hours"):
                try:
                    v = float(asset.get(key))
                    if not pd.notna(v) or v < 0:
                        raise ValueError
                except (TypeError, ValueError):
                    errors.append(f"assets[{i}].{key} must be a finite non-negative number.")
            rates = asset.get("hourly_loss_rates") or {}
            for point in ("1h", "4h", "8h", "24h"):
                try:
                    rate = float(rates.get(point))
                    if not pd.notna(rate) or rate <= 0:
                        raise ValueError
                except (TypeError, ValueError, AttributeError):
                    errors.append(f"assets[{i}].hourly_loss_rates.{point} must be a positive number.")
            state_weights = asset.get("operational_state_weights") or {}
            for state in ("outage", "degraded", "failover"):
                try:
                    weight = float(state_weights.get(state))
                    if not pd.notna(weight) or not 0 <= weight <= 1:
                        raise ValueError
                except (TypeError, ValueError):
                    errors.append(f"assets[{i}].operational_state_weights.{state} must be between 0 and 1.")

    response_group = profile.get("response_legal_sla", {})
    for key in ("external_dfir_hourly_rate", "external_legal_hourly_rate"):
        number("response_legal_sla", key, 0, None)
    for key in (
        "internal_it_overtime_rate", "dfir_retainer_balance", "notification_cost_per_record",
        "monitoring_cost_per_record", "monitoring_enrollment_pct", "crisis_pr_fixed_fee",
        "sla_penalty_per_day", "notification_deadline_hours", "cost_per_record",
    ):
        if key in response_group:
            number("response_legal_sla", key, 0, 1 if key == "monitoring_enrollment_pct" else None)
    if "cost_per_record" not in response_group and not {
        "notification_cost_per_record", "monitoring_cost_per_record", "monitoring_enrollment_pct"
    }.issubset(response_group):
        errors.append("response_legal_sla.cost_per_record is required (or supply the legacy notification and monitoring per-record fields).")
    insurance_group = profile.get("cyber_insurance", {})
    for key in ("aggregate_limit", "retention_deductible"):
        number("cyber_insurance", key, 0, None)
    for key in (
        "annual_premium", "bi_waiting_period_hrs", "sublimit_forensics", "sublimit_notification",
        "coinsurance_pct", "first_claim_renewal_hike_pct", "repeat_claim_renewal_hike_pct",
    ):
        if key in insurance_group:
            number("cyber_insurance", key, 0, 1 if key in {"coinsurance_pct", "first_claim_renewal_hike_pct", "repeat_claim_renewal_hike_pct"} else None)
    if "policy_active" not in insurance_group:
        errors.append("cyber_insurance.policy_active is required.")
    if "coinsurance_pct" in insurance_group:
        number("cyber_insurance", "coinsurance_pct", 0, 1)

    assessment = profile.get("financial_assessment") or {}
    if not isinstance(assessment, dict):
        errors.append("financial_assessment must be an object containing BIA, FAIR, materiality and simulation settings.")
    else:
        if assessment.get("operating_hours_basis") not in {"working", "calendar"}:
            errors.append("financial_assessment.operating_hours_basis must be 'working' or 'calendar'.")
        materiality = assessment.get("materiality") or {}
        for key in ("absolute_currency_threshold", "annual_revenue_pct", "deductible_pct", "aggregation_window_hours"):
            try:
                value = float(materiality.get(key))
                if not pd.notna(value) or value < 0:
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"financial_assessment.materiality.{key} must be a finite non-negative number.")
        for key in ("annual_revenue_pct",):
            try:
                if float(materiality.get(key)) > 1:
                    errors.append(f"financial_assessment.materiality.{key} must be a fraction between 0 and 1.")
            except (TypeError, ValueError):
                pass
        uncertainty = assessment.get("uncertainty") or {}
        if uncertainty.get("distribution_type") not in {"triangular", "pert", "lognormal"}:
            errors.append("financial_assessment.uncertainty.distribution_type must be triangular, pert or lognormal.")
        try:
            iterations = int(uncertainty.get("simulation_iterations"))
            if not 1000 <= iterations <= 100000:
                raise ValueError
        except (TypeError, ValueError):
            errors.append("financial_assessment.uncertainty.simulation_iterations must be between 1,000 and 100,000.")
        try:
            int(uncertainty.get("random_seed"))
        except (TypeError, ValueError):
            errors.append("financial_assessment.uncertainty.random_seed must be an integer.")
        ranges = assessment.get("fair_loss_ranges") or {}
        required_ranges = ("workforce", "productivity", "investigation", "asset_recovery", "regulatory", "customer_compensation", "legal_claims", "contractual_penalties", "data_exposure")
        for module in required_ranges:
            values = ranges.get(module) or {}
            try:
                lo = float(values.get("minimum_factor"))
                mode = float(values.get("most_likely_factor"))
                hi = float(values.get("maximum_factor"))
                if not (0 < lo <= mode <= hi):
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"financial_assessment.fair_loss_ranges.{module} requires positive ordered minimum_factor, most_likely_factor and maximum_factor values.")
        weights = assessment.get("loss_module_weights") or {}
        for group, modules in {
            "primary": ("workforce", "productivity", "investigation", "asset_recovery"),
            "secondary": ("regulatory", "customer_compensation", "legal_claims", "contractual_penalties", "data_exposure"),
        }.items():
            group_values = weights.get(group) or {}
            for module in modules:
                try:
                    weight = float(group_values.get(module))
                    if not pd.notna(weight) or weight < 0:
                        raise ValueError
                except (TypeError, ValueError):
                    errors.append(f"financial_assessment.loss_module_weights.{group}.{module} must be a non-negative number.")
        for key in ("rto_breach_cost", "rpo_breach_cost", "mtd_breach_cost"):
            try:
                if float((assessment.get("bia_breach_penalties") or {}).get(key)) < 0:
                    raise ValueError
            except (TypeError, ValueError):
                errors.append(f"financial_assessment.bia_breach_penalties.{key} must be a non-negative number.")

    if not errors:
        profile.setdefault("corporate_finance", {})["contribution_margin_pct"] = 1 - float(profile["corporate_finance"]["variable_cost_pct"])
    return errors


def save_company_profile_for_owner(
    company_id: str, user_id: str, profile: dict[str, Any],
    source_file: str = "", data_source: str = "uploaded",
) -> int:
    """Save and version an Organization-owned dataset without exposing it to SOC users."""
    errors = validate_company_profile(profile)
    if errors:
        raise ValueError("\n".join(errors))
    if data_source not in {"uploaded", "generated"}:
        raise ValueError("Dataset source must be uploaded or generated.")

    profile_json = json.dumps(profile, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    dataset_hash = hashlib.sha256(profile_json.encode("utf-8")).hexdigest()
    company_data = profile.get("company_profile", {})
    currency = str(company_data.get("currency") or "USD").upper()
    now = utc_now()
    affected_case_ids: list[str] = []
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT role,company_id,username FROM app_users WHERE user_id=? AND is_active=1", (user_id,)
        ).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You cannot update another organization's financial dataset.")

        next_version = int(conn.execute(
            "SELECT COALESCE(MAX(version_number),0)+1 FROM company_financial_dataset_versions WHERE company_id=?",
            (company_id,),
        ).fetchone()[0])
        cursor = conn.execute(
            "INSERT INTO company_financial_dataset_versions(company_id,version_number,source_type,source_file,profile_json,dataset_hash,currency,submitted_by,submitted_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (company_id, next_version, data_source, source_file or ("System-generated financial dataset" if data_source == "generated" else "Organization financial dataset"),
             profile_json, dataset_hash, currency, user["username"], now),
        )
        dataset_version_id = int(cursor.lastrowid)

        conn.execute(
            "UPDATE companies SET industry_sector=?,jurisdiction=?,currency=?,fiscal_year=?,employee_count=?,data_source=? WHERE company_id=?",
            (company_data.get("industry_sector", ""), company_data.get("jurisdiction", ""),
             currency, int(company_data.get("fiscal_year", datetime.now().year)),
             int(company_data.get("employee_count", 0) or 0), data_source, company_id),
        )
        conn.execute(
            "INSERT INTO company_financial_profiles(company_id,profile_json,source_file,updated_by,updated_at) VALUES(?,?,?,?,?) "
            "ON CONFLICT(company_id) DO UPDATE SET profile_json=excluded.profile_json,source_file=excluded.source_file,updated_by=excluded.updated_by,updated_at=excluded.updated_at",
            (company_id, profile_json, source_file or ("System-generated financial dataset" if data_source == "generated" else "Organization financial dataset"), user["username"], now),
        )

        # A new version automatically invalidates only incidents that had already
        # been associated with the previous company dataset. Pending incidents
        # still require an explicit case-specific submission by the Organization.
        assigned = conn.execute(
            "SELECT case_id FROM case_financial_workflow WHERE company_id=? AND dataset_version_id IS NOT NULL",
            (company_id,),
        ).fetchall()
        affected_case_ids = [str(row["case_id"]) for row in assigned]
        conn.execute(
            "UPDATE case_financial_workflow SET dataset_version_id=?,status='Recalculation Required',"
            "calculation_completed_at=NULL,last_error='',updated_at=? "
            "WHERE company_id=? AND dataset_version_id IS NOT NULL",
            (dataset_version_id, now, company_id),
        )
        conn.execute(
            "UPDATE financial_engine_results SET metadata_json=? WHERE case_id IN "
            "(SELECT case_id FROM case_financial_workflow WHERE company_id=? AND dataset_version_id IS NOT NULL)",
            (json.dumps({"methodology_version": "stale", "stale_reason": "Organization financial dataset version changed"}), company_id),
        )
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (user_id, company_id, "Financial dataset version created",
             f"Version {next_version} ({data_source}) saved; {len(affected_case_ids)} previously submitted incident(s) require recalculation.", now),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    # Recalculate only cases with an existing Organization submission. New pending
    # cases remain Awaiting Organization Dataset until explicitly submitted.
    if affected_case_ids:
        try:
            from modules.automated_assessment import process_automated_assessments
            for selected_case_id in affected_case_ids:
                process_automated_assessments(case_id=selected_case_id, force=True)
        except Exception:
            # Startup processing retries any case that remains marked for recalculation.
            pass
    return dataset_version_id


def upload_company_logs(company_id: str, user_id: str, records: list[dict[str, Any]], source_file: str) -> int:
    conn = get_connection()
    try:
        user = conn.execute("SELECT role,company_id,username FROM app_users WHERE user_id=? AND is_active=1", (user_id,)).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You cannot upload logs to another organization's workspace.")
        now = utc_now()
        conn.executemany(
            "INSERT INTO organization_log_records(company_id,payload_json,source_file,created_at,uploaded_by) VALUES(?,?,?,?,?)",
            [(company_id, json.dumps(row, ensure_ascii=False, default=str), source_file, now, user["username"]) for row in records],
        )
        conn.execute("INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
                     (user_id, company_id, "Log dataset uploaded", f"{len(records)} record(s) from {source_file}", now))
        conn.commit()
        return len(records)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_org_log_summary(company_id: str, user_id: str) -> tuple[int, list[dict[str, Any]]]:
    conn = get_connection()
    try:
        user = conn.execute("SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You cannot view another organization's logs.")
        count = conn.execute("SELECT COUNT(*) FROM organization_log_records WHERE company_id=?", (company_id,)).fetchone()[0]
        rows = conn.execute("SELECT source_file,COUNT(*) AS records,MAX(created_at) AS uploaded_at FROM organization_log_records WHERE company_id=? GROUP BY source_file ORDER BY uploaded_at DESC", (company_id,)).fetchall()
        return int(count), [dict(row) for row in rows]
    finally:
        conn.close()


def save_case_risk_assessment(case_id: str, company_id: str, values: dict[str, Any], analyst: str, actor_user_id: str) -> None:
    if values.get("overall_risk") not in {"Low", "Moderate", "High", "Critical"}:
        raise ValueError("Select an overall NIST risk rating.")
    if values.get("likelihood", "Moderate") not in {"Very Low", "Low", "Moderate", "High", "Very High"}:
        raise ValueError("Select a valid likelihood rating.")
    if not (values.get("approved_summary") or "").strip():
        raise ValueError("Add an organization-safe case summary before saving the assessment.")

    def _clean_text(value: Any) -> str:
        return str(value or "").strip()

    auto_assets = [str(x).strip() for x in values.get("auto_affected_assets", []) if str(x).strip()]
    affected_assets = [str(x).strip() for x in values.get("affected_assets", []) if str(x).strip()]
    try:
        confirmed_exposed_records = max(0, int(values.get("confirmed_exposed_records", 0) or 0))
        auto_alert_count = max(0, int(values.get("auto_alert_count", 0) or 0))
        auto_control_effectiveness = float(values.get("auto_control_effectiveness", 0.50) if values.get("auto_control_effectiveness") is not None else 0.50)
    except (TypeError, ValueError) as exc:
        raise ValueError("Automated NIST assessment fields contain an invalid number.") from exc
    if not 0 <= auto_control_effectiveness <= 1:
        raise ValueError("Automated control effectiveness must be between 0 and 1.")
    exposure_status = _clean_text(values.get("exposure_status", "No Evidence")) or "No Evidence"
    if exposure_status not in {"No Evidence", "Confirmed"}:
        raise ValueError("Exposure status must be No Evidence or Confirmed.")
    if exposure_status != "Confirmed":
        confirmed_exposed_records = 0
    auto_likelihood = _clean_text(values.get("auto_likelihood", "Moderate")) or "Moderate"
    auto_overall_risk = _clean_text(values.get("auto_overall_risk", "Moderate")) or "Moderate"
    if auto_likelihood not in {"Low", "Moderate", "High"} or auto_overall_risk not in {"Low", "Moderate", "High"}:
        raise ValueError("Automated risk ratings must be Low, Moderate, or High.")

    conn = get_connection()
    try:
        actor = conn.execute("SELECT role FROM app_users WHERE user_id=? AND is_active=1", (actor_user_id,)).fetchone()
        if not actor or actor["role"] != "SOC Analyst":
            raise PermissionError("Only an authenticated SOC Analyst may update incident risk assessments.")
        case = conn.execute("SELECT company_id,status,approved_for_company FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not case:
            raise ValueError("Incident case not found.")
        if not company_id or case["company_id"] != company_id:
            raise PermissionError("The case does not belong to the selected organization.")
        if case["approved_for_company"] or case["status"] == "Sent to Organization":
            raise PermissionError("This case has been sent to the organization. Revoke organization access before editing it.")
        try:
            control_effectiveness = float(values.get("control_effectiveness", 0.5) if values.get("control_effectiveness") is not None else 0.5)
        except (TypeError, ValueError):
            raise ValueError("Control effectiveness must be a number between 0 and 1.")
        if not 0 <= control_effectiveness <= 1:
            raise ValueError("Control effectiveness must be between 0 and 1.")

        conn.execute(
            "INSERT INTO case_risk_assessments("
            "case_id,threat_source,threat_event,vulnerability,existing_controls,control_effectiveness,likelihood,"
            "adverse_impact,overall_risk,recommended_actions,approved_summary,technical_findings,affected_assets_json,"
            "confirmed_incident,auto_threat_source,auto_threat_event,auto_affected_assets_json,exposure_status,"
            "confirmed_exposed_records,auto_likelihood,auto_overall_risk,auto_control_effectiveness,auto_alert_count,updated_by,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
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
            "updated_by=excluded.updated_by,updated_at=excluded.updated_at",
            (
                case_id, _clean_text(values.get("threat_source")), _clean_text(values.get("threat_event")),
                _clean_text(values.get("vulnerability")), _clean_text(values.get("existing_controls")),
                control_effectiveness, values.get("likelihood", "Moderate"), _clean_text(values.get("adverse_impact")),
                values.get("overall_risk", "Moderate"), _clean_text(values.get("recommended_actions")),
                _clean_text(values.get("approved_summary")), _clean_text(values.get("technical_findings")),
                json.dumps(affected_assets, ensure_ascii=False), 1 if values.get("confirmed_incident") else 0,
                _clean_text(values.get("auto_threat_source")), _clean_text(values.get("auto_threat_event")),
                json.dumps(auto_assets, ensure_ascii=False), exposure_status, confirmed_exposed_records,
                auto_likelihood, auto_overall_risk, auto_control_effectiveness, auto_alert_count,
                analyst, utc_now(),
            ),
        )
        conn.execute("UPDATE cases SET approved_for_company=0,finalized_at=NULL,updated_at=? WHERE case_id=?", (utc_now(), case_id))
        conn.commit()
    finally:
        conn.close()

def get_case_risk_for_analyst(case_id: str, company_id: str, viewer_user_id: str) -> dict[str, Any] | None:
    conn = get_connection()
    try:
        actor = conn.execute("SELECT role FROM app_users WHERE user_id=? AND is_active=1", (viewer_user_id,)).fetchone()
        if not actor or actor["role"] != "SOC Analyst":
            raise PermissionError("Only authenticated SOC Analysts may view internal risk assessment records.")
        row = conn.execute(
            "SELECT r.* FROM case_risk_assessments r JOIN cases c ON c.case_id=r.case_id WHERE r.case_id=? AND c.company_id=?",
            (case_id, company_id),
        ).fetchone()
        if not row:
            return None
        out = dict(row)
        out["affected_assets"] = json.loads(out.pop("affected_assets_json") or "[]")
        out["auto_affected_assets"] = json.loads(out.pop("auto_affected_assets_json") or "[]")
        out["automated_details"] = json.loads(out.get("automated_details_json") or "{}")
        return out
    finally:
        conn.close()


def get_financial_workflow_for_analyst(case_id: str, company_id: str, viewer_user_id: str) -> dict[str, Any]:
    """Return workflow status only; never return Organization dataset contents."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT role FROM app_users WHERE user_id=? AND is_active=1", (viewer_user_id,)
        ).fetchone()
        case = conn.execute("SELECT company_id,approved_for_company FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not user or user["role"] != "SOC Analyst" or not case or case["company_id"] != company_id:
            raise PermissionError("Only the selected organization's SOC Analyst may view this workflow status.")
        if not case["approved_for_company"]:
            return {"status": "Not Submitted", "requested_at": None, "calculation_completed_at": None}
        row = conn.execute(
            "SELECT status,requested_at,requested_by,calculation_completed_at,updated_at "
            "FROM case_financial_workflow WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        return dict(row) if row else {"status": "Awaiting Organization Dataset"}
    finally:
        conn.close()


def get_financial_workflow_for_owner(case_id: str, company_id: str, user_id: str) -> dict[str, Any]:
    """Return a case's dataset workflow to the owning Organization user only."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)
        ).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("Only the owning Organization may view its financial workflow.")
        row = conn.execute(
            "SELECT w.status,w.requested_at,w.requested_by,w.calculation_completed_at,w.last_error,w.updated_at,"
            "v.version_number,v.source_type,v.source_file,v.currency,v.submitted_at,v.dataset_hash "
            "FROM case_financial_workflow w LEFT JOIN company_financial_dataset_versions v "
            "ON v.dataset_version_id=w.dataset_version_id WHERE w.case_id=? AND w.company_id=?",
            (case_id, company_id),
        ).fetchone()
        if not row:
            raise ValueError("No financial assessment request exists for this incident.")
        return dict(row)
    finally:
        conn.close()


def get_current_financial_dataset_summary(company_id: str, user_id: str) -> dict[str, Any] | None:
    """Return metadata for the current Organization-owned dataset, not its contents."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)
        ).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("Only the owning Organization may inspect its financial dataset metadata.")
        row = conn.execute(
            "SELECT version_number,source_type,source_file,currency,submitted_at,dataset_hash "
            "FROM company_financial_dataset_versions WHERE company_id=? ORDER BY version_number DESC LIMIT 1",
            (company_id,),
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def submit_company_financial_dataset_for_case(case_id: str, company_id: str, user_id: str) -> dict[str, Any]:
    """Associate the current valid company dataset with one shared incident and run it."""
    conn = get_connection()
    try:
        actor = conn.execute(
            "SELECT role,company_id,username FROM app_users WHERE user_id=? AND is_active=1", (user_id,)
        ).fetchone()
        case = conn.execute(
            "SELECT company_id,finalized_at,approved_for_company FROM cases WHERE case_id=?", (case_id,)
        ).fetchone()
        if not actor or actor["role"] != "Organization (Company User)" or actor["company_id"] != company_id:
            raise PermissionError("Only the owning Organization account may submit this dataset.")
        if not case or case["company_id"] != company_id or not case["finalized_at"] or not case["approved_for_company"]:
            raise PermissionError("This incident is not currently shared with your Organization.")
        profile_row = conn.execute(
            "SELECT profile_json FROM company_financial_profiles WHERE company_id=?", (company_id,)
        ).fetchone()
        dataset_row = conn.execute(
            "SELECT dataset_version_id,version_number,source_type,dataset_hash FROM company_financial_dataset_versions "
            "WHERE company_id=? ORDER BY version_number DESC LIMIT 1", (company_id,)
        ).fetchone()
        if not profile_row or not dataset_row:
            raise ValueError("Generate or upload a valid Organization financial dataset before submitting it.")
        profile = json.loads(profile_row["profile_json"] or "{}")
        errors = validate_company_profile(profile)
        if errors:
            raise ValueError("The current financial dataset failed validation:\\n- " + "\\n- ".join(errors))
        now = utc_now()
        conn.execute(
            "UPDATE case_financial_workflow SET status='Dataset Submitted',dataset_version_id=?,"
            "calculation_completed_at=NULL,last_error='',updated_at=? WHERE case_id=? AND company_id=?",
            (int(dataset_row["dataset_version_id"]), now, case_id, company_id),
        )
        conn.execute(
            "UPDATE financial_engine_results SET metadata_json=? WHERE case_id=? AND company_id=?",
            (json.dumps({"methodology_version": "stale", "stale_reason": "A new Organization dataset submission is being processed"}), case_id, company_id),
        )
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (user_id, company_id, "Financial dataset submitted for incident",
             f"Case {case_id} associated with dataset version {dataset_row['version_number']} ({dataset_row['source_type']}).", now),
        )
        conn.execute(
            "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
            (case_id, "Organization financial dataset submitted",
             f"Organization submitted financial dataset version {dataset_row['version_number']} for assessment.",
             actor["username"], now),
        )
        conn.commit()
        version = int(dataset_row["version_number"])
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    from modules.automated_assessment import process_automated_assessments
    process_automated_assessments(case_id=case_id, force=True)
    return get_financial_workflow_for_owner(case_id, company_id, user_id)


def approve_case_for_company(case_id: str, analyst: str, actor_user_id: str, company_id: str) -> None:
    """Perform the explicit SOC-to-organization handoff and lock the case."""
    conn = get_connection()
    try:
        actor = conn.execute("SELECT role FROM app_users WHERE user_id=? AND is_active=1", (actor_user_id,)).fetchone()
        if not actor or actor["role"] != "SOC Analyst":
            raise PermissionError("Only an authenticated SOC Analyst may send a case to an organization.")
        org = conn.execute("SELECT 1 FROM companies WHERE company_id=? AND is_active=1", (company_id,)).fetchone()
        if not org:
            raise ValueError("Select an active target organization before sending the case.")
        row = conn.execute(
            "SELECT c.company_id,c.status,c.approved_for_company,r.approved_summary,r.overall_risk "
            "FROM cases c LEFT JOIN case_risk_assessments r ON r.case_id=c.case_id WHERE c.case_id=?",
            (case_id,),
        ).fetchone()
        if not row:
            raise ValueError("Incident case not found.")
        if row["company_id"] and row["company_id"] != company_id:
            raise PermissionError("The case is assigned to a different organization. Reassign it before sending.")
        if row["approved_for_company"] or row["status"] == "Sent to Organization":
            raise ValueError("This case has already been sent to the organization.")
        if not row["approved_summary"] or not row["overall_risk"]:
            raise ValueError("Complete and save the NIST assessment and approved company-facing summary first.")
        conflicting_alerts = conn.execute(
            "SELECT COUNT(*) FROM case_alerts ca JOIN alerts a ON a.alert_id=ca.alert_id "
            "WHERE ca.case_id=? AND ca.unlinked_at IS NULL AND a.company_id IS NOT NULL AND a.company_id<>?",
            (case_id, company_id),
        ).fetchone()[0]
        if conflicting_alerts:
            raise PermissionError("The case contains alerts assigned to another organization and cannot be shared.")

        now = utc_now()
        conn.execute(
            "UPDATE cases SET company_id=?,status='Sent to Organization',finalized_at=?,approved_for_company=1,closed_at=NULL,updated_at=? WHERE case_id=?",
            (company_id, now, now, case_id),
        )
        conn.execute(
            "INSERT INTO case_financial_workflow(case_id,company_id,status,requested_at,requested_by,updated_at) "
            "VALUES(?,?,'Awaiting Organization Dataset',?,?,?) "
            "ON CONFLICT(case_id) DO UPDATE SET company_id=excluded.company_id,status='Awaiting Organization Dataset',"
            "requested_at=excluded.requested_at,requested_by=excluded.requested_by,dataset_version_id=NULL,"
            "calculation_completed_at=NULL,last_error='',updated_at=excluded.updated_at",
            (case_id, company_id, now, analyst, now),
        )
        # Preserve any previous automatic baseline result for audit purposes, but
        # make it unavailable as a current financial assessment until the owner
        # submits a case-associated dataset.
        conn.execute(
            "UPDATE financial_engine_results SET metadata_json=? WHERE case_id=?",
            (json.dumps({"methodology_version": "stale_pre_organization_dataset", "stale_reason": "Awaiting Organization dataset submission"}), case_id),
        )
        conn.execute(
            "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
            (case_id, "Case sent to organization", f"Approved incident case shared with organization {company_id}; financial assessment is awaiting its dataset.", analyst, now),
        )
        conn.execute(
            "INSERT INTO activities(event,details,actor,created_at) VALUES(?,?,?,?)",
        ("Case sent to organization", f"{case_id} sent to organization {company_id}; awaiting Organization financial dataset.", analyst, now),
        )
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (actor_user_id, company_id, "Case shared with organization", f"Case {case_id} sent to organization; financial status Awaiting Organization Dataset.", now),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    try:
        from modules.automated_assessment import process_automated_assessments
        process_automated_assessments(case_id=case_id)
    except Exception:
        pass


def revoke_case_company_access(case_id: str, analyst: str, actor_user_id: str, company_id: str) -> None:
    conn = get_connection()
    try:
        actor = conn.execute("SELECT role FROM app_users WHERE user_id=? AND is_active=1", (actor_user_id,)).fetchone()
        case = conn.execute("SELECT company_id FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not actor or actor["role"] != "SOC Analyst" or not case or case["company_id"] != company_id:
            raise PermissionError("Only the selected organization's authenticated SOC Analyst may revoke sharing.")
        now = utc_now()
        conn.execute(
            "UPDATE cases SET approved_for_company=0,finalized_at=NULL,status='In Progress',closed_at=NULL,updated_at=? WHERE case_id=? AND company_id=?",
            (now, case_id, company_id),
        )
        conn.execute(
            "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
            (case_id, "Organization access revoked", "Organization read-only access was revoked by SOC; the case returned to investigation.", analyst, now),
        )
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (actor_user_id, company_id, "Organization case access revoked", f"Access revoked for case {case_id}.", now),
        )
        conn.commit()
    finally:
        conn.close()
    try:
        from modules.automated_assessment import process_automated_assessments
        process_automated_assessments(case_id=case_id)
    except Exception:
        pass

def get_finalized_cases_for_company(company_id: str, user_id: str) -> list[dict[str, Any]]:
    """Return only tenant-approved automated risk and financial results."""
    conn = get_connection()
    try:
        user = conn.execute("SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You cannot view cases outside your organization.")
        rows = conn.execute(
            "SELECT c.case_id,c.title,c.status,c.priority,c.created_at,c.finalized_at, "
            "r.threat_source,r.threat_event,r.existing_controls,r.control_effectiveness,r.overall_risk,r.likelihood, "
            "r.adverse_impact,r.recommended_actions,r.approved_summary,r.automated_details_json, "
            "r.likelihood_score,r.impact_score,r.risk_score,r.confidence_level,r.residual_risk_score,r.control_effectiveness_status, "
            "f.gross_incident_loss,f.insurance_recovery,f.net_company_loss,f.category_json,f.metadata_json,co.currency,"
            "w.status AS financial_status,w.requested_at AS financial_requested_at,"
            "w.calculation_completed_at AS financial_calculated_at,w.last_error AS financial_error "
            "FROM cases c JOIN case_risk_assessments r ON r.case_id=c.case_id "
            "LEFT JOIN financial_engine_results f ON f.case_id=c.case_id "
            "LEFT JOIN case_financial_workflow w ON w.case_id=c.case_id AND w.company_id=c.company_id "
            "JOIN companies co ON co.company_id=c.company_id "
            "WHERE c.company_id=? AND c.finalized_at IS NOT NULL AND c.approved_for_company=1 "
            "ORDER BY c.finalized_at DESC", (company_id,)
        ).fetchall()
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (user_id, company_id, "Finalized reports viewed", "Tenant-filtered automated assessment results opened", utc_now()),
        )
        conn.commit()
        output = []
        for row in rows:
            item = dict(row)
            try:
                item["automated_risk_assessment"] = json.loads(item.pop("automated_details_json") or "{}")
            except (TypeError, ValueError, json.JSONDecodeError):
                item["automated_risk_assessment"] = {}
            try:
                financial_metadata = json.loads(item.get("metadata_json") or "{}")
            except (TypeError, ValueError, json.JSONDecodeError):
                financial_metadata = {}
            if item.get("financial_status") == "Financial Impact Ready" and financial_metadata.get("methodology_version") == "per_incident_v3_auto":
                item["financial_breakdown"] = json.loads(item.pop("category_json") or "{}")
                item["financial_metadata"] = financial_metadata
            else:
                item["financial_breakdown"] = {}
                item["financial_metadata"] = {}
                item["gross_incident_loss"] = None
                item["insurance_recovery"] = None
                item["net_company_loss"] = None
                item.pop("category_json", None)
            if not item.get("financial_status"):
                item["financial_status"] = "Awaiting Organization Dataset"
            item.pop("metadata_json", None)
            output.append(item)
        return output
    finally:
        conn.close()


def get_company_incident_financial_inputs(case_id: str, company_id: str, user_id: str) -> dict[str, Any]:
    """Read incident-specific money inputs only for the owning Organization user."""
    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)
        ).fetchone()
        case = conn.execute(
            "SELECT company_id,finalized_at,approved_for_company FROM cases WHERE case_id=?", (case_id,)
        ).fetchone()
        if (
            not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id
            or not case or case["company_id"] != company_id
            or not case["finalized_at"] or not case["approved_for_company"]
        ):
            raise PermissionError("Only the owning Organization user may access incident-specific financial inputs.")
        row = conn.execute(
            "SELECT inputs_json FROM company_incident_financial_inputs WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        return json.loads(row[0]) if row else {}
    finally:
        conn.close()


def save_company_incident_financial_inputs(
    case_id: str, company_id: str, user_id: str, values: dict[str, Any]
) -> None:
    """Save documented incident-specific financial amounts in an Organization-only store."""
    allowed = (
        # SOC-confirmed penalties, rebates, fines and logistics are immutable
        # operational facts after handoff, not Organization-editable expenses.
        "potential_regulatory_exposure", "gross_loss_override",
        "customer_compensation", "legal_claims",
    )
    clean: dict[str, Any] = {}
    for key in allowed:
        raw = (values or {}).get(key, 0)
        try:
            number = float(raw or 0)
        except (TypeError, ValueError, OverflowError):
            raise ValueError(f"{key.replace('_', ' ').title()} must be a non-negative number.")
        if not pd.notna(number) or number < 0 or number == float("inf"):
            raise ValueError(f"{key.replace('_', ' ').title()} must be a finite, non-negative number.")
        clean[key] = round(number, 2)
    clean["gross_loss_override_reason"] = str((values or {}).get("gross_loss_override_reason") or "").strip()
    if clean["gross_loss_override"] > 0 and not clean["gross_loss_override_reason"]:
        raise ValueError("Provide an audit reason or evidence reference when using a gross-loss override.")

    # Invoice and settlement overrides are individually approval-gated. Approved
    # entries retain the authenticated approver and timestamp for auditability.
    invoice_overrides = {}
    supplied_invoices = (values or {}).get("invoice_overrides") or {}
    for key in ("dfir", "legal", "recovery", "logistics", "insurance_settlement"):
        raw = supplied_invoices.get(key) or {}
        try:
            amount = float(raw.get("amount", 0) or 0)
        except (TypeError, ValueError, OverflowError):
            raise ValueError(f"{key.replace('_', ' ').title()} invoice amount must be a valid non-negative number.")
        if not pd.notna(amount) or amount < 0 or amount == float("inf"):
            raise ValueError(f"{key.replace('_', ' ').title()} invoice amount must be finite and non-negative.")
        status = str(raw.get("approval_status", "Pending") or "Pending")
        if status not in {"Pending", "Approved", "Rejected"}:
            raise ValueError(f"{key.replace('_', ' ').title()} approval status must be Pending, Approved or Rejected.")
        reference = str(raw.get("reference", "") or "").strip()
        if amount > 0 and status == "Approved" and not reference:
            raise ValueError(f"A source reference is required before approving the {key.replace('_', ' ')} override.")
        invoice_overrides[key] = {
            "amount": round(amount, 2), "reference": reference,
            "approval_status": status,
            "approved_by": None, "approved_at": None,
        }
    clean["invoice_overrides"] = invoice_overrides

    conn = get_connection()
    try:
        user = conn.execute(
            "SELECT role,company_id,username FROM app_users WHERE user_id=? AND is_active=1", (user_id,)
        ).fetchone()
        case = conn.execute(
            "SELECT company_id,finalized_at,approved_for_company FROM cases WHERE case_id=?", (case_id,)
        ).fetchone()
        if (
            not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id
            or not case or case["company_id"] != company_id
            or not case["finalized_at"] or not case["approved_for_company"]
        ):
            raise PermissionError("Only the owning Organization user may update financial inputs for a finalized shared incident.")
        for invoice in clean["invoice_overrides"].values():
            if invoice["approval_status"] == "Approved" and invoice["amount"] > 0:
                invoice["approved_by"] = user["username"]
                invoice["approved_at"] = utc_now()
        conn.execute(
            "INSERT INTO company_incident_financial_inputs(case_id,company_id,inputs_json,updated_by,updated_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET company_id=excluded.company_id, "
            "inputs_json=excluded.inputs_json,updated_by=excluded.updated_by,updated_at=excluded.updated_at",
            (case_id, company_id, json.dumps(clean, ensure_ascii=False), user["username"], utc_now()),
        )
        conn.execute("DELETE FROM financial_engine_results WHERE case_id=?", (case_id,))
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (user_id, company_id, "Incident financial inputs updated", f"Organization updated incident-specific direct expenses / override for case {case_id}", utc_now()),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_company_financial_summary_for_owner(company_id: str, user_id: str) -> dict[str, Any]:
    """Return company-owned financial data only after a server-side tenant check."""
    profile = get_company_profile_for_owner(company_id, user_id)
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT f.case_id,f.company_id,f.gross_incident_loss,f.insurance_recovery,f.net_company_loss, "
            "f.category_json,f.metadata_json,f.computed_at,c.title,c.finalized_at FROM financial_engine_results f "
            "JOIN cases c ON c.case_id=f.case_id JOIN case_financial_workflow w ON w.case_id=c.case_id "
            "WHERE f.company_id=? AND c.finalized_at IS NOT NULL AND c.approved_for_company=1 "
            "AND w.status='Financial Impact Ready' AND w.dataset_version_id IS NOT NULL ORDER BY f.computed_at DESC",
            (company_id,),
        ).fetchall()
        cases = []
        for row in rows:
            item = dict(row)
            metadata = json.loads(item.pop("metadata_json") or "{}")
            if metadata.get("methodology_version") != "per_incident_v3_auto":
                continue
            item["financial_breakdown"] = json.loads(item.pop("category_json") or "{}")
            item["financial_metadata"] = metadata
            item["assessment_results"] = metadata.get("assessment_results", {})
            cases.append(item)
        return {"profile": profile, "cases": cases}
    finally:
        conn.close()


def parse_profile_upload(uploaded_file: Any) -> tuple[dict[str, Any] | None, str | None]:
    """Read the single-row company template; complex array groups are JSON cells."""
    name = str(getattr(uploaded_file, "name", "company_template.csv"))
    suffix = name.lower().rsplit(".", 1)[-1]
    try:
        raw = uploaded_file.getvalue()
        from io import BytesIO
        if suffix == "csv":
            df = pd.read_csv(BytesIO(raw), dtype=str, keep_default_na=False)
        elif suffix in {"xlsx", "xls"}:
            df = pd.read_excel(BytesIO(raw), dtype=str).fillna("")
        else:
            return None, "Upload a CSV or Excel (.xlsx) company template."
        if df.empty:
            return None, "The company template has no data rows."
        row = df.iloc[0].to_dict()
        profile: dict[str, Any] = {k: {} for k in ("company_profile", "corporate_finance", "response_legal_sla", "cyber_insurance")}
        for key, value in row.items():
            if key.startswith("company_profile__"):
                profile["company_profile"][key.split("__", 1)[1]] = value
            elif key.startswith("corporate_finance__"):
                profile["corporate_finance"][key.split("__", 1)[1]] = float(value)
            elif key.startswith("response_legal_sla__"):
                profile["response_legal_sla"][key.split("__", 1)[1]] = float(value)
            elif key.startswith("cyber_insurance__"):
                k = key.split("__", 1)[1]
                if k == "policy_active":
                    profile["cyber_insurance"][k] = value.lower() in {"true", "1", "yes"}
                elif str(value).strip().startswith(("[", "{")):
                    profile["cyber_insurance"][k] = json.loads(value)
                else:
                    profile["cyber_insurance"][k] = float(value)
            elif key.startswith("fair_recurrence__"):
                k = key.split("__", 1)[1]
                legacy_group = profile.setdefault("fair_recurrence", {})
                if k == "threat_scenario" or k == "nist_control_rating": legacy_group[k] = value
                else: legacy_group[k] = float(value)
        for key in ("business_units", "assets"):
            profile[key] = json.loads(row.get(key, "[]") or "[]")
        # The assessment policy is a JSON cell so its nested uncertainty,
        # BIA, FAIR and materiality settings survive CSV/XLSX round-trips.
        assessment_cell = row.get("financial_assessment", "")
        profile["financial_assessment"] = (
            json.loads(assessment_cell) if str(assessment_cell).strip()
            else json.loads(json.dumps(DEFAULT_COMPANY_PROFILE["financial_assessment"]))
        )
        # Normalize common text/numeric company profile fields.
        cp = profile["company_profile"]
        for k in ("fiscal_year", "employee_count"):
            if k in cp and str(cp[k]).strip(): cp[k] = int(float(cp[k]))
        return profile, None
    except Exception as exc:
        return None, f"Could not read company template: {exc}"


def make_company_template_csv() -> bytes:
    from io import BytesIO
    profile = DEFAULT_COMPANY_PROFILE
    row: dict[str, Any] = {}
    for group in ("company_profile", "corporate_finance", "response_legal_sla", "cyber_insurance"):
        for key, value in profile[group].items():
            row[f"{group}__{key}"] = value
    row["business_units"] = json.dumps(profile["business_units"], ensure_ascii=False)
    row["assets"] = json.dumps(profile["assets"], ensure_ascii=False)
    row["financial_assessment"] = json.dumps(profile["financial_assessment"], ensure_ascii=False)
    return pd.DataFrame([row]).to_csv(index=False).encode("utf-8-sig")


# Flat, organization-editable representation of the Asset & BIA inventory.
# Each CSV/editor row represents one asset; Asset ID is a user-entered field,
# not a list of case-specific IDs generated by the application.
ASSET_INVENTORY_COLUMNS = [
    "Asset ID", "Hostname", "Business Unit ID", "Replacement Value",
    "Standard Restoration Cost", "Emergency Cloud Hourly Rate", "Stores PII",
    "Maximum Records", "Criticality Tier", "Materiality Weight", "Business Process",
    "RTO Hours", "RPO Hours", "MTD Hours", "Loss Rate +1h", "Loss Rate +4h",
    "Loss Rate +8h", "Loss Rate +24h", "Outage Weight", "Degraded Weight",
    "Failover Weight", "Assumption Status",
]


def asset_inventory_to_dataframe(assets: list[dict[str, Any]] | None) -> pd.DataFrame:
    """Flatten nested asset records into an editable, one-row-per-asset table."""
    rows: list[dict[str, Any]] = []
    for asset in assets or []:
        if not isinstance(asset, dict):
            continue
        rates = asset.get("hourly_loss_rates") or {}
        weights = asset.get("operational_state_weights") or {}
        rows.append({
            "Asset ID": asset.get("asset_id", ""),
            "Hostname": asset.get("hostname", ""),
            "Business Unit ID": asset.get("mapped_unit_id", ""),
            "Replacement Value": asset.get("replacement_value", 0),
            "Standard Restoration Cost": asset.get("standard_restoration_cost", 0),
            "Emergency Cloud Hourly Rate": asset.get("emergency_cloud_hourly_rate", 0),
            "Stores PII": asset.get("stores_pii", False),
            "Maximum Records": asset.get("max_records", 0),
            "Criticality Tier": asset.get("criticality_tier", "Medium"),
            "Materiality Weight": asset.get("materiality_weight", 1.0),
            "Business Process": asset.get("business_process", ""),
            "RTO Hours": asset.get("rto_hours", 8.0),
            "RPO Hours": asset.get("rpo_hours", 4.0),
            "MTD Hours": asset.get("mtd_hours", 24.0),
            "Loss Rate +1h": rates.get("1h", 0),
            "Loss Rate +4h": rates.get("4h", 0),
            "Loss Rate +8h": rates.get("8h", 0),
            "Loss Rate +24h": rates.get("24h", 0),
            "Outage Weight": weights.get("outage", 1.0),
            "Degraded Weight": weights.get("degraded", 0.5),
            "Failover Weight": weights.get("failover", 0.35),
            "Assumption Status": asset.get("assumption_status", "Organization supplied"),
        })
    return pd.DataFrame(rows, columns=ASSET_INVENTORY_COLUMNS)


def asset_inventory_from_dataframe(frame: pd.DataFrame) -> list[dict[str, Any]]:
    """Convert the flat inventory editor/CSV back to the validated asset schema."""
    def clean(value: Any) -> Any:
        if value is None or (not isinstance(value, (dict, list)) and pd.isna(value)):
            return ""
        return value

    def number(row: dict[str, Any], key: str, default: float = 0.0) -> Any:
        value = clean(row.get(key, default))
        if value == "":
            return value
        try:
            return float(value)
        except (TypeError, ValueError):
            return value  # Preserve invalid text so dataset validation can explain it.

    def boolean(value: Any) -> Any:
        value = clean(value)
        if isinstance(value, bool):
            return value
        if value == "":
            return value
        if str(value).strip().lower() in {"true", "1", "yes", "y"}:
            return True
        if str(value).strip().lower() in {"false", "0", "no", "n"}:
            return False
        return value

    output: list[dict[str, Any]] = []
    for _, series in frame.iterrows():
        row = {str(key): clean(value) for key, value in series.to_dict().items()}
        if not any(str(value).strip() for value in row.values() if value is not None):
            continue
        output.append({
            "asset_id": str(row.get("Asset ID", "")).strip(),
            "hostname": str(row.get("Hostname", "")).strip(),
            "mapped_unit_id": str(row.get("Business Unit ID", "")).strip(),
            "replacement_value": number(row, "Replacement Value"),
            "standard_restoration_cost": number(row, "Standard Restoration Cost"),
            "emergency_cloud_hourly_rate": number(row, "Emergency Cloud Hourly Rate"),
            "stores_pii": boolean(row.get("Stores PII", False)),
            "max_records": number(row, "Maximum Records"),
            "criticality_tier": str(row.get("Criticality Tier", "")).strip(),
            "materiality_weight": number(row, "Materiality Weight"),
            "business_process": str(row.get("Business Process", "")).strip(),
            "rto_hours": number(row, "RTO Hours"),
            "rpo_hours": number(row, "RPO Hours"),
            "mtd_hours": number(row, "MTD Hours"),
            "hourly_loss_rates": {
                "1h": number(row, "Loss Rate +1h"),
                "4h": number(row, "Loss Rate +4h"),
                "8h": number(row, "Loss Rate +8h"),
                "24h": number(row, "Loss Rate +24h"),
            },
            "operational_state_weights": {
                "outage": number(row, "Outage Weight"),
                "degraded": number(row, "Degraded Weight"),
                "failover": number(row, "Failover Weight"),
            },
            "assumption_status": str(row.get("Assumption Status", "Organization supplied")).strip(),
        })
    return output


def make_asset_inventory_template_csv() -> bytes:
    """Create a header-only template so an organization can list any number of assets."""
    return pd.DataFrame(columns=ASSET_INVENTORY_COLUMNS).to_csv(index=False).encode("utf-8-sig")


def parse_asset_inventory_upload(uploaded_file: Any) -> tuple[list[dict[str, Any]] | None, str | None]:
    """Parse a flat Asset & BIA inventory CSV with an explicit Asset ID column."""
    from io import BytesIO
    name = str(getattr(uploaded_file, "name", "asset_inventory.csv")).lower()
    if not name.endswith(".csv"):
        return None, "Upload the Asset & BIA inventory as a CSV file."
    try:
        frame = pd.read_csv(BytesIO(uploaded_file.getvalue()), dtype=object, keep_default_na=False)
        missing = [column for column in ASSET_INVENTORY_COLUMNS if column not in frame.columns]
        if missing:
            return None, "The asset inventory CSV is missing required columns: " + ", ".join(missing)
        if frame.empty:
            return None, "The asset inventory CSV contains no asset rows. Add one row per organization asset."
        ids = frame["Asset ID"].astype(str).str.strip()
        if ids.eq("").any():
            return None, "Every asset inventory row must contain an Asset ID."
        duplicates = sorted(ids[ids.duplicated(keep=False)].unique().tolist())
        if duplicates:
            return None, "Asset IDs must be unique. Duplicate IDs: " + ", ".join(duplicates)
        return asset_inventory_from_dataframe(frame[ASSET_INVENTORY_COLUMNS]), None
    except Exception as exc:
        return None, f"Could not read the Asset & BIA inventory CSV: {exc}"


def org_log_upload_records(uploaded_file: Any) -> tuple[list[dict[str, Any]], str | None]:
    from io import BytesIO
    name = str(getattr(uploaded_file, "name", "logs.csv"))
    suffix = name.lower().rsplit(".", 1)[-1]
    try:
        raw = uploaded_file.getvalue()
        if suffix == "csv":
            df = pd.read_csv(BytesIO(raw), keep_default_na=False)
            if df.empty: return [], "The log file has no records."
            return df.astype(object).where(pd.notna(df), "").to_dict(orient="records"), None
        if suffix == "json":
            obj = json.loads(raw.decode("utf-8-sig"))
            if isinstance(obj, dict): obj = obj.get("logs", obj.get("records", [obj]))
            if not isinstance(obj, list) or any(not isinstance(x, dict) for x in obj):
                return [], "JSON logs must be an array of objects."
            return obj, None
        if suffix in {"xlsx", "xls"}:
            df = pd.read_excel(BytesIO(raw)).fillna("")
            return df.to_dict(orient="records"), None
        return [], "Use CSV, JSON or Excel log files."
    except Exception as exc:
        return [], f"Could not parse the log file: {exc}"


def get_company_operational_options_for_analyst(company_id: str) -> dict[str, list[dict[str, str]]]:
    """Retired: SOC roles must not query any part of the company-owned dataset."""
    raise PermissionError("SOC Analysts cannot query company financial dataset records or asset-register details.")


ADJUSTMENT_CATEGORIES = (
    "Workforce Cost", "Business Downtime Cost", "Incident Response Cost",
    "Recovery Cost", "Data Exposure Cost",
)

def add_company_case_adjustment(company_id: str, user_id: str, case_id: str, adjustment_type: str,
                                category: str, amount: float, reference: str, notes: str,
                                source_filename: str, attachment: bytes) -> int:
    """Append an immutable, tenant-scoped actual invoice/settlement override with file provenance."""
    if adjustment_type not in {"Vendor Invoice", "Insurer Settlement"}:
        raise ValueError("Select Vendor Invoice or Insurer Settlement.")
    if adjustment_type == "Vendor Invoice" and category not in ADJUSTMENT_CATEGORIES:
        raise ValueError("Select a valid incident loss category.")
    if adjustment_type == "Insurer Settlement":
        category = "Insurance Recovery (Irec)"
    try:
        value = float(amount)
        if value < 0 or not pd.notna(value): raise ValueError
    except (TypeError, ValueError):
        raise ValueError("The actual amount must be a valid non-negative number.")
    if not (reference or "").strip(): raise ValueError("Invoice or settlement reference is required.")
    if not source_filename or not attachment: raise ValueError("Upload the invoice or insurer settlement evidence file.")
    if len(attachment) > 10 * 1024 * 1024: raise ValueError("Evidence file must be 10 MB or smaller.")
    digest = hashlib.sha256(attachment).hexdigest()
    conn = get_connection()
    try:
        user = conn.execute("SELECT role,company_id,username FROM app_users WHERE user_id=? AND is_active=1", (user_id,)).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You cannot add financial adjustments for another organization.")
        case = conn.execute("SELECT company_id,finalized_at,approved_for_company FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not case or case["company_id"] != company_id or not case["finalized_at"] or not case["approved_for_company"]:
            raise PermissionError("Adjustments can only be attached to a finalized case approved for your organization.")
        now = utc_now()
        cur = conn.execute(
            "INSERT INTO company_case_adjustments(company_id,case_id,adjustment_type,category,amount,value_status,reference,notes,source_filename,source_sha256,attachment_blob,uploaded_by,uploaded_at) "
            "VALUES(?,?,?,?,?,'Actual',?,?,?,?,?,?,?)",
            (company_id,case_id,adjustment_type,category,value,reference.strip(),(notes or "").strip(),source_filename,digest,sqlite3.Binary(attachment),user["username"],now),
        )
        conn.execute("INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
                     (user_id,company_id,"Actual financial evidence uploaded",f"{adjustment_type}: {reference.strip()} ({category}); SHA-256 {digest}",now))
        conn.commit()
        return int(cur.lastrowid)
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def get_company_case_adjustments(company_id: str, user_id: str, case_id: str | None = None) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        user = conn.execute("SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You cannot access another organization's financial audit trail.")
        query = "SELECT adjustment_id,case_id,adjustment_type,category,amount,value_status,reference,notes,source_filename,source_sha256,uploaded_by,uploaded_at FROM company_case_adjustments WHERE company_id=?"
        params: list[Any] = [company_id]
        if case_id:
            query += " AND case_id=?"; params.append(case_id)
        query += " ORDER BY uploaded_at DESC,adjustment_id DESC"
        return [dict(row) for row in conn.execute(query, params).fetchall()]
    finally:
        conn.close()

def download_company_case_adjustment(company_id: str, user_id: str, adjustment_id: int) -> tuple[str, bytes]:
    conn = get_connection()
    try:
        user = conn.execute("SELECT role,company_id FROM app_users WHERE user_id=? AND is_active=1", (user_id,)).fetchone()
        if not user or user["role"] != "Organization (Company User)" or user["company_id"] != company_id:
            raise PermissionError("You cannot download another organization's evidence.")
        row = conn.execute("SELECT source_filename,attachment_blob FROM company_case_adjustments WHERE adjustment_id=? AND company_id=?", (adjustment_id,company_id)).fetchone()
        if not row: raise ValueError("Evidence file not found.")
        conn.execute(
            "INSERT INTO access_audit(user_id,company_id,action,details,created_at) VALUES(?,?,?,?,?)",
            (user_id,company_id,"Actual financial evidence downloaded",f"Evidence record #{adjustment_id} downloaded",utc_now()),
        )
        conn.commit()
        return str(row["source_filename"]), bytes(row["attachment_blob"])
    finally:
        conn.close()
