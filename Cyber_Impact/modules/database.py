"""SQLite persistence layer for alerts, incident cases, notes and settings."""
from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

import pandas as pd

from config import (
    CASE_STATUSES,
    CASE_PRIORITIES,
    CLASSIFICATIONS,
    DB_PATH,
    DEFAULT_SETTINGS,
    SEVERITIES,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def connection_scope():
    """Commit or roll back a SQLite unit of work, then always close the connection."""
    conn = get_connection()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create the schema and load a small synthetic dataset on first run."""
    schema = """
    CREATE TABLE IF NOT EXISTS alerts (
        alert_id TEXT PRIMARY KEY,
        timestamp TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT DEFAULT '',
        source_ip TEXT DEFAULT '',
        destination_ip TEXT DEFAULT '',
        hostname TEXT DEFAULT '',
        category TEXT DEFAULT 'General',
        severity TEXT NOT NULL DEFAULT 'Medium',
        classification TEXT NOT NULL DEFAULT 'Needs Review',
        status TEXT NOT NULL DEFAULT 'New',
        assigned_to TEXT DEFAULT '',
        notes TEXT DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        source TEXT DEFAULT '',
        username TEXT DEFAULT '',
        host TEXT DEFAULT '',
        event_type TEXT DEFAULT '',
        severity_hint TEXT DEFAULT 'Medium',
        original_data_json TEXT DEFAULT '{}',
        original_filename TEXT DEFAULT '',
        imported_at TEXT,
        exposure_status TEXT NOT NULL DEFAULT '',
        is_synthetic INTEGER NOT NULL DEFAULT 0,
        automation_disposition TEXT NOT NULL DEFAULT 'Undetermined',
        automation_playbook TEXT NOT NULL DEFAULT '',
        automation_findings TEXT NOT NULL DEFAULT '',
        automation_explanation TEXT NOT NULL DEFAULT '',
        automation_evidence_json TEXT NOT NULL DEFAULT '[]',
        automation_confidence REAL,
        automation_executed_at TEXT,
        automation_version TEXT NOT NULL DEFAULT '',
        automated_classification TEXT NOT NULL DEFAULT 'Needs Review',
        classification_source TEXT NOT NULL DEFAULT 'automated',
        manual_classification TEXT,
        manual_classification_reason TEXT NOT NULL DEFAULT '',
        manual_classified_by TEXT,
        manual_classified_at TEXT,
        automation_confidence_degrees_json TEXT NOT NULL DEFAULT '{}',
        automation_fuzzy_inputs_json TEXT NOT NULL DEFAULT '{}',
        automation_fuzzy_memberships_json TEXT NOT NULL DEFAULT '{}',
        automation_activated_rules_json TEXT NOT NULL DEFAULT '[]',
        automation_classification_playbook TEXT NOT NULL DEFAULT '',
        automation_playbook_key TEXT NOT NULL DEFAULT '',
        synthetic_sample_id TEXT NOT NULL DEFAULT '',
        synthetic_scenario_id TEXT NOT NULL DEFAULT '',
        synthetic_profile TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS cases (
        case_id TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        description TEXT DEFAULT '',
        owner TEXT NOT NULL,
        priority TEXT NOT NULL DEFAULT 'Medium',
        status TEXT NOT NULL DEFAULT 'Open',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        closed_at TEXT,
        next_review_action TEXT DEFAULT '',
        containment_actions TEXT DEFAULT '',
        remediation_actions TEXT DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS case_alerts (
        case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
        linked_at TEXT NOT NULL,
        unlinked_at TEXT,
        PRIMARY KEY(case_id, alert_id)
    );
    CREATE TABLE IF NOT EXISTS case_notes (
        note_id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        note TEXT NOT NULL,
        author TEXT NOT NULL DEFAULT 'SOC Analyst',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS case_timeline (
        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
        event_type TEXT NOT NULL,
        description TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT 'SOC Analyst',
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS financial_assessments (
        assessment_id INTEGER PRIMARY KEY AUTOINCREMENT,
        case_id TEXT NOT NULL UNIQUE REFERENCES cases(case_id) ON DELETE CASCADE,
        employees INTEGER NOT NULL DEFAULT 0,
        employee_hourly_cost REAL NOT NULL DEFAULT 0,
        downtime_hours REAL NOT NULL DEFAULT 0,
        service_cost_per_hour REAL NOT NULL DEFAULT 0,
        incident_response_cost REAL NOT NULL DEFAULT 0,
        recovery_cost REAL NOT NULL DEFAULT 0,
        affected_records INTEGER NOT NULL DEFAULT 0,
        cost_per_record REAL NOT NULL DEFAULT 150,
        workforce_cost REAL NOT NULL DEFAULT 0,
        service_cost REAL NOT NULL DEFAULT 0,
        data_exposure_cost REAL NOT NULL DEFAULT 0,
        total_impact REAL NOT NULL DEFAULT 0,
        report_scenario_hours INTEGER NOT NULL DEFAULT 8,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS settings (
        setting_key TEXT PRIMARY KEY,
        setting_value TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS activities (
        activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
        event TEXT NOT NULL,
        details TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT 'SOC Analyst',
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp);
    CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
    CREATE INDEX IF NOT EXISTS idx_alerts_classification ON alerts(classification);
    CREATE TABLE IF NOT EXISTS automation_allowlist (
        entry_id INTEGER PRIMARY KEY AUTOINCREMENT,
        company_id TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        entity_value TEXT NOT NULL,
        reason TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        created_by TEXT NOT NULL DEFAULT 'SOC Analyst',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(company_id, entity_type, entity_value)
    );
    CREATE INDEX IF NOT EXISTS idx_automation_allowlist_company ON automation_allowlist(company_id, is_active);
    CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);
    CREATE TABLE IF NOT EXISTS alert_notes (
        note_id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
        note TEXT NOT NULL,
        analyst TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS alert_history (
        history_id INTEGER PRIMARY KEY AUTOINCREMENT,
        alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
        action TEXT NOT NULL,
        field_name TEXT NOT NULL,
        old_value TEXT DEFAULT '',
        new_value TEXT DEFAULT '',
        analyst TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_timeline_case ON case_timeline(case_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_alert_notes_alert ON alert_notes(alert_id, created_at);
    CREATE INDEX IF NOT EXISTS idx_alert_history_alert ON alert_history(alert_id, created_at);
    CREATE TABLE IF NOT EXISTS alert_classification_results (
        result_id INTEGER PRIMARY KEY AUTOINCREMENT,
        company_id TEXT NOT NULL,
        alert_id TEXT NOT NULL,
        classification TEXT NOT NULL,
        confidence_degrees_json TEXT NOT NULL DEFAULT '{}',
        fuzzy_inputs_json TEXT NOT NULL DEFAULT '{}',
        fuzzy_memberships_json TEXT NOT NULL DEFAULT '{}',
        activated_rules_json TEXT NOT NULL DEFAULT '[]',
        evidence_json TEXT NOT NULL DEFAULT '[]',
        explanation TEXT NOT NULL DEFAULT '',
        event_playbook_key TEXT NOT NULL DEFAULT '',
        classification_playbook TEXT NOT NULL DEFAULT '',
        engine_version TEXT NOT NULL DEFAULT '',
        executed_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_classification_results_tenant_alert ON alert_classification_results(company_id, alert_id, executed_at);
    CREATE TABLE IF NOT EXISTS playbook_sample_stats (
        sample_stat_id INTEGER PRIMARY KEY AUTOINCREMENT,
        company_id TEXT NOT NULL,
        sample_id TEXT NOT NULL,
        playbook_key TEXT NOT NULL,
        playbook_name TEXT NOT NULL,
        sample_name TEXT NOT NULL,
        scenario_count INTEGER NOT NULL DEFAULT 0,
        alert_count INTEGER NOT NULL DEFAULT 0,
        sample_version TEXT NOT NULL DEFAULT '1.0',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(company_id, sample_id, playbook_key)
    );
    CREATE INDEX IF NOT EXISTS idx_playbook_samples_tenant ON playbook_sample_stats(company_id, updated_at);
    CREATE TABLE IF NOT EXISTS needs_review_sla_policies (
        company_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        duration_minutes INTEGER NOT NULL,
        updated_by TEXT NOT NULL DEFAULT 'System',
        updated_at TEXT NOT NULL,
        PRIMARY KEY(company_id, severity)
    );
    CREATE TABLE IF NOT EXISTS needs_review_sla_cycles (
        cycle_id INTEGER PRIMARY KEY AUTOINCREMENT,
        company_id TEXT NOT NULL,
        alert_id TEXT NOT NULL REFERENCES alerts(alert_id) ON DELETE CASCADE,
        cycle_number INTEGER NOT NULL,
        started_at TEXT NOT NULL,
        duration_minutes INTEGER NOT NULL,
        deadline_at TEXT NOT NULL,
        completed_at TEXT,
        completion_classification TEXT,
        current_status TEXT NOT NULL DEFAULT 'Within SLA',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE(company_id, alert_id, cycle_number)
    );
    CREATE INDEX IF NOT EXISTS idx_review_sla_tenant_deadline ON needs_review_sla_cycles(company_id, deadline_at, completed_at);
    CREATE TABLE IF NOT EXISTS classification_fuzzy_config (
        company_id TEXT PRIMARY KEY,
        confidence_threshold REAL NOT NULL DEFAULT 0.75,
        ambiguity_margin REAL NOT NULL DEFAULT 0.15,
        updated_by TEXT NOT NULL DEFAULT 'System',
        updated_at TEXT NOT NULL
    );
    """
    with connection_scope() as conn:
        conn.executescript(schema)
        # Safe in-place migration for databases created by earlier prompts.
        existing_columns = {row[1] for row in conn.execute("PRAGMA table_info(alerts)").fetchall()}
        migrations = {
            "source": "TEXT DEFAULT ''",
            "username": "TEXT DEFAULT ''",
            "host": "TEXT DEFAULT ''",
            "event_type": "TEXT DEFAULT ''",
            "severity_hint": "TEXT DEFAULT 'Medium'",
            "original_data_json": "TEXT DEFAULT '{}'",
            "original_filename": "TEXT DEFAULT ''",
            "imported_at": "TEXT",
            "exposure_status": "TEXT NOT NULL DEFAULT ''",
            "is_synthetic": "INTEGER NOT NULL DEFAULT 0",
            "automation_disposition": "TEXT NOT NULL DEFAULT 'Undetermined'",
            "automation_playbook": "TEXT NOT NULL DEFAULT ''",
            "automation_findings": "TEXT NOT NULL DEFAULT ''",
            "automation_explanation": "TEXT NOT NULL DEFAULT ''",
            "automation_evidence_json": "TEXT NOT NULL DEFAULT '[]'",
            "automation_confidence": "REAL",
            "automation_executed_at": "TEXT",
            "automation_version": "TEXT NOT NULL DEFAULT ''",
            "automated_classification": "TEXT NOT NULL DEFAULT 'Needs Review'",
            "classification_source": "TEXT NOT NULL DEFAULT 'automated'",
            "manual_classification": "TEXT",
            "manual_classification_reason": "TEXT NOT NULL DEFAULT ''",
            "manual_classified_by": "TEXT",
            "manual_classified_at": "TEXT",
            "automation_confidence_degrees_json": "TEXT NOT NULL DEFAULT '{}'",
            "automation_fuzzy_inputs_json": "TEXT NOT NULL DEFAULT '{}'",
            "automation_fuzzy_memberships_json": "TEXT NOT NULL DEFAULT '{}'",
            "automation_activated_rules_json": "TEXT NOT NULL DEFAULT '[]'",
            "automation_classification_playbook": "TEXT NOT NULL DEFAULT ''",
            "automation_playbook_key": "TEXT NOT NULL DEFAULT ''",
            "synthetic_sample_id": "TEXT NOT NULL DEFAULT ''",
            "synthetic_scenario_id": "TEXT NOT NULL DEFAULT ''",
            "synthetic_profile": "TEXT NOT NULL DEFAULT ''",
        }
        for column, definition in migrations.items():
            if column not in existing_columns:
                conn.execute(f"ALTER TABLE alerts ADD COLUMN {column} {definition}")
        # Preserve the effective classification of legacy alerts as the initial
        # automated value. Newer records keep automation and analyst decisions
        # separate so reprocessing cannot silently replace a manual override.
        conn.execute(
            "UPDATE alerts SET automated_classification=classification "
            "WHERE COALESCE(automation_executed_at,'')<>'' "
            "AND COALESCE(automated_classification,'Needs Review')='Needs Review' "
            "AND COALESCE(classification_source,'automated')='automated'"
        )
        result_columns = {row[1] for row in conn.execute("PRAGMA table_info(alert_classification_results)").fetchall()}
        if "fuzzy_memberships_json" not in result_columns:
            conn.execute("ALTER TABLE alert_classification_results ADD COLUMN fuzzy_memberships_json TEXT NOT NULL DEFAULT '{}'")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_alerts_automation_time ON alerts(automation_executed_at)")
        case_columns = {row[1] for row in conn.execute("PRAGMA table_info(cases)").fetchall()}
        if "priority" not in case_columns:
            conn.execute("ALTER TABLE cases ADD COLUMN priority TEXT NOT NULL DEFAULT 'Medium'")
        if "next_review_action" not in case_columns:
            conn.execute("ALTER TABLE cases ADD COLUMN next_review_action TEXT DEFAULT ''")
        if "containment_actions" not in case_columns:
            conn.execute("ALTER TABLE cases ADD COLUMN containment_actions TEXT DEFAULT ''")
        if "remediation_actions" not in case_columns:
            conn.execute("ALTER TABLE cases ADD COLUMN remediation_actions TEXT DEFAULT ''")
        case_alert_columns = {row[1] for row in conn.execute("PRAGMA table_info(case_alerts)").fetchall()}
        if "unlinked_at" not in case_alert_columns:
            conn.execute("ALTER TABLE case_alerts ADD COLUMN unlinked_at TEXT")
        assessment_columns = {row[1] for row in conn.execute("PRAGMA table_info(financial_assessments)").fetchall()}
        if "incident_response_cost" not in assessment_columns:
            conn.execute("ALTER TABLE financial_assessments ADD COLUMN incident_response_cost REAL NOT NULL DEFAULT 0")
        if "report_scenario_hours" not in assessment_columns:
            conn.execute("ALTER TABLE financial_assessments ADD COLUMN report_scenario_hours INTEGER NOT NULL DEFAULT 8")
        conn.execute("UPDATE alerts SET status = 'Investigating' WHERE status = 'In Progress'")
        conn.execute("UPDATE alerts SET host = COALESCE(NULLIF(host, ''), hostname, '')")
        conn.execute("UPDATE alerts SET event_type = COALESCE(NULLIF(event_type, ''), category, '')")
        conn.execute("UPDATE alerts SET severity_hint = COALESCE(NULLIF(severity_hint, ''), severity, 'Medium')")
        conn.execute("UPDATE alerts SET imported_at = COALESCE(imported_at, created_at)")
        legacy_rows = conn.execute(
            "SELECT alert_id, timestamp, title, description, source_ip, hostname, category, severity, "
            "source, username, host, event_type, severity_hint "
            "FROM alerts WHERE COALESCE(original_data_json, '{}') = '{}'"
        ).fetchall()
        for row in legacy_rows:
            legacy_payload = {key: row[key] for key in row.keys()}
            conn.execute(
                "UPDATE alerts SET original_data_json = ? WHERE alert_id = ?",
                (json.dumps(legacy_payload, ensure_ascii=False, default=str), row["alert_id"]),
            )
        for key, value in DEFAULT_SETTINGS.items():
            conn.execute(
                "INSERT OR IGNORE INTO settings(setting_key, setting_value, updated_at) VALUES (?, ?, ?)",
                (key, value, utc_now()),
            )

        cleared_row = conn.execute(
            "SELECT setting_value FROM settings WHERE setting_key='data_cleared'"
        ).fetchone()
        was_cleared = bool(cleared_row and str(cleared_row[0]).lower() == "true")
    if not was_cleared:
        seed_synthetic_data()


def log_activity(event: str, details: str, actor: str = "SOC Analyst") -> None:
    with connection_scope() as conn:
        conn.execute(
            "INSERT INTO activities(event, details, actor, created_at) VALUES (?, ?, ?, ?)",
            (event, details, actor, utc_now()),
        )


def add_timeline_event(case_id: str, event_type: str, description: str, actor: str = "SOC Analyst") -> None:
    with connection_scope() as conn:
        conn.execute(
            "INSERT INTO case_timeline(case_id, event_type, description, actor, created_at) VALUES (?, ?, ?, ?, ?)",
            (case_id, event_type, description, actor, utc_now()),
        )
    log_activity(event_type, f"{case_id}: {description}", actor)


def seed_synthetic_data() -> None:
    with connection_scope() as conn:
        if conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0] > 0:
            return

    now = datetime.now(timezone.utc).replace(microsecond=0)
    samples = [
        ("ALT-1001", "Suspicious PowerShell execution", "Encoded PowerShell command launched by an office process.", "10.20.4.18", "10.20.4.10", "WS-FIN-018", "Endpoint", "Critical", "Needs Review", "New"),
        ("ALT-1002", "Multiple failed VPN logins", "Repeated authentication failures for a privileged account.", "198.51.100.24", "10.20.0.5", "VPN-GW-01", "Authentication", "High", "True Positive", "Investigating"),
        ("ALT-1003", "Known benign vulnerability scan", "Approved internal scanner generated a port sweep alert.", "10.20.8.12", "10.20.8.0", "SCAN-SRV-01", "Network", "Low", "False Positive", "Resolved"),
        ("ALT-1004", "Unusual outbound data transfer", "Large outbound transfer outside the department baseline.", "10.20.6.31", "203.0.113.72", "FS-HR-02", "Data Loss", "Critical", "Needs Review", "Escalated"),
        ("ALT-1005", "New administrator account created", "A new account was added to the local administrators group.", "10.20.2.44", "10.20.2.44", "SRV-APP-02", "Identity", "High", "True Positive", "Investigating"),
        ("ALT-1006", "Endpoint antivirus update", "Endpoint security signatures updated successfully.", "10.20.4.22", "10.20.1.15", "WS-OPS-022", "Endpoint", "Low", "False Positive", "Closed"),
        ("ALT-1007", "Possible DNS tunnelling", "High entropy DNS queries to a rare external domain.", "10.20.7.19", "192.0.2.88", "WS-ENG-019", "Network", "High", "Needs Review", "New"),
        ("ALT-1008", "Cloud console login from new region", "Cloud administrator login from an uncommon geographic region.", "192.0.2.126", "10.20.30.10", "CLOUD-IAM", "Cloud", "Medium", "True Positive", "Investigating"),
        ("ALT-1009", "Web application SQL injection pattern", "Request parameters matched a SQL injection detection rule.", "203.0.113.44", "10.20.30.21", "WEB-PORTAL-01", "Web", "Critical", "True Positive", "Escalated"),
        ("ALT-1010", "Unusual scheduled task", "A scheduled task was created outside the approved change window.", "10.20.5.75", "10.20.5.75", "WS-IT-075", "Endpoint", "Medium", "Needs Review", "New"),
        ("ALT-1011", "Email attachment quarantined", "An attachment was blocked by the mail security gateway.", "10.20.10.8", "10.20.10.2", "MAIL-GW-01", "Email", "High", "False Positive", "Resolved"),
        ("ALT-1012", "Firewall policy modification", "A production firewall rule was modified.", "10.20.1.6", "10.20.1.1", "FW-EDGE-01", "Network", "High", "True Positive", "Investigating"),
        ("ALT-1013", "MFA fatigue pattern", "Several MFA prompts were generated for one user in a short period.", "198.51.100.81", "10.20.0.5", "VPN-GW-01", "Authentication", "Critical", "Needs Review", "New"),
        ("ALT-1014", "Suspicious OAuth consent grant", "An application received broad mailbox permissions.", "10.20.0.17", "10.20.30.15", "IDENTITY-01", "Identity", "Medium", "Needs Review", "New"),
        ("ALT-1015", "Approved software deployment", "IT deployment activity matched the approved maintenance record.", "10.20.2.10", "10.20.2.45", "DEPLOY-SRV", "Endpoint", "Low", "False Positive", "Closed"),
        ("ALT-1016", "Database access outside business hours", "A service account queried a sensitive database after hours.", "10.20.3.28", "10.20.30.31", "DB-PROD-01", "Database", "High", "True Positive", "Investigating"),
        ("ALT-1017", "Potential ransomware behavior", "A process modified a high number of files in a short interval.", "10.20.4.66", "10.20.4.66", "WS-ACCT-066", "Endpoint", "Critical", "Needs Review", "New"),
        ("ALT-1018", "Blocked command-and-control domain", "DNS security blocked a domain with a malicious reputation.", "10.20.9.33", "203.0.113.101", "WS-MKT-033", "Network", "Medium", "True Positive", "Resolved"),
        ("ALT-1019", "Unexpected service start", "A remote access service started on a server.", "10.20.2.51", "10.20.2.51", "SRV-FILE-02", "Endpoint", "Medium", "Needs Review", "New"),
        ("ALT-1020", "DLP policy match", "A file transfer contained data matching a sensitive-data pattern.", "10.20.6.31", "10.20.12.14", "FS-HR-02", "Data Loss", "High", "True Positive", "Escalated"),
    ]
    with connection_scope() as conn:
        for index, row in enumerate(samples):
            alert_id, title, desc, src, dst, host, category, severity, classification, status = row
            timestamp = (now - timedelta(minutes=17 * index + 8)).isoformat()
            synthetic_username = f"lab.user{index + 1:02d}"
            original_payload = {
                "alert_id": alert_id,
                "timestamp": timestamp,
                "source": "Synthetic SIEM",
                "username": synthetic_username,
                "host": host,
                "source_ip": src,
                "event_type": title,
                "description": desc,
                "severity_hint": severity,
            }
            conn.execute(
                """INSERT INTO alerts(
                    alert_id, timestamp, title, description, source_ip, destination_ip, hostname,
                    category, severity, classification, status, assigned_to, notes, created_at, updated_at,
                    source, username, host, event_type, severity_hint, original_data_json, original_filename, imported_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    alert_id, timestamp, title, desc, src, dst, host, category, severity, classification, status,
                    "SOC Analyst" if index % 3 else "Tier 2 Analyst", timestamp, timestamp,
                    "Synthetic SIEM", synthetic_username, host, title, severity,
                    json.dumps(original_payload, ensure_ascii=False), "synthetic_seed", timestamp,
                ),
            )
        case_rows = [
            ("INC-2026-001", "Suspicious account activity", "Investigate repeated authentication anomalies and privileged access.", "Tier 2 Analyst", "In Progress"),
            ("INC-2026-002", "Potential data exposure", "Review unusual outbound transfer and associated DLP detections.", "SOC Lead", "Open"),
            ("INC-2026-003", "Web application attack attempt", "Correlate web application attack indicators and confirm exposure.", "Application Security", "Closed"),
        ]
        for case_id, title, desc, owner, status in case_rows:
            created = (now - timedelta(days=2 if case_id.endswith("001") else 1)).isoformat()
            closed = now.isoformat() if status == "Closed" else None
            conn.execute(
                "INSERT INTO cases(case_id, title, description, owner, status, created_at, updated_at, closed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (case_id, title, desc, owner, status, created, now.isoformat(), closed),
            )
        links = [("INC-2026-001", "ALT-1002"), ("INC-2026-001", "ALT-1005"),
                 ("INC-2026-001", "ALT-1013"), ("INC-2026-002", "ALT-1004"),
                 ("INC-2026-002", "ALT-1020"), ("INC-2026-003", "ALT-1009")]
        for case_id, alert_id in links:
            conn.execute("INSERT INTO case_alerts(case_id, alert_id, linked_at) VALUES (?, ?, ?)", (case_id, alert_id, now.isoformat()))
        for case_id, note, author in [
            ("INC-2026-001", "Correlated authentication activity across VPN and endpoint telemetry. Confirm user contact and MFA reset status.", "Tier 2 Analyst"),
            ("INC-2026-002", "Preserve relevant file-server and DLP logs. Data scope is not yet confirmed.", "SOC Lead"),
            ("INC-2026-003", "Application team reviewed the request pattern. No successful data modification was identified.", "Application Security"),
        ]:
            conn.execute("INSERT INTO case_notes(case_id, note, author, created_at) VALUES (?, ?, ?, ?)", (case_id, note, author, now.isoformat()))
            conn.execute("INSERT INTO case_timeline(case_id, event_type, description, actor, created_at) VALUES (?, ?, ?, ?, ?)",
                         (case_id, "Investigation note", note, author, now.isoformat()))
        conn.execute("INSERT INTO activities(event, details, actor, created_at) VALUES (?, ?, ?, ?)",
                     ("Synthetic data initialized", "Loaded 20 sample security alerts and 3 example incident cases.", "System", now.isoformat()))


def _records(query: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        return [dict(row) for row in conn.execute(query, params).fetchall()]
    finally:
        conn.close()


def _require_soc_viewer(viewer_user_id: str | None) -> None:
    """Enforce the SOC role at the SQLite query boundary for raw/operational data."""
    if not viewer_user_id:
        raise PermissionError("An authenticated SOC Analyst identity is required for operational records.")
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT 1 FROM app_users WHERE user_id=? AND role='SOC Analyst' AND is_active=1",
            (viewer_user_id,),
        ).fetchone()
        if not row:
            raise PermissionError("Organization users cannot access raw alerts or SOC operational records.")
    finally:
        conn.close()


def get_alerts(company_id: str | None = None, viewer_user_id: str | None = None) -> pd.DataFrame:
    """Read alert records only for an authenticated SOC Analyst and selected tenant."""
    if not company_id:
        raise PermissionError("Select a target organization before querying the SOC alert store.")
    _require_soc_viewer(viewer_user_id)
    from modules.review_sla import decorate_alert_records
    rows = _records("SELECT * FROM alerts WHERE company_id=? ORDER BY timestamp DESC", (company_id,))
    return pd.DataFrame(decorate_alert_records(rows))


def get_alert(alert_id: str, company_id: str | None = None, viewer_user_id: str | None = None) -> dict[str, Any] | None:
    if not company_id:
        raise PermissionError("Select a target organization before querying alert details.")
    _require_soc_viewer(viewer_user_id)
    from modules.review_sla import decorate_alert_records
    rows = _records("SELECT * FROM alerts WHERE alert_id = ? AND company_id = ?", (alert_id, company_id))
    rows = decorate_alert_records(rows)
    return rows[0] if rows else None


def _execute_playbooks_for_company(
    conn: sqlite3.Connection,
    company_id: str,
    alert_ids: set[str] | None = None,
    *,
    pending_only: bool = False,
) -> int:
    """Evaluate selected tenant alerts and persist fuzzy explainability + SLA state."""
    from modules.playbook_engine import evaluate_alert
    from modules.review_sla import sync_review_sla, refresh_playbook_sample_stats

    config_row = conn.execute(
        "SELECT confidence_threshold,ambiguity_margin FROM classification_fuzzy_config WHERE company_id=?",
        (company_id,),
    ).fetchone()
    fuzzy_config = ({"confidence_threshold": float(config_row[0]), "ambiguity_margin": float(config_row[1])}
                    if config_row else {"confidence_threshold": 0.75, "ambiguity_margin": 0.15})
    rows = [dict(row) for row in conn.execute(
        "SELECT * FROM alerts WHERE company_id=? ORDER BY timestamp DESC", (company_id,)
    ).fetchall()]
    allowlist = [dict(row) for row in conn.execute(
        "SELECT entity_type,entity_value,reason,is_active FROM automation_allowlist "
        "WHERE company_id=? AND is_active=1", (company_id,)
    ).fetchall()]
    selected = 0
    for alert in rows:
        alert_id = str(alert.get("alert_id") or "")
        if alert_ids is not None and alert_id not in alert_ids:
            continue
        if pending_only and alert.get("automation_executed_at"):
            continue
        result = evaluate_alert(alert, rows, allowlist, fuzzy_config=fuzzy_config)
        executed_at = utc_now()
        previous = str(alert.get("classification") or "Needs Review")
        effective_classification = (
            str(alert.get("manual_classification"))
            if alert.get("manual_classification") in CLASSIFICATIONS
            else str(result["classification"])
        )
        classification_source = "manual" if alert.get("manual_classification") in CLASSIFICATIONS else "automated"
        conn.execute(
            """UPDATE alerts SET classification=?, automated_classification=?, classification_source=?, automation_disposition=?, automation_playbook=?,
               automation_findings=?, automation_explanation=?, automation_evidence_json=?,
               automation_confidence=?, automation_executed_at=?, automation_version=?,
               automation_confidence_degrees_json=?,automation_fuzzy_inputs_json=?,automation_fuzzy_memberships_json=?,
               automation_activated_rules_json=?,automation_classification_playbook=?,automation_playbook_key=?,updated_at=?
               WHERE alert_id=? AND company_id=?""",
            (
                effective_classification, result["classification"], classification_source,
                result["automation_disposition"], result["automation_playbook"],
                result["automation_findings"], result["automation_explanation"],
                json.dumps(result["automation_evidence"], ensure_ascii=False), result["automation_confidence"],
                executed_at, result["automation_version"],
                json.dumps(result.get("automation_confidence_degrees", {}), ensure_ascii=False),
                json.dumps(result.get("automation_fuzzy_inputs", {}), ensure_ascii=False),
                json.dumps(result.get("automation_fuzzy_memberships", {}), ensure_ascii=False),
                json.dumps(result.get("automation_activated_rules", []), ensure_ascii=False),
                result.get("automation_classification_playbook", ""), result.get("automation_playbook_key", ""),
                executed_at, alert_id, company_id,
            ),
        )
        conn.execute(
            """INSERT INTO alert_classification_results(
                company_id,alert_id,classification,confidence_degrees_json,fuzzy_inputs_json,fuzzy_memberships_json,activated_rules_json,
                evidence_json,explanation,event_playbook_key,classification_playbook,engine_version,executed_at
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                company_id, alert_id, result["classification"],
                json.dumps(result.get("automation_confidence_degrees", {}), ensure_ascii=False),
                json.dumps(result.get("automation_fuzzy_inputs", {}), ensure_ascii=False),
                json.dumps(result.get("automation_fuzzy_memberships", {}), ensure_ascii=False),
                json.dumps(result.get("automation_activated_rules", []), ensure_ascii=False),
                json.dumps(result.get("automation_evidence", []), ensure_ascii=False),
                result.get("automation_explanation", ""), result.get("automation_playbook_key", ""),
                result.get("automation_classification_playbook", ""), result.get("automation_version", ""), executed_at,
            ),
        )
        conn.execute(
            """INSERT INTO alert_history(alert_id,action,field_name,old_value,new_value,analyst,created_at)
               VALUES(?,?,?,?,?,?,?)""",
            (alert_id, "Automated playbook executed", "automated_classification", str(alert.get("automated_classification") or previous), result["classification"], "SOC Automation", executed_at),
        )
        sync_review_sla(
            conn, company_id=company_id, alert_id=alert_id, old_classification=previous,
            new_classification=effective_classification, severity=str(alert.get("severity") or "Normal"),
            actor="SOC Automation", now=executed_at,
        )
        selected += 1
    # Refresh only from persisted, tenant-scoped synthetic alerts. No imported production
    # alert is included in simulator statistics.
    refresh_playbook_sample_stats(conn, company_id)
    return selected


def process_pending_alerts() -> int:
    """Backfill pending automation and Needs Review SLA cycles safely at startup."""
    processed = 0
    from modules.review_sla import sync_review_sla, refresh_playbook_sample_stats
    with connection_scope() as conn:
        companies = [str(row[0]) for row in conn.execute(
            "SELECT DISTINCT company_id FROM alerts WHERE company_id IS NOT NULL"
        ).fetchall()]
        for company_id in companies:
            processed += _execute_playbooks_for_company(conn, company_id, pending_only=True)
            # Existing alerts that were already processed before the SLA feature need
            # one initial cycle. This does not reset or duplicate any existing cycle.
            legacy_review_rows = conn.execute(
                "SELECT a.alert_id,a.severity FROM alerts a WHERE a.company_id=? AND a.classification='Needs Review' "
                "AND NOT EXISTS (SELECT 1 FROM needs_review_sla_cycles c WHERE c.company_id=a.company_id AND c.alert_id=a.alert_id AND c.completed_at IS NULL)",
                (company_id,),
            ).fetchall()
            for row in legacy_review_rows:
                sync_review_sla(
                    conn, company_id=company_id, alert_id=str(row["alert_id"]),
                    old_classification="Needs Review", new_classification="Needs Review",
                    severity=str(row["severity"] or "Normal"), actor="SLA migration",
                )
            refresh_playbook_sample_stats(conn, company_id)
    return processed


def get_automation_allowlist(company_id: str, viewer_user_id: str) -> list[dict[str, Any]]:
    if not company_id:
        raise PermissionError("Select a target organization before viewing the automation allowlist.")
    _require_soc_viewer(viewer_user_id)
    return _records(
        "SELECT entry_id,entity_type,entity_value,reason,is_active,created_by,created_at,updated_at "
        "FROM automation_allowlist WHERE company_id=? ORDER BY is_active DESC,entity_type,entity_value",
        (company_id,),
    )


def add_automation_allowlist_entry(
    company_id: str, entity_type: str, entity_value: str, reason: str,
    analyst: str = "SOC Analyst", actor_user_id: str | None = None,
) -> int:
    _require_soc_viewer(actor_user_id)
    entity_type = str(entity_type or "").strip().lower()
    entity_value = str(entity_value or "").strip()
    reason = str(reason or "").strip()
    if entity_type not in {"source_ip", "destination_ip", "host", "username", "event_type"}:
        raise ValueError("Unsupported allowlist entity type.")
    if not company_id or not entity_value or not reason:
        raise ValueError("Organization, entity value and justification are required.")
    now = utc_now()
    actor = (analyst or "SOC Analyst").strip() or "SOC Analyst"
    with connection_scope() as conn:
        if not conn.execute("SELECT 1 FROM companies WHERE company_id=? AND is_active=1", (company_id,)).fetchone():
            raise ValueError("The selected organization is not active.")
        conn.execute(
            """INSERT INTO automation_allowlist(company_id,entity_type,entity_value,reason,is_active,created_by,created_at,updated_at)
               VALUES(?,?,?,?,1,?,?,?) ON CONFLICT(company_id,entity_type,entity_value)
               DO UPDATE SET reason=excluded.reason,is_active=1,created_by=excluded.created_by,updated_at=excluded.updated_at""",
            (company_id, entity_type, entity_value, reason, actor, now, now),
        )
        entry = conn.execute(
            "SELECT entry_id FROM automation_allowlist WHERE company_id=? AND entity_type=? AND entity_value=?",
            (company_id, entity_type, entity_value),
        ).fetchone()
        conn.execute(
            "INSERT INTO activities(event,details,actor,created_at) VALUES(?,?,?,?)",
            ("Automation allowlist updated", f"Enabled {entity_type} allowlist entry: {entity_value} ({reason}).", actor, now),
        )
        return int(entry[0])


def set_automation_allowlist_active(
    entry_id: int, active: bool, company_id: str, analyst: str = "SOC Analyst",
    actor_user_id: str | None = None,
) -> bool:
    _require_soc_viewer(actor_user_id)
    now = utc_now()
    actor = (analyst or "SOC Analyst").strip() or "SOC Analyst"
    with connection_scope() as conn:
        row = conn.execute(
            "SELECT entity_type,entity_value FROM automation_allowlist WHERE entry_id=? AND company_id=?",
            (int(entry_id), company_id),
        ).fetchone()
        if not row:
            return False
        conn.execute(
            "UPDATE automation_allowlist SET is_active=?,updated_at=? WHERE entry_id=? AND company_id=?",
            (1 if active else 0, now, int(entry_id), company_id),
        )
        conn.execute(
            "INSERT INTO activities(event,details,actor,created_at) VALUES(?,?,?,?)",
            ("Automation allowlist state changed", f"{'Enabled' if active else 'Disabled'} {row['entity_type']} allowlist entry: {row['entity_value']}.", actor, now),
        )
        return True


def insert_alerts(
    rows: Iterable[dict[str, Any]],
    analyst: str = "SOC Analyst",
    source_filename: str | None = None,
    company_id: str | None = None,
    actor_user_id: str | None = None,
    trusted_synthetic: bool = False,
) -> tuple[int, int]:
    """Insert validated alerts; simulator provenance is set only by the built-in generator path."""
    _require_soc_viewer(actor_user_id)
    inserted = skipped = 0
    inserted_ids: set[str] = set()
    actor = (analyst or "SOC Analyst").strip() or "SOC Analyst"
    now = utc_now()
    with connection_scope() as conn:
        if not company_id:
            raise ValueError("Select a target organization before ingesting security telemetry.")
        if not conn.execute("SELECT 1 FROM companies WHERE company_id=? AND is_active=1", (company_id,)).fetchone():
            raise ValueError("The organization selected for this alert import is not active.")
        for item in rows:
            source_alert_id = str(item.get("alert_id") or "").strip()
            if not source_alert_id:
                skipped += 1
                continue
            # Upstream IDs are only unique within a source/tenant in real telemetry.
            # Store a deterministic tenant-scoped internal key for all relationships,
            # and preserve the original ID separately for user-facing display/export.
            if conn.execute(
                "SELECT 1 FROM alerts WHERE company_id=? AND source_alert_id=?",
                (company_id, source_alert_id),
            ).fetchone():
                skipped += 1
                continue
            alert_id = "CI-" + uuid.uuid5(
                uuid.NAMESPACE_URL, f"cyber-impact:{company_id}:{source_alert_id}"
            ).hex
            if conn.execute("SELECT 1 FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone():
                # Defensive collision fallback; the source identity remains scoped by
                # the unique (company_id, source_alert_id) index.
                alert_id = "CI-" + uuid.uuid4().hex

            severity_value = item.get("severity", item.get("severity_hint", "Medium"))
            severity_lookup = {value.lower(): value for value in SEVERITIES}
            severity = severity_lookup.get(str(severity_value or "Medium").strip().lower(), "Medium")
            # Imported disposition values are not trusted; the local playbook engine
            # computes classification after the complete batch has been inserted.
            classification = "Needs Review"
            # Alert workflow status is retired; preserve the legacy schema column
            # at its neutral default for older queries and existing databases.
            status = "New"
            timestamp = str(item.get("timestamp") or now)
            raw_source = item.get("original_data_json")
            original_json = str(raw_source) if raw_source else json.dumps(item, ensure_ascii=False, default=str)
            file_name = str(item.get("original_filename") or source_filename or "")
            title = str(item.get("title") or item.get("event_type") or item.get("description") or "Imported security alert")
            description = str(item.get("description") or "")
            host = str(item.get("host") or item.get("hostname") or "")
            event_type = str(item.get("event_type") or item.get("category") or "")
            source = str(item.get("source") or "")
            username = str(item.get("username") or "")
            source_ip = str(item.get("source_ip") or "")
            severity_hint = str(item.get("severity_hint") or severity)

            conn.execute(
                """INSERT INTO alerts(
                    alert_id, timestamp, title, description, source_ip, destination_ip, hostname,
                    category, severity, classification, status, assigned_to, notes, created_at, updated_at,
                    source, username, host, event_type, severity_hint, original_data_json, original_filename, imported_at, is_synthetic, company_id, source_alert_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    alert_id, timestamp, title, description, source_ip,
                    str(item.get("destination_ip") or ""), host, event_type or "General", severity,
                    classification, status, "", str(item.get("notes") or ""),
                    now, now, source, username, host, event_type, severity_hint, original_json, file_name, now, 1 if trusted_synthetic else 0, company_id, source_alert_id,
                ),
            )
            conn.execute(
                """INSERT INTO alert_history(alert_id, action, field_name, old_value, new_value, analyst, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (alert_id, "Alert imported", "record", "", f"Imported from {file_name or 'uploaded data'}", actor, now),
            )
            if trusted_synthetic:
                try:
                    raw_payload = json.loads(original_json) if isinstance(original_json, str) else dict(original_json)
                except (TypeError, ValueError):
                    raw_payload = {}
                metadata = raw_payload.get("metadata") if isinstance(raw_payload.get("metadata"), dict) else {}
                batch_id = str(metadata.get("generator_batch_id") or "").strip()
                scenario_id = str(metadata.get("expected_incident_id") or "").strip()
                profile = str(metadata.get("generator_profile") or "Synthetic sample").strip()
                if batch_id:
                    conn.execute(
                        "UPDATE alerts SET synthetic_sample_id=?,synthetic_scenario_id=?,synthetic_profile=? WHERE alert_id=? AND company_id=?",
                        (batch_id, scenario_id, profile, alert_id, company_id),
                    )
            inserted += 1
            inserted_ids.add(alert_id)

        if inserted:
            processed = _execute_playbooks_for_company(conn, str(company_id), inserted_ids)
            conn.execute(
                "INSERT INTO activities(event, details, actor, created_at) VALUES (?, ?, ?, ?)",
                ("Alerts imported", f"Imported {inserted} alert(s); automated {processed} playbook investigation(s); skipped {skipped} duplicate ID(s).", actor, now),
            )
    return inserted, skipped


def update_alert(
    alert_id: str,
    fields: dict[str, Any],
    analyst: str = "SOC Analyst",
    note: str | None = None,
    company_id: str | None = None,
    actor_user_id: str | None = None,
) -> bool:
    """Persist alert decisions only for an authenticated SOC Analyst and selected organization."""
    if not company_id:
        raise PermissionError("Select a target organization before changing alert records.")
    _require_soc_viewer(actor_user_id)
    # Automated investigation fields are read-only in the alert workflow. Keep the
    # function name/signature for backward compatibility, but accept note content only.
    submitted_fields = set((fields or {}).keys()) - {"notes"}
    if submitted_fields:
        raise ValueError("Automated alert fields are read-only. Only an investigation note can be edited.")
    updates: dict[str, Any] = {}
    actor = (analyst or "SOC Analyst").strip() or "SOC Analyst"
    note_text = (note or (fields or {}).get("notes") or "").strip()
    now = utc_now()
    with connection_scope() as conn:
        current = conn.execute("SELECT * FROM alerts WHERE alert_id = ? AND company_id = ?", (alert_id, company_id)).fetchone()
        if current is None:
            return False

        changed: dict[str, tuple[str, str]] = {}
        for field_name, value in updates.items():
            clean_value = "" if value is None else str(value).strip()
            old_value = "" if current[field_name] is None else str(current[field_name])
            if clean_value != old_value:
                changed[field_name] = (old_value, clean_value)

        if changed:
            assignments = ", ".join(f"{field_name} = ?" for field_name in changed)
            values = [new_value for _, new_value in changed.values()]
            conn.execute(
                f"UPDATE alerts SET {assignments}, updated_at = ? WHERE alert_id = ? AND company_id = ?",
                (*values, now, alert_id, company_id),
            )
            for field_name, (old_value, new_value) in changed.items():
                conn.execute(
                    """INSERT INTO alert_history(alert_id, action, field_name, old_value, new_value, analyst, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, ?)""",
                    (alert_id, "Alert decision updated", field_name, old_value, new_value, actor, now),
                )

        # A submitted decision is an auditable analyst action even when it reaffirms
        # the value already stored on the alert.
        if note_text:
            conn.execute(
                "INSERT INTO alert_notes(alert_id, note, analyst, created_at) VALUES (?, ?, ?, ?)",
                (alert_id, note_text, actor, now),
            )
            prior = str(current["notes"] or "")
            appended = f"[{now}] {actor}: {note_text}"
            combined = f"{prior}\n{appended}" if prior else appended
            conn.execute("UPDATE alerts SET notes = ?, updated_at = ? WHERE alert_id = ? AND company_id = ?", (combined, now, alert_id, company_id))
            conn.execute(
                """INSERT INTO alert_history(alert_id, action, field_name, old_value, new_value, analyst, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (alert_id, "Investigation note added", "note", "", note_text, actor, now),
            )

        if changed or note_text:
            details = []
            details.extend(f"{field}: {old} -> {new}" for field, (old, new) in changed.items())
            if note_text:
                details.append("investigation note added")
            conn.execute(
                "INSERT INTO activities(event, details, actor, created_at) VALUES (?, ?, ?, ?)",
                ("Alert investigation updated", f"{alert_id}: " + ("; ".join(details) or "No field changes"), actor, now),
            )
    return True


def set_alert_classification(
    alert_id: str,
    classification: str,
    analyst: str,
    company_id: str,
    actor_user_id: str,
    justification: str = "",
) -> bool:
    """Apply an authenticated SOC override without changing the automated result."""
    _require_soc_viewer(actor_user_id)
    if not company_id:
        raise PermissionError("Select a target organization before changing alert classification.")
    if classification not in CLASSIFICATIONS:
        raise ValueError(f"Classification must be one of: {', '.join(CLASSIFICATIONS)}.")
    reason = str(justification or "").strip()
    now = utc_now()
    affected_case_ids: list[str] = []
    with connection_scope() as conn:
        user = conn.execute(
            "SELECT username FROM app_users WHERE user_id=? AND role='SOC Analyst' AND is_active=1",
            (actor_user_id,),
        ).fetchone()
        if not user:
            raise PermissionError("An active SOC Analyst account is required.")
        actor = str(user["username"] or analyst or "SOC Analyst")
        current = conn.execute(
            "SELECT classification,manual_classification,severity FROM alerts WHERE alert_id=? AND company_id=?",
            (alert_id, company_id),
        ).fetchone()
        if not current:
            return False
        affected_case_ids = [str(row[0]) for row in conn.execute(
            "SELECT case_id FROM case_alerts WHERE alert_id=? AND unlinked_at IS NULL", (alert_id,)
        ).fetchall()]
        old = str(current["classification"] or "Needs Review")
        conn.execute(
            "UPDATE alerts SET classification=?,manual_classification=?,classification_source='manual',"
            "manual_classification_reason=?,manual_classified_by=?,manual_classified_at=?,updated_at=? "
            "WHERE alert_id=? AND company_id=?",
            (classification, classification, reason, actor, now, now, alert_id, company_id),
        )
        conn.execute(
            "INSERT INTO alert_history(alert_id,action,field_name,old_value,new_value,analyst,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (alert_id, "Manual classification override", "classification", old, classification, actor, now),
        )
        if reason:
            conn.execute(
                "INSERT INTO alert_history(alert_id,action,field_name,old_value,new_value,analyst,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (alert_id, "Classification justification recorded", "classification_reason", "", reason, actor, now),
            )
        from modules.review_sla import sync_review_sla
        sync_review_sla(
            conn, company_id=company_id, alert_id=alert_id, old_classification=old,
            new_classification=classification, severity=str(current["severity"] or "Normal"),
            actor=actor, now=now,
        )
        conn.execute(
            "INSERT INTO activities(event,details,actor,created_at) VALUES(?,?,?,?)",
            ("Alert classification changed", f"{alert_id}: {old} → {classification}", actor, now),
        )
    if affected_case_ids:
        try:
            from modules.automated_assessment import process_automated_assessments
            for linked_case_id in affected_case_ids:
                process_automated_assessments(case_id=linked_case_id, force=True)
        except Exception:
            # Classification and its audit event are already durable. Assessment
            # refresh is retryable on the next normal processing pass.
            pass
    return True


def restore_automated_classification(
    alert_id: str, analyst: str, company_id: str, actor_user_id: str,
) -> bool:
    """Remove a manual override and restore the latest saved automated result."""
    _require_soc_viewer(actor_user_id)
    if not company_id:
        raise PermissionError("Select a target organization before restoring classification.")
    now = utc_now()
    affected_case_ids: list[str] = []
    with connection_scope() as conn:
        user = conn.execute(
            "SELECT username FROM app_users WHERE user_id=? AND role='SOC Analyst' AND is_active=1",
            (actor_user_id,),
        ).fetchone()
        if not user:
            raise PermissionError("An active SOC Analyst account is required.")
        actor = str(user["username"] or analyst or "SOC Analyst")
        current = conn.execute(
            "SELECT classification,automated_classification,manual_classification,severity FROM alerts "
            "WHERE alert_id=? AND company_id=?",
            (alert_id, company_id),
        ).fetchone()
        if not current:
            return False
        affected_case_ids = [str(row[0]) for row in conn.execute(
            "SELECT case_id FROM case_alerts WHERE alert_id=? AND unlinked_at IS NULL", (alert_id,)
        ).fetchall()]
        if not current["manual_classification"]:
            return True
        old = str(current["classification"] or "Needs Review")
        automated = str(current["automated_classification"] or "Needs Review")
        conn.execute(
            "UPDATE alerts SET classification=?,manual_classification=NULL,manual_classification_reason='',"
            "manual_classified_by=NULL,manual_classified_at=NULL,classification_source='automated',updated_at=? "
            "WHERE alert_id=? AND company_id=?",
            (automated, now, alert_id, company_id),
        )
        conn.execute(
            "INSERT INTO alert_history(alert_id,action,field_name,old_value,new_value,analyst,created_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (alert_id, "Manual classification override removed", "classification", old, automated, actor, now),
        )
        from modules.review_sla import sync_review_sla
        sync_review_sla(
            conn, company_id=company_id, alert_id=alert_id, old_classification=old,
            new_classification=automated, severity=str(current["severity"] or "Normal"),
            actor=actor, now=now,
        )
        conn.execute(
            "INSERT INTO activities(event,details,actor,created_at) VALUES(?,?,?,?)",
            ("Automated classification restored", f"{alert_id}: {old} → {automated}", actor, now),
        )
    if affected_case_ids:
        try:
            from modules.automated_assessment import process_automated_assessments
            for linked_case_id in affected_case_ids:
                process_automated_assessments(case_id=linked_case_id, force=True)
        except Exception:
            pass
    return True


def get_alert_notes(alert_id: str, company_id: str, viewer_user_id: str) -> list[dict[str, Any]]:
    """Return internal alert notes only to an authenticated SOC user for the selected tenant."""
    if not get_alert(alert_id, company_id=company_id, viewer_user_id=viewer_user_id):
        return []
    return _records(
        "SELECT note_id, note, analyst, created_at FROM alert_notes WHERE alert_id = ? ORDER BY created_at ASC, note_id ASC",
        (alert_id,),
    )


def get_alert_history(alert_id: str, company_id: str, viewer_user_id: str) -> list[dict[str, Any]]:
    """Return internal alert audit history only to an authenticated SOC user."""
    if not get_alert(alert_id, company_id=company_id, viewer_user_id=viewer_user_id):
        return []
    return _records(
        "SELECT history_id, action, field_name, old_value, new_value, analyst, created_at "
        "FROM alert_history WHERE alert_id = ? ORDER BY created_at DESC, history_id DESC",
        (alert_id,),
    )

def get_cases(company_id: str | None = None, viewer_user_id: str | None = None) -> pd.DataFrame:
    if not company_id:
        raise PermissionError("Select a target organization before querying the SOC incident register.")
    _require_soc_viewer(viewer_user_id)
    query = """SELECT c.*, co.company_name,
                  SUM(CASE WHEN ca.alert_id IS NOT NULL AND ca.unlinked_at IS NULL THEN 1 ELSE 0 END) AS linked_alert_count
           FROM cases c LEFT JOIN case_alerts ca ON ca.case_id = c.case_id
           LEFT JOIN companies co ON co.company_id=c.company_id"""
    params: tuple[Any, ...] = (company_id,)
    query += " WHERE c.company_id=?"
    query += " GROUP BY c.case_id ORDER BY c.updated_at DESC, c.case_id DESC"
    return pd.DataFrame(_records(query, params))


def get_case(case_id: str, company_id: str | None = None, viewer_user_id: str | None = None) -> dict[str, Any] | None:
    if not company_id:
        raise PermissionError("Select a target organization before querying SOC incident details.")
    _require_soc_viewer(viewer_user_id)
    rows = _records("SELECT * FROM cases WHERE case_id = ? AND company_id = ?", (case_id, company_id))
    return rows[0] if rows else None


def _next_case_id(conn: sqlite3.Connection) -> str:
    """Generate a readable yearly ID and check the primary key before returning it."""
    year = datetime.now(timezone.utc).year
    prefix = f"INC-{year}-"
    rows = conn.execute("SELECT case_id FROM cases WHERE case_id LIKE ?", (f"{prefix}%",)).fetchall()
    numeric = []
    for row in rows:
        suffix = str(row["case_id"])[len(prefix):]
        if suffix.isdigit():
            numeric.append(int(suffix))
    sequence = max(numeric, default=0) + 1
    while True:
        candidate = f"{prefix}{sequence:04d}"
        if not conn.execute("SELECT 1 FROM cases WHERE case_id = ?", (candidate,)).fetchone():
            return candidate
        sequence += 1


def _validate_case_fields(title: str, owner: str, status: str, priority: str) -> None:
    if not str(title or "").strip():
        raise ValueError("Case title is required.")
    if not str(owner or "").strip():
        raise ValueError("Case owner is required.")
    if status not in CASE_STATUSES:
        raise ValueError(f"Invalid case status: {status}")
    if priority not in CASE_PRIORITIES:
        raise ValueError(f"Invalid case priority: {priority}")


def _validate_alert_ids(conn: sqlite3.Connection, alert_ids: list[str]) -> list[str]:
    clean_ids = list(dict.fromkeys(str(value).strip() for value in (alert_ids or []) if str(value).strip()))
    if not clean_ids:
        return []
    placeholders = ",".join("?" for _ in clean_ids)
    found = {row[0] for row in conn.execute(
        f"SELECT alert_id FROM alerts WHERE alert_id IN ({placeholders})", clean_ids
    ).fetchall()}
    missing = sorted(set(clean_ids) - found)
    if missing:
        raise ValueError("These alert IDs do not exist and cannot be linked: " + ", ".join(missing))
    return clean_ids


def _insert_case_timeline(
    conn: sqlite3.Connection, case_id: str, event_type: str, description: str, actor: str, created_at: str | None
) -> None:
    conn.execute(
        "INSERT INTO case_timeline(case_id, event_type, description, actor, created_at) VALUES (?, ?, ?, ?, ?)",
        (case_id, event_type, description, actor or "SOC Analyst", created_at or ""),
    )


def _prepare_single_alert_parent(
    conn: sqlite3.Connection, alert_id: str, target_case_id: str, actor: str, now: str
) -> None:
    """Keep one active parent per alert while preserving closed-case link history."""
    existing = conn.execute(
        "SELECT ca.case_id,c.status FROM case_alerts ca JOIN cases c ON c.case_id=ca.case_id "
        "WHERE ca.alert_id=? AND ca.unlinked_at IS NULL AND ca.case_id<>?",
        (alert_id, target_case_id),
    ).fetchall()
    for row in existing:
        status = str(row["status"] or "").strip().lower()
        if status != "closed":
            raise ValueError(
                f"Alert {alert_id} already belongs to active incident {row['case_id']}. "
                "Unlink it from that incident before assigning it to another case."
            )
        conn.execute(
            "UPDATE case_alerts SET unlinked_at=? WHERE case_id=? AND alert_id=? AND unlinked_at IS NULL",
            (now, row["case_id"], alert_id),
        )
        _insert_case_timeline(
            conn, row["case_id"], "Alert moved to a new incident",
            f"Alert {alert_id} was linked to {target_case_id}; its prior closed-case association remains in history.",
            actor, now,
        )


def create_case(
    title: str,
    description: str,
    owner: str,
    status: str,
    alert_ids: list[str] | None = None,
    priority: str = "Medium",
    analyst: str | None = None,
    next_review_action: str = "",
    containment_actions: str = "",
    remediation_actions: str = "",
    company_id: str | None = None,
    actor_user_id: str | None = None,
) -> str:
    """Create a case only for the selected organization by an authenticated SOC Analyst."""
    _require_soc_viewer(actor_user_id)
    if not company_id:
        raise PermissionError("Select a target organization before creating an incident case.")
    _validate_case_fields(title, owner, status, priority)
    now = utc_now()
    actor = (analyst or owner or "SOC Analyst").strip() or "SOC Analyst"
    with connection_scope() as conn:
        valid_alert_ids = _validate_alert_ids(conn, alert_ids or [])
        if valid_alert_ids:
            placeholders = ",".join("?" for _ in valid_alert_ids)
            linked_orgs = {row[0] for row in conn.execute(
                f"SELECT DISTINCT company_id FROM alerts WHERE alert_id IN ({placeholders}) AND company_id IS NOT NULL",
                valid_alert_ids).fetchall()}
            if len(linked_orgs) > 1:
                raise ValueError("Alerts from different organizations cannot be combined in one incident case.")
            inferred_company = next(iter(linked_orgs), None)
            if company_id and inferred_company and company_id != inferred_company:
                raise ValueError("The selected company does not match the linked alerts.")
            company_id = company_id or inferred_company
        if company_id and not conn.execute("SELECT 1 FROM companies WHERE company_id=? AND is_active=1", (company_id,)).fetchone():
            raise ValueError("The selected organization does not exist or is inactive.")
        case_id = _next_case_id(conn)
        for alert_id in valid_alert_ids:
            _prepare_single_alert_parent(conn, alert_id, case_id, actor, now)
        conn.execute(
            """INSERT INTO cases(
                   case_id, title, description, owner, priority, status, created_at, updated_at, closed_at,
                   next_review_action, containment_actions, remediation_actions, company_id
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (case_id, title.strip(), (description or "").strip(), owner.strip(), priority, status,
             now, now, now if status == "Closed" else None, (next_review_action or "").strip(),
             (containment_actions or "").strip(), (remediation_actions or "").strip(), company_id),
        )
        for alert_id in valid_alert_ids:
            conn.execute(
                "INSERT INTO case_alerts(case_id, alert_id, linked_at) VALUES (?, ?, ?)",
                (case_id, alert_id, now),
            )
            _insert_case_timeline(conn, case_id, "Alert linked", f"Alert {alert_id} linked to the incident.", actor, now)
        _insert_case_timeline(conn, case_id, "Case created", f"Case created with status {status} and {priority} priority.", actor, now)
        conn.execute(
            "INSERT INTO activities(event, details, actor, created_at) VALUES (?, ?, ?, ?)",
            ("Case created", f"Created {case_id}: {title.strip()}.", actor, now),
        )
    try:
        from modules.automated_assessment import process_automated_assessments
        process_automated_assessments(case_id=case_id)
    except Exception:
        # Startup backfill retries stale or failed cases; case creation must remain durable.
        pass
    return case_id


def update_case(
    case_id: str,
    title: str,
    description: str,
    owner: str,
    status: str,
    alert_ids: list[str],
    priority: str | None = None,
    analyst: str | None = None,
    next_review_action: str | None = None,
    containment_actions: str | None = None,
    remediation_actions: str | None = None,
    company_id: str | None = None,
    actor_user_id: str | None = None,
) -> None:
    """Update case metadata only for an authenticated SOC Analyst in the selected tenant."""
    _require_soc_viewer(actor_user_id)
    if not company_id:
        raise PermissionError("Select a target organization before editing incident cases.")
    now = utc_now()
    actor = (analyst or owner or "SOC Analyst").strip() or "SOC Analyst"
    with connection_scope() as conn:
        current = conn.execute("SELECT * FROM cases WHERE case_id = ? AND company_id = ?", (case_id, company_id)).fetchone()
        if not current:
            raise ValueError("Case not found.")
        if current["status"] == "Sent to Organization" or current["approved_for_company"]:
            raise PermissionError("This case has been sent to the organization. Revoke organization access before editing it.")
        selected_priority = priority or current["priority"] or "Medium"
        _validate_case_fields(title, owner, status, selected_priority)
        valid_alert_ids = _validate_alert_ids(conn, alert_ids)
        selected_company_id = current["company_id"] if "company_id" in current.keys() else None
        if valid_alert_ids:
            placeholders = ",".join("?" for _ in valid_alert_ids)
            linked_orgs = {row[0] for row in conn.execute(
                f"SELECT DISTINCT company_id FROM alerts WHERE alert_id IN ({placeholders}) AND company_id IS NOT NULL",
                valid_alert_ids).fetchall()}
            if len(linked_orgs) > 1 or (selected_company_id and linked_orgs and selected_company_id not in linked_orgs):
                raise ValueError("Alerts from another organization cannot be linked to this incident.")
            selected_company_id = selected_company_id or next(iter(linked_orgs), None)
        selected_review_action = (
            str(next_review_action or "").strip()
            if next_review_action is not None
            else str(current["next_review_action"] or "").strip()
        )
        selected_containment_actions = (
            str(containment_actions or "").strip()
            if containment_actions is not None
            else str(current["containment_actions"] or "").strip()
        )
        selected_remediation_actions = (
            str(remediation_actions or "").strip()
            if remediation_actions is not None
            else str(current["remediation_actions"] or "").strip()
        )
        conn.execute(
            """UPDATE cases SET title=?, description=?, owner=?, priority=?, status=?, updated_at=?, closed_at=?,
                   next_review_action=?, containment_actions=?, remediation_actions=?, company_id=?,
                   approved_for_company=0, finalized_at=NULL WHERE case_id=?""",
            (title.strip(), (description or "").strip(), owner.strip(), selected_priority, status, now,
             now if status == "Closed" else None, selected_review_action, selected_containment_actions,
             selected_remediation_actions, selected_company_id, case_id),
        )

        old_status = current["status"]
        if old_status != status:
            _insert_case_timeline(conn, case_id, "Case status changed", f"Status changed from {old_status} to {status}.", actor, now)
        old_priority = current["priority"] if "priority" in current.keys() else "Medium"
        if old_priority != selected_priority:
            _insert_case_timeline(conn, case_id, "Case priority changed", f"Priority changed from {old_priority} to {selected_priority}.", actor, now)
        if current["owner"] != owner.strip():
            _insert_case_timeline(conn, case_id, "Case owner changed", f"Owner changed from {current['owner']} to {owner.strip()}.", actor, now)
        old_review_action = str(current["next_review_action"] or "").strip() if "next_review_action" in current.keys() else ""
        if old_review_action != selected_review_action:
            _insert_case_timeline(
                conn, case_id, "Next review action updated",
                f"Next review action changed from '{old_review_action or 'Not specified'}' to '{selected_review_action or 'Not specified'}'.",
                actor, now,
            )
        old_containment_actions = str(current["containment_actions"] or "").strip()
        if old_containment_actions != selected_containment_actions:
            _insert_case_timeline(
                conn, case_id, "Containment actions updated",
                "Containment actions were updated." if selected_containment_actions else "Containment actions were cleared.",
                actor, now,
            )
        old_remediation_actions = str(current["remediation_actions"] or "").strip()
        if old_remediation_actions != selected_remediation_actions:
            _insert_case_timeline(
                conn, case_id, "Remediation actions updated",
                "Remediation actions were updated." if selected_remediation_actions else "Remediation actions were cleared.",
                actor, now,
            )

        old_ids = {row[0] for row in conn.execute(
            "SELECT alert_id FROM case_alerts WHERE case_id=? AND unlinked_at IS NULL", (case_id,)
        ).fetchall()}
        new_ids = set(valid_alert_ids)
        for alert_id in sorted(old_ids - new_ids):
            conn.execute(
                "UPDATE case_alerts SET unlinked_at=? WHERE case_id=? AND alert_id=?", (now, case_id, alert_id)
            )
            _insert_case_timeline(conn, case_id, "Alert unlinked", f"Alert {alert_id} removed from the incident; historical association retained.", actor, now)
        for alert_id in sorted(new_ids - old_ids):
            _prepare_single_alert_parent(conn, alert_id, case_id, actor, now)
            existing_link = conn.execute(
                "SELECT 1 FROM case_alerts WHERE case_id=? AND alert_id=?", (case_id, alert_id)
            ).fetchone()
            if existing_link:
                conn.execute(
                    "UPDATE case_alerts SET linked_at=?, unlinked_at=NULL WHERE case_id=? AND alert_id=?",
                    (now, case_id, alert_id),
                )
            else:
                conn.execute(
                    "INSERT INTO case_alerts(case_id, alert_id, linked_at, unlinked_at) VALUES (?, ?, ?, NULL)",
                    (case_id, alert_id, now),
                )
            _insert_case_timeline(conn, case_id, "Alert linked", f"Alert {alert_id} linked to the incident.", actor, now)

        conn.execute(
            "INSERT INTO activities(event, details, actor, created_at) VALUES (?, ?, ?, ?)",
            ("Case updated", f"Updated {case_id}; status: {status}; priority: {selected_priority}.", actor, now),
        )
    try:
        from modules.automated_assessment import process_automated_assessments
        process_automated_assessments(case_id=case_id)
    except Exception:
        pass


def set_case_status(case_id: str, status: str, analyst: str, company_id: str, actor_user_id: str) -> None:
    """Close, reopen, or otherwise change a case status with a durable timeline record."""
    _require_soc_viewer(actor_user_id)
    if not company_id:
        raise PermissionError("Select a target organization before changing case status.")
    if status not in CASE_STATUSES:
        raise ValueError(f"Invalid case status: {status}")
    now = utc_now()
    actor = (analyst or "SOC Analyst").strip() or "SOC Analyst"
    with connection_scope() as conn:
        current = conn.execute("SELECT status FROM cases WHERE case_id = ? AND company_id = ?", (case_id, company_id)).fetchone()
        if not current:
            raise ValueError("Case not found.")
        if current["status"] == "Sent to Organization":
            raise PermissionError("This case has been sent to the organization. Revoke organization access before changing its status.")
        if current["status"] == status:
            return
        conn.execute(
            "UPDATE cases SET status=?, updated_at=?, closed_at=?, approved_for_company=0, finalized_at=NULL WHERE case_id=? AND company_id=?",
            (status, now, now if status == "Closed" else None, case_id, company_id),
        )
        action = "Case closed" if status == "Closed" else "Case reopened" if current["status"] == "Closed" else "Case status changed"
        _insert_case_timeline(conn, case_id, action, f"Status changed from {current['status']} to {status}.", actor, now)
        conn.execute(
            "INSERT INTO activities(event, details, actor, created_at) VALUES (?, ?, ?, ?)",
            (action, f"{case_id}: {current['status']} → {status}.", actor, now),
        )
    try:
        from modules.automated_assessment import process_automated_assessments
        process_automated_assessments(case_id=case_id)
    except Exception:
        pass


def add_case_note(case_id: str, note: str, author: str, company_id: str, actor_user_id: str) -> None:
    _require_soc_viewer(actor_user_id)
    if not company_id:
        raise PermissionError("Select a target organization before writing internal case notes.")
    if not (note or "").strip():
        raise ValueError("Investigation note cannot be empty")
    now = utc_now()
    actor = (author or "SOC Analyst").strip() or "SOC Analyst"
    with connection_scope() as conn:
        case = conn.execute("SELECT status,approved_for_company FROM cases WHERE case_id=? AND company_id=?", (case_id, company_id)).fetchone()
        if not case:
            raise ValueError("Case not found in the selected organization.")
        if case["status"] == "Sent to Organization" or case["approved_for_company"]:
            raise PermissionError("Internal notes are locked after the case has been sent to the organization.")
        conn.execute(
            "INSERT INTO case_notes(case_id, note, author, created_at) VALUES (?, ?, ?, ?)",
            (case_id, note.strip(), actor, now),
        )
        _insert_case_timeline(conn, case_id, "Investigation note", note.strip(), actor, now)
        conn.execute("UPDATE cases SET updated_at=? WHERE case_id=?", (now, case_id))
        conn.execute(
            "INSERT INTO activities(event, details, actor, created_at) VALUES (?, ?, ?, ?)",
            ("Case note added", f"Added an investigation note to {case_id}.", actor, now),
        )


def get_case_alerts(case_id: str, company_id: str | None = None, viewer_user_id: str | None = None) -> pd.DataFrame:
    if not company_id:
        raise PermissionError("Select a target organization before querying linked alert telemetry.")
    _require_soc_viewer(viewer_user_id)
    query = """SELECT a.*, ca.linked_at FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.alert_id
           JOIN cases c ON c.case_id=ca.case_id
           WHERE ca.case_id=? AND ca.unlinked_at IS NULL"""
    params: tuple[Any, ...] = (case_id, company_id, company_id)
    query += " AND c.company_id=? AND a.company_id=?"
    query += " ORDER BY CASE WHEN a.timestamp IS NULL OR a.timestamp = '' THEN 1 ELSE 0 END, a.timestamp DESC"
    return pd.DataFrame(_records(query, params))


def get_case_notes(case_id: str, company_id: str | None = None, viewer_user_id: str | None = None) -> list[dict[str, Any]]:
    if not company_id:
        raise PermissionError("Select a target organization before querying internal SOC notes.")
    _require_soc_viewer(viewer_user_id)
    if not get_case(case_id, company_id=company_id, viewer_user_id=viewer_user_id):
        return []
    return _records("SELECT * FROM case_notes WHERE case_id=? ORDER BY created_at DESC, note_id DESC", (case_id,))


def _parse_timeline_timestamp(value: Any) -> datetime | None:
    if value is None or not str(value).strip():
        return None
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def get_case_timeline(case_id: str, company_id: str | None = None, viewer_user_id: str | None = None) -> list[dict[str, Any]]:
    """Build an auditable timeline from case, alert, analyst-history and note records.

    Events are sorted by normalized UTC timestamps. Entries without a parseable source
    timestamp are retained and explicitly flagged, then placed after timestamped events.
    """
    if not company_id:
        raise PermissionError("Select a target organization before querying the SOC incident timeline.")
    _require_soc_viewer(viewer_user_id)
    case = get_case(case_id, company_id=company_id, viewer_user_id=viewer_user_id)
    if not case:
        return []
    events: list[dict[str, Any]] = []

    def add(event_type: str, description: str, actor: str, timestamp: Any, source: str, alert_id: str = "") -> None:
        parsed = _parse_timeline_timestamp(timestamp)
        events.append({
            "event_type": event_type,
            "description": description,
            "actor": actor or "System",
            "created_at": timestamp or "",
            "sort_timestamp": parsed.isoformat() if parsed else None,
            "timestamp_missing": parsed is None,
            "source": source,
            "alert_id": alert_id,
        })

    # Case creation comes from the authoritative case record.
    add("Case created", f"Incident {case_id} was created: {case['title']}.", case.get("owner", "System"), case.get("created_at"), "case")

    # Preserve case events (status changes, owner/priority changes, link/unlink).
    for row in _records(
        "SELECT event_type, description, actor, created_at, event_id FROM case_timeline WHERE case_id=? ORDER BY event_id ASC",
        (case_id,),
    ):
        if row["event_type"] == "Case created" or row["event_type"] == "Investigation note":
            continue  # Creation and notes are sourced below to prevent duplicates.
        add(row["event_type"], row["description"], row["actor"], row["created_at"], "case_timeline")

    # Case notes are first-class records and appear once in the timeline.
    for row in _records(
        "SELECT note, author, created_at, note_id FROM case_notes WHERE case_id=? ORDER BY note_id ASC",
        (case_id,),
    ):
        add("Investigation note", row["note"], row["author"], row["created_at"], "case_note")

    linked_alert_query = """SELECT a.* , ca.linked_at, ca.unlinked_at FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.alert_id
           WHERE ca.case_id=?"""
    timeline_params: tuple[Any, ...] = (case_id,)
    if company_id:
        linked_alert_query += " AND a.company_id=?"
        timeline_params = (case_id, company_id)
    linked_alert_query += " ORDER BY ca.linked_at, a.alert_id"
    linked_alerts = _records(linked_alert_query, timeline_params)
    for alert in linked_alerts:
        alert_id = alert["alert_id"]
        detected_at = alert.get("timestamp")
        add(
            "Alert detected",
            f"{alert_id}: {alert.get('event_type') or alert.get('title') or 'Security alert'} detected on {alert.get('host') or alert.get('hostname') or 'unknown host'}.",
            alert.get("source") or "Alert source", detected_at, "alert", alert_id,
        )
        # Link and unlink events are sourced from case_timeline, which preserves
        # actor attribution and historical association changes. Do not synthesize
        # a second link event here or the timeline would contain duplicates.

        history = _records(
            """SELECT field_name, old_value, new_value, analyst, created_at, history_id
               FROM alert_history WHERE alert_id=? AND field_name IN ('classification', 'severity')
               ORDER BY created_at ASC, history_id ASC""", (alert_id,)
        )
        history_by_field: dict[str, list[dict[str, Any]]] = {"classification": [], "severity": []}
        for item in history:
            history_by_field[item["field_name"]].append(item)

        baseline_time = alert.get("imported_at") or alert.get("created_at") or detected_at
        for field_name, display_name in (("classification", "Alert classification"), ("severity", "Alert severity")):
            field_history = history_by_field[field_name]
            initial = field_history[0]["old_value"] if field_history else alert.get(field_name)
            if initial not in (None, ""):
                add(
                    f"{display_name} recorded", f"{alert_id}: initial {display_name.lower()} was {initial}.",
                    alert.get("source") or "Import", baseline_time, f"alert_{field_name}_baseline", alert_id,
                )
            for change in field_history:
                old_value = str(change.get("old_value") or "")
                new_value = str(change.get("new_value") or "")
                if old_value == new_value:
                    event_label = f"{display_name} reaffirmed"
                    detail = f"{alert_id}: {display_name.lower()} was reaffirmed as {new_value or 'Not set'}."
                else:
                    event_label = f"{display_name} changed"
                    detail = (
                        f"{alert_id}: {display_name.lower()} changed from "
                        f"{old_value or 'Not set'} to {new_value or 'Not set'}."
                    )
                add(
                    event_label, detail, change.get("analyst") or "SOC Analyst",
                    change.get("created_at"), f"alert_{field_name}_history", alert_id,
                )

        for note in _records(
            "SELECT note, analyst, created_at FROM alert_notes WHERE alert_id=? ORDER BY created_at ASC, note_id ASC",
            (alert_id,),
        ):
            add("Alert investigation note", f"{alert_id}: {note['note']}", note.get("analyst") or "SOC Analyst", note.get("created_at"), "alert_note", alert_id)

    events.sort(key=lambda item: (item["timestamp_missing"], item["sort_timestamp"] or "", item["event_type"], item["alert_id"]))
    return events


def _validated_nonnegative_number(value: Any, field_name: str, *, integer: bool = False) -> int | float:
    import math

    try:
        numeric = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ValueError(f"{field_name} must be a valid number.") from exc
    if not math.isfinite(numeric) or numeric < 0:
        raise ValueError(f"{field_name} must be a finite, non-negative number.")
    if integer:
        if not numeric.is_integer():
            raise ValueError(f"{field_name} must be a whole number.")
        return int(numeric)
    return numeric


def save_financial_assessment(case_id: str, values: dict[str, Any], analyst: str = "SOC Analyst") -> None:
    """The legacy employee-count financial estimator is retired in the company-owned workflow."""
    raise PermissionError(
        "The legacy employee-count estimator is disabled. Financial datasets are managed only by Organization users."
    )


def get_financial_assessment(case_id: str) -> dict[str, Any] | None:
    """Prevent access to legacy employee-count records from the current application."""
    raise PermissionError(
        "The legacy employee-count estimator is disabled. Use the Organization-owned financial evaluation workflow."
    )

def get_setting(key: str, default: str | None = None) -> str | None:
    rows = _records("SELECT setting_value FROM settings WHERE setting_key=?", (key,))
    return rows[0]["setting_value"] if rows else default


def clear_all_data() -> None:
    """Delete all alert/incident operational data and reset application settings.

    The cleared marker prevents startup demo seeding from repopulating the database.
    Analysts can add fresh records afterwards through the three ingestion methods.
    """
    now = utc_now()
    with connection_scope() as conn:
        for table in (
            "alert_classification_results", "playbook_sample_stats", "needs_review_sla_cycles",
            "financial_assessments", "case_timeline", "case_notes", "case_alerts",
            "alert_notes", "alert_history", "automation_allowlist", "cases", "alerts", "activities",
        ):
            conn.execute(f"DELETE FROM {table}")
        conn.execute("DELETE FROM settings")
        defaults = dict(DEFAULT_SETTINGS)
        defaults["data_cleared"] = "true"
        for key, value in defaults.items():
            conn.execute(
                "INSERT INTO settings(setting_key, setting_value, updated_at) VALUES (?, ?, ?)",
                (key, str(value), now),
            )


def get_settings() -> dict[str, str]:
    return {row["setting_key"]: row["setting_value"] for row in _records("SELECT * FROM settings")}


def save_settings(values: dict[str, Any]) -> None:
    now = utc_now()
    with connection_scope() as conn:
        for key, value in values.items():
            conn.execute(
                "INSERT INTO settings(setting_key, setting_value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value, updated_at=excluded.updated_at",
                (key, str(value), now),
            )

def _get_company_dashboard_snapshot(company_id: str) -> dict[str, Any]:
    """Return dashboard metrics exclusively for one selected organization."""
    with connection_scope() as conn:
        alert_row = conn.execute(
            """SELECT COUNT(*) AS total_alerts,
                      SUM(CASE WHEN severity='Critical' THEN 1 ELSE 0 END) AS critical,
                      SUM(CASE WHEN severity='High' THEN 1 ELSE 0 END) AS high,
                      SUM(CASE WHEN severity='Medium' THEN 1 ELSE 0 END) AS medium,
                      SUM(CASE WHEN severity='Low' THEN 1 ELSE 0 END) AS low,
                      SUM(CASE WHEN classification='True Positive' THEN 1 ELSE 0 END) AS true_positive,
                      SUM(CASE WHEN classification='False Positive' THEN 1 ELSE 0 END) AS false_positive,
                      SUM(CASE WHEN classification='Needs Review' THEN 1 ELSE 0 END) AS awaiting_review,
                      SUM(CASE WHEN datetime(timestamp)>=datetime('now','-1 day') THEN 1 ELSE 0 END) AS last_24h
               FROM alerts WHERE company_id=?""", (company_id,)
        ).fetchone()
        case_row = conn.execute(
            """SELECT SUM(CASE WHEN status<>'Closed' THEN 1 ELSE 0 END) AS active_cases,
                      COUNT(*) AS total_cases,
                      SUM(CASE WHEN status<>'Closed' AND NOT EXISTS (
                          SELECT 1 FROM financial_engine_results fr WHERE fr.case_id=cases.case_id
                      ) THEN 1 ELSE 0 END) AS awaiting_financial_assessment
               FROM cases WHERE company_id=?""", (company_id,)
        ).fetchone()
        impact_row = conn.execute(
            """SELECT COUNT(*) AS assessment_count, COALESCE(SUM(fr.net_company_loss),0) AS total_impact
               FROM financial_engine_results fr JOIN cases c ON c.case_id=fr.case_id
               WHERE c.company_id=?""", (company_id,)
        ).fetchone()
        severity_rows = [dict(row) for row in conn.execute(
            "SELECT severity AS label,COUNT(*) AS value FROM alerts WHERE company_id=? GROUP BY severity ORDER BY value DESC",
            (company_id,),
        ).fetchall()]
        classification_rows = [dict(row) for row in conn.execute(
            "SELECT classification AS label,COUNT(*) AS value FROM alerts WHERE company_id=? GROUP BY classification ORDER BY value DESC",
            (company_id,),
        ).fetchall()]
        trend_rows = [dict(row) for row in conn.execute(
            """SELECT date(timestamp) AS day,COUNT(*) AS value FROM alerts
               WHERE company_id=? AND timestamp IS NOT NULL AND date(timestamp) IS NOT NULL
               GROUP BY date(timestamp) ORDER BY day ASC""", (company_id,)
        ).fetchall()]
        hourly_rows = [dict(row) for row in conn.execute(
            """SELECT CAST(strftime('%H',timestamp) AS INTEGER) AS hour,COUNT(*) AS total,
                      SUM(CASE WHEN severity='Critical' THEN 1 ELSE 0 END) AS critical
               FROM alerts WHERE company_id=? AND timestamp IS NOT NULL AND strftime('%H',timestamp) IS NOT NULL
               GROUP BY CAST(strftime('%H',timestamp) AS INTEGER) ORDER BY hour ASC""", (company_id,)
        ).fetchall()]
        domain_rows = [dict(row) for row in conn.execute(
            """SELECT CASE
                    WHEN lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%network%' THEN 'Network'
                    WHEN lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%endpoint%'
                      OR lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%malware%'
                      OR lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%file%' THEN 'Endpoint'
                    WHEN lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%cloud%' THEN 'Cloud'
                    WHEN lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%identity%'
                      OR lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%auth%'
                      OR lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%login%'
                      OR lower(COALESCE(NULLIF(category,''),event_type,'')) LIKE '%privilege%' THEN 'Identity'
                    ELSE 'Other' END AS label,COUNT(*) AS value
               FROM alerts WHERE company_id=? GROUP BY label ORDER BY value DESC""", (company_id,)
        ).fetchall()]
        case_status_rows = [dict(row) for row in conn.execute(
            "SELECT status AS label,COUNT(*) AS value FROM cases WHERE company_id=? GROUP BY status ORDER BY value DESC",
            (company_id,),
        ).fetchall()]
        incident_severity_rows = [dict(row) for row in conn.execute(
            "SELECT priority AS label,COUNT(*) AS value FROM cases WHERE company_id=? GROUP BY priority ORDER BY value DESC",
            (company_id,),
        ).fetchall()]
        incident_trend_rows = [dict(row) for row in conn.execute(
            """SELECT date(created_at) AS day,COUNT(*) AS value FROM cases
               WHERE company_id=? AND created_at IS NOT NULL AND date(created_at) IS NOT NULL
               GROUP BY date(created_at) ORDER BY day ASC""", (company_id,)
        ).fetchall()]
        incident_category_rows = [dict(row) for row in conn.execute(
            """SELECT COALESCE(NULLIF(a.category,''),NULLIF(a.event_type,''),'Unclassified') AS label,
                      COUNT(DISTINCT c.case_id) AS value FROM cases c
               JOIN case_alerts ca ON ca.case_id=c.case_id AND ca.unlinked_at IS NULL
               JOIN alerts a ON a.alert_id=ca.alert_id
               WHERE c.company_id=? GROUP BY label ORDER BY value DESC,label ASC LIMIT 12""", (company_id,)
        ).fetchall()]
        incident_system_rows = [dict(row) for row in conn.execute(
            """SELECT COALESCE(NULLIF(a.host,''),NULLIF(a.hostname,''),'Unknown system') AS label,
                      COUNT(DISTINCT c.case_id) AS value FROM cases c
               JOIN case_alerts ca ON ca.case_id=c.case_id AND ca.unlinked_at IS NULL
               JOIN alerts a ON a.alert_id=ca.alert_id
               WHERE c.company_id=? GROUP BY label ORDER BY value DESC,label ASC LIMIT 12""", (company_id,)
        ).fetchall()]
        resolution_row = conn.execute(
            """SELECT AVG((julianday(closed_at)-julianday(created_at))*24.0) AS average_hours,
                      COUNT(*) AS resolved_cases FROM cases
               WHERE company_id=? AND status='Closed' AND closed_at IS NOT NULL
                 AND julianday(closed_at) IS NOT NULL AND julianday(created_at) IS NOT NULL""", (company_id,)
        ).fetchone()
        financial_rows = [dict(row) for row in conn.execute(
            """SELECT c.case_id,c.title,fr.net_company_loss AS total_impact
               FROM financial_engine_results fr JOIN cases c ON c.case_id=fr.case_id
               WHERE c.company_id=? ORDER BY fr.net_company_loss DESC,c.updated_at DESC""", (company_id,)
        ).fetchall()]
        activity_rows = [dict(row) for row in conn.execute(
            """SELECT t.event_type AS event,t.description AS details,t.actor,t.created_at
               FROM case_timeline t JOIN cases c ON c.case_id=t.case_id
               WHERE c.company_id=? ORDER BY t.created_at DESC,t.event_id DESC LIMIT 8""", (company_id,)
        ).fetchall()]
        correlation_row = conn.execute(
            """SELECT SUM(CASE WHEN t.event_type='Alert auto-correlated' THEN 1 ELSE 0 END) AS alerts_grouped,
                      SUM(CASE WHEN t.event_type='Case automatically created' THEN 1 ELSE 0 END) AS cases_auto_created
               FROM case_timeline t JOIN cases c ON c.case_id=t.case_id WHERE c.company_id=?""", (company_id,)
        ).fetchone()

    kpis = {key: int(alert_row[key] or 0) for key in (
        "total_alerts", "critical", "high", "medium", "low", "true_positive", "false_positive",
        "awaiting_review", "last_24h",
    )}
    kpis["triaged_alerts"] = max(0, kpis["total_alerts"] - kpis["awaiting_review"])
    kpis["adjudicated_alerts"] = kpis["true_positive"] + kpis["false_positive"]
    kpis["false_positive_rate"] = kpis["false_positive"] / kpis["adjudicated_alerts"] if kpis["adjudicated_alerts"] else None
    kpis["alerts_grouped_by_correlation"] = int(correlation_row["alerts_grouped"] or 0)
    kpis["cases_auto_created_by_correlation"] = int(correlation_row["cases_auto_created"] or 0)
    kpis["active_cases"] = int(case_row["active_cases"] or 0)
    kpis["active_incidents"] = kpis["active_cases"]
    kpis["awaiting_investigation"] = kpis["awaiting_review"]
    kpis["incidents_awaiting_financial"] = int(case_row["awaiting_financial_assessment"] or 0)
    kpis["total_cases"] = int(case_row["total_cases"] or 0)
    kpis["financial_impact"] = float(impact_row["total_impact"] or 0)
    kpis["financial_assessments"] = int(impact_row["assessment_count"] or 0)
    kpis["average_resolution_hours"] = float(resolution_row["average_hours"]) if resolution_row["average_hours"] is not None else None
    kpis["resolved_incidents"] = int(resolution_row["resolved_cases"] or 0)
    return {
        "kpis": kpis, "severity": severity_rows, "classification": classification_rows,
        "alert_activity": trend_rows, "hourly_activity": hourly_rows, "domain_activity": domain_rows,
        "case_status": case_status_rows, "incident_severity": incident_severity_rows,
        "incident_activity": incident_trend_rows, "incident_categories": incident_category_rows,
        "incident_systems": incident_system_rows, "financial_by_case": financial_rows,
        "recent_activity": activity_rows,
    }


def get_dashboard_snapshot(company_id: str | None = None, viewer_user_id: str | None = None) -> dict[str, Any]:
    """Return the SOC dashboard for the explicitly selected organization only."""
    if not company_id:
        raise PermissionError("Select a target organization before viewing SOC dashboard data.")
    _require_soc_viewer(viewer_user_id)
    return _get_company_dashboard_snapshot(company_id)
