"""Tenant-scoped Needs Review SLAs, fuzzy settings and synthetic playbook statistics."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

DEFAULT_SLA_MINUTES = {
    "Critical": 15,
    "High": 60,
    "Medium": 240,
    "Low": 1440,
    "Normal": 1440,
}


def _parse_utc(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _ensure_sla_policies(conn, company_id: str) -> None:
    from modules.database import utc_now
    now = utc_now()
    conn.executemany(
        "INSERT OR IGNORE INTO needs_review_sla_policies(company_id,severity,duration_minutes,updated_by,updated_at) VALUES(?,?,?,?,?)",
        [(company_id, severity, minutes, "System default", now) for severity, minutes in DEFAULT_SLA_MINUTES.items()],
    )


def _duration_for_severity(conn, company_id: str, severity: str) -> int:
    _ensure_sla_policies(conn, company_id)
    normalized = str(severity or "Normal").title()
    row = conn.execute(
        "SELECT duration_minutes FROM needs_review_sla_policies WHERE company_id=? AND severity=?",
        (company_id, normalized),
    ).fetchone()
    if row:
        return int(row[0])
    return DEFAULT_SLA_MINUTES["Normal"]


def sync_review_sla(conn, *, company_id: str, alert_id: str, old_classification: str,
                    new_classification: str, severity: str, actor: str = "SOC Automation",
                    now: str | None = None) -> None:
    """Start/complete a review cycle, or recalculate an active deadline without resetting start."""
    from modules.database import utc_now
    timestamp = now or utc_now()
    active = conn.execute(
        "SELECT * FROM needs_review_sla_cycles WHERE company_id=? AND alert_id=? AND completed_at IS NULL ORDER BY cycle_number DESC LIMIT 1",
        (company_id, alert_id),
    ).fetchone()
    if new_classification == "Needs Review":
        duration = _duration_for_severity(conn, company_id, severity)
        if active is None:
            previous = conn.execute(
                "SELECT COALESCE(MAX(cycle_number),0) FROM needs_review_sla_cycles WHERE company_id=? AND alert_id=?",
                (company_id, alert_id),
            ).fetchone()
            cycle_number = int(previous[0] or 0) + 1
            started = _parse_utc(timestamp) or datetime.now(timezone.utc)
            deadline = (started + timedelta(minutes=duration)).replace(microsecond=0).isoformat()
            conn.execute(
                "INSERT INTO needs_review_sla_cycles(company_id,alert_id,cycle_number,started_at,duration_minutes,deadline_at,current_status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (company_id, alert_id, cycle_number, timestamp, duration, deadline, "Within SLA", timestamp, timestamp),
            )
            conn.execute(
                "INSERT INTO alert_history(alert_id,action,field_name,old_value,new_value,analyst,created_at) VALUES(?,?,?,?,?,?,?)",
                (alert_id, "Needs Review SLA started", "sla_deadline", "", deadline, actor, timestamp),
            )
        elif int(active["duration_minutes"]) != duration:
            started = _parse_utc(active["started_at"]) or datetime.now(timezone.utc)
            deadline = (started + timedelta(minutes=duration)).replace(microsecond=0).isoformat()
            conn.execute(
                "UPDATE needs_review_sla_cycles SET duration_minutes=?,deadline_at=?,updated_at=? WHERE cycle_id=? AND company_id=?",
                (duration, deadline, timestamp, int(active["cycle_id"]), company_id),
            )
            conn.execute(
                "INSERT INTO alert_history(alert_id,action,field_name,old_value,new_value,analyst,created_at) VALUES(?,?,?,?,?,?,?)",
                (alert_id, "Needs Review SLA deadline recalculated", "sla_deadline", str(active["deadline_at"]), deadline, actor, timestamp),
            )
    elif active is not None:
        conn.execute(
            "UPDATE needs_review_sla_cycles SET completed_at=?,completion_classification=?,current_status='Completed',updated_at=? WHERE cycle_id=? AND company_id=?",
            (timestamp, new_classification, timestamp, int(active["cycle_id"]), company_id),
        )
        conn.execute(
            "INSERT INTO alert_history(alert_id,action,field_name,old_value,new_value,analyst,created_at) VALUES(?,?,?,?,?,?,?)",
            (alert_id, "Needs Review SLA completed", "sla_status", "Open", f"Completed · {new_classification}", actor, timestamp),
        )


def _sla_status(cycle: dict[str, Any], now: datetime | None = None) -> tuple[str, int, int]:
    current = now or datetime.now(timezone.utc)
    if cycle.get("completed_at"):
        return "Completed", 0, 0
    deadline = _parse_utc(cycle.get("deadline_at"))
    if deadline is None:
        return "Within SLA", 0, 0
    seconds = int((deadline - current).total_seconds())
    if seconds < 0:
        return "SLA Breached", 0, abs(seconds)
    duration = max(1, int(cycle.get("duration_minutes") or 1) * 60)
    risk_window = min(15 * 60, max(60, int(duration * 0.20)))
    return ("At Risk" if seconds <= risk_window else "Within SLA"), seconds, 0


def decorate_alert_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Attach the latest review cycle and a live SLA status without restarting it."""
    if not records:
        return records
    from modules.database import _records
    company_id = str(records[0].get("company_id") or "")
    ids = [str(row.get("alert_id") or "") for row in records if row.get("alert_id")]
    placeholders = ",".join("?" for _ in ids)
    cycles = _records(
        f"SELECT c.* FROM needs_review_sla_cycles c JOIN (SELECT alert_id,MAX(cycle_number) AS cycle_number FROM needs_review_sla_cycles WHERE company_id=? AND alert_id IN ({placeholders}) GROUP BY alert_id) latest ON latest.alert_id=c.alert_id AND latest.cycle_number=c.cycle_number WHERE c.company_id=?",
        (company_id, *ids, company_id),
    ) if ids and company_id else []
    by_alert = {row["alert_id"]: row for row in cycles}
    now = datetime.now(timezone.utc)
    status_updates: list[tuple[str, int, str]] = []
    for record in records:
        cycle = by_alert.get(str(record.get("alert_id") or ""))
        if not cycle:
            record.update({"sla_status": "—", "sla_deadline_at": None, "sla_remaining_seconds": None, "sla_overdue_seconds": None, "sla_started_at": None, "sla_duration_minutes": None})
            continue
        status, remaining, overdue = _sla_status(cycle, now)
        if not cycle.get("completed_at") and str(cycle.get("current_status") or "") != status:
            status_updates.append((status, int(cycle["cycle_id"]), company_id))
        record.update({
            "sla_status": status,
            "sla_deadline_at": cycle.get("deadline_at"),
            "sla_remaining_seconds": remaining if not cycle.get("completed_at") else 0,
            "sla_overdue_seconds": overdue,
            "sla_started_at": cycle.get("started_at"),
            "sla_duration_minutes": cycle.get("duration_minutes"),
            "sla_cycle_number": cycle.get("cycle_number"),
            "sla_completion_classification": cycle.get("completion_classification"),
        })
    if status_updates:
        from modules.database import connection_scope, utc_now
        with connection_scope() as conn:
            conn.executemany(
                "UPDATE needs_review_sla_cycles SET current_status=?,updated_at=? WHERE cycle_id=? AND company_id=?",
                [(status, utc_now(), cycle_id, tenant_id) for status, cycle_id, tenant_id in status_updates],
            )
    return records


def get_needs_review_sla_policies(company_id: str, viewer_user_id: str) -> list[dict[str, Any]]:
    from modules.database import _require_soc_viewer, connection_scope
    if not company_id:
        raise PermissionError("Select an organization before viewing SLA policies.")
    _require_soc_viewer(viewer_user_id)
    with connection_scope() as conn:
        _ensure_sla_policies(conn, company_id)
        return [dict(row) for row in conn.execute(
            "SELECT severity,duration_minutes,updated_by,updated_at FROM needs_review_sla_policies WHERE company_id=? ORDER BY CASE severity WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 WHEN 'Low' THEN 4 ELSE 5 END",
            (company_id,),
        ).fetchall()]


def save_needs_review_sla_policies(company_id: str, values: dict[str, int], actor: str, viewer_user_id: str) -> None:
    from modules.database import _require_soc_viewer, connection_scope, utc_now
    if not company_id:
        raise PermissionError("Select an organization before saving SLA policies.")
    _require_soc_viewer(viewer_user_id)
    if set(values) != set(DEFAULT_SLA_MINUTES):
        raise ValueError("All five severity SLA durations must be supplied.")
    normalized: dict[str, int] = {}
    for severity in DEFAULT_SLA_MINUTES:
        minutes = int(values[severity])
        if not 1 <= minutes <= 10080:
            raise ValueError("SLA durations must be between 1 minute and 7 days.")
        normalized[severity] = minutes
    now = utc_now()
    actor_name = str(actor or "SOC Analyst")
    with connection_scope() as conn:
        _ensure_sla_policies(conn, company_id)
        for severity, minutes in normalized.items():
            old = conn.execute("SELECT duration_minutes FROM needs_review_sla_policies WHERE company_id=? AND severity=?", (company_id, severity)).fetchone()
            conn.execute(
                "UPDATE needs_review_sla_policies SET duration_minutes=?,updated_by=?,updated_at=? WHERE company_id=? AND severity=?",
                (minutes, actor_name, now, company_id, severity),
            )
            if old and int(old[0]) != minutes:
                active_rows = conn.execute(
                    "SELECT c.cycle_id,c.alert_id,c.started_at,c.deadline_at FROM needs_review_sla_cycles c JOIN alerts a ON a.alert_id=c.alert_id AND a.company_id=c.company_id WHERE c.company_id=? AND c.completed_at IS NULL AND a.classification='Needs Review' AND a.severity=?",
                    (company_id, severity),
                ).fetchall()
                for cycle in active_rows:
                    started = _parse_utc(cycle["started_at"]) or datetime.now(timezone.utc)
                    deadline = (started + timedelta(minutes=minutes)).replace(microsecond=0).isoformat()
                    conn.execute("UPDATE needs_review_sla_cycles SET duration_minutes=?,deadline_at=?,updated_at=? WHERE cycle_id=?", (minutes, deadline, now, cycle["cycle_id"]))
                    conn.execute(
                        "INSERT INTO alert_history(alert_id,action,field_name,old_value,new_value,analyst,created_at) VALUES(?,?,?,?,?,?,?)",
                        (cycle["alert_id"], "Needs Review SLA policy recalculated", "sla_deadline", cycle["deadline_at"], deadline, actor_name, now),
                    )


def get_needs_review_sla_summary(company_id: str, viewer_user_id: str) -> dict[str, int]:
    from modules.database import _require_soc_viewer, _records
    if not company_id:
        raise PermissionError("Select an organization before viewing SLA metrics.")
    _require_soc_viewer(viewer_user_id)
    rows = _records(
        "SELECT c.cycle_id,c.current_status,a.alert_id,c.deadline_at,c.duration_minutes,c.completed_at FROM alerts a LEFT JOIN needs_review_sla_cycles c ON c.company_id=a.company_id AND c.alert_id=a.alert_id AND c.cycle_number=(SELECT MAX(c2.cycle_number) FROM needs_review_sla_cycles c2 WHERE c2.company_id=a.company_id AND c2.alert_id=a.alert_id) WHERE a.company_id=? AND a.classification='Needs Review'",
        (company_id,),
    )
    counts = {"awaiting_review": len(rows), "within_sla": 0, "at_risk": 0, "breached": 0, "no_cycle": 0}
    status_updates: list[tuple[str, int]] = []
    for row in rows:
        if not row.get("cycle_id") or not row.get("deadline_at"):
            # A Needs Review alert without a persisted cycle is not "Within SLA".
            # Keep it visible as a separate data-integrity/workflow condition.
            counts["no_cycle"] += 1
            continue
        status, _, _ = _sla_status(row)
        if row.get("cycle_id") and not row.get("completed_at") and status != row.get("current_status"):
            status_updates.append((status, int(row["cycle_id"])))
        if status == "SLA Breached":
            counts["breached"] += 1
        elif status == "At Risk":
            counts["at_risk"] += 1
        else:
            counts["within_sla"] += 1
    if status_updates:
        from modules.database import connection_scope, utc_now
        with connection_scope() as conn:
            conn.executemany(
                "UPDATE needs_review_sla_cycles SET current_status=?,updated_at=? WHERE cycle_id=? AND company_id=?",
                [(status, utc_now(), cycle_id, company_id) for status, cycle_id in status_updates],
            )
    return counts


def get_needs_review_sla_cycles(alert_id: str, company_id: str, viewer_user_id: str) -> list[dict[str, Any]]:
    from modules.database import _require_soc_viewer, _records
    if not company_id:
        raise PermissionError("Select an organization before viewing SLA history.")
    _require_soc_viewer(viewer_user_id)
    return _records("SELECT * FROM needs_review_sla_cycles WHERE company_id=? AND alert_id=? ORDER BY cycle_number DESC", (company_id, alert_id))


def get_classification_fuzzy_config(company_id: str, viewer_user_id: str) -> dict[str, float]:
    from modules.database import _require_soc_viewer, connection_scope, utc_now
    if not company_id:
        raise PermissionError("Select an organization before viewing classifier configuration.")
    _require_soc_viewer(viewer_user_id)
    with connection_scope() as conn:
        conn.execute("INSERT OR IGNORE INTO classification_fuzzy_config(company_id,confidence_threshold,ambiguity_margin,updated_at) VALUES(?,?,?,?)", (company_id, 0.75, 0.15, utc_now()))
        row = conn.execute("SELECT confidence_threshold,ambiguity_margin FROM classification_fuzzy_config WHERE company_id=?", (company_id,)).fetchone()
        return {"confidence_threshold": float(row[0]), "ambiguity_margin": float(row[1])}


def save_classification_fuzzy_config(company_id: str, confidence_threshold: float, ambiguity_margin: float, actor: str, viewer_user_id: str) -> None:
    from modules.database import _require_soc_viewer, connection_scope, utc_now
    _require_soc_viewer(viewer_user_id)
    threshold, margin = float(confidence_threshold), float(ambiguity_margin)
    if not 0.50 <= threshold <= 0.99 or not 0.05 <= margin <= 0.50:
        raise ValueError("Confidence threshold must be 0.50–0.99 and ambiguity margin 0.05–0.50.")
    with connection_scope() as conn:
        conn.execute(
            "INSERT INTO classification_fuzzy_config(company_id,confidence_threshold,ambiguity_margin,updated_by,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(company_id) DO UPDATE SET confidence_threshold=excluded.confidence_threshold,ambiguity_margin=excluded.ambiguity_margin,updated_by=excluded.updated_by,updated_at=excluded.updated_at",
            (company_id, threshold, margin, str(actor or "SOC Analyst"), utc_now()),
        )


def get_playbook_sample_stats(company_id: str, viewer_user_id: str) -> list[dict[str, Any]]:
    from modules.database import _require_soc_viewer, _records
    if not company_id:
        raise PermissionError("Select an organization before viewing sample statistics.")
    _require_soc_viewer(viewer_user_id)
    return _records("SELECT sample_id,playbook_key,playbook_name,sample_name,scenario_count,alert_count,sample_version,created_at,updated_at FROM playbook_sample_stats WHERE company_id=? ORDER BY sample_name,playbook_name", (company_id,))


def refresh_playbook_sample_stats(conn, company_id: str) -> None:
    """Rebuild only one tenant's synthetic statistics from persisted alert provenance."""
    from modules.database import utc_now
    now = utc_now()
    groups = conn.execute(
        "SELECT synthetic_sample_id,COALESCE(NULLIF(synthetic_profile,''),'Synthetic sample') AS profile,"
        "COALESCE(NULLIF(automation_playbook_key,''),'unclassified') AS playbook_key,"
        "COALESCE(NULLIF(automation_playbook,''),'Pending playbook') AS playbook_name,"
        "COUNT(DISTINCT NULLIF(synthetic_scenario_id,'')) AS scenarios,COUNT(*) AS alerts,"
        "MIN(created_at) AS first_created FROM alerts WHERE company_id=? AND is_synthetic=1 AND COALESCE(synthetic_sample_id,'')<>'' "
        "GROUP BY synthetic_sample_id,profile,playbook_key,playbook_name", (company_id,),
    ).fetchall()
    present_samples = {str(row[0]) for row in conn.execute("SELECT DISTINCT synthetic_sample_id FROM alerts WHERE company_id=? AND is_synthetic=1 AND COALESCE(synthetic_sample_id,'')<>''", (company_id,)).fetchall()}
    if present_samples:
        placeholders = ",".join("?" for _ in present_samples)
        conn.execute(f"DELETE FROM playbook_sample_stats WHERE company_id=? AND sample_id NOT IN ({placeholders})", (company_id, *sorted(present_samples)))
    else:
        conn.execute("DELETE FROM playbook_sample_stats WHERE company_id=?", (company_id,))
    for row in groups:
        sample_id = str(row["synthetic_sample_id"])
        sample_name = f"{row['profile']} · {sample_id[:12]}"
        conn.execute(
            "INSERT INTO playbook_sample_stats(company_id,sample_id,playbook_key,playbook_name,sample_name,scenario_count,alert_count,sample_version,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(company_id,sample_id,playbook_key) DO UPDATE SET playbook_name=excluded.playbook_name,sample_name=excluded.sample_name,scenario_count=excluded.scenario_count,alert_count=excluded.alert_count,updated_at=excluded.updated_at",
            (company_id, sample_id, row["playbook_key"], row["playbook_name"], sample_name, int(row["scenarios"] or 0), int(row["alerts"] or 0), "1.0", row["first_created"] or now, now),
        )


def get_playbook_sample_totals(company_id: str, viewer_user_id: str) -> dict[str, int]:
    """Return unique scenario and alert totals across a tenant's synthetic samples."""
    from modules.database import _require_soc_viewer, _records
    if not company_id:
        raise PermissionError("Select an organization before viewing sample totals.")
    _require_soc_viewer(viewer_user_id)
    rows = _records(
        "SELECT COUNT(DISTINCT synthetic_sample_id || ':' || synthetic_scenario_id) AS scenario_count, COUNT(*) AS alert_count "
        "FROM alerts WHERE company_id=? AND is_synthetic=1 AND COALESCE(synthetic_sample_id,'')<>''",
        (company_id,),
    )
    row = rows[0] if rows else {"scenario_count": 0, "alert_count": 0}
    return {"scenario_count": int(row.get("scenario_count") or 0), "alert_count": int(row.get("alert_count") or 0)}
