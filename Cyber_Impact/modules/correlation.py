"""Deterministic, tenant-scoped alert-to-incident correlation engine.

Implements the alert grouping blueprint's ordered layers:
1) same-rule/entity deduplication, 2) entity correlation, 3) MITRE attack-chain
correlation, 4) shared-IOC, network-graph, process-lineage and fuzzy correlation.
A standalone override always wins. Event time, not ingestion time, drives matching.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from modules.database import get_connection, utc_now


INACTIVITY_TIMEOUT_MINUTES = 240       # 4 hours without a matching alert
MAX_INCIDENT_DURATION_MINUTES = 1440   # 24 hours total duration

# Defaults stay inside the ranges specified in the architecture guide.
DEFAULT_RULES: tuple[tuple[str, str, int, int, float], ...] = (
    ("dedup_same_rule_entity", "Same rule + same entity", 10, 30, 0.0),
    ("same_host_user_multi_rule", "Same host / user multi-rule", 20, 120, 0.0),
    ("mitre_tactic_campaign", "MITRE tactic / campaign pivot", 30, 720, 0.0),
    ("shared_ioc_infrastructure", "Shared IOC / infrastructure", 40, 360, 0.0),
    ("network_graph_lateral_movement", "Network graph / lateral movement", 50, 180, 0.0),
    ("process_tree_lineage", "Process tree / lineage", 60, 30, 0.0),
    ("similarity_fuzzy", "Similarity / fuzzy clustering", 70, 60, 0.85),
)

RULE_LIMITS: dict[str, tuple[int, int]] = {
    "dedup_same_rule_entity": (5, 60),
    "same_host_user_multi_rule": (60, 240),
    "mitre_tactic_campaign": (120, 1440),
    "shared_ioc_infrastructure": (60, 720),
    "network_graph_lateral_movement": (60, 360),
    "process_tree_lineage": (10, 60),
    "similarity_fuzzy": (30, 120),
}

_EMPTY = {"", "-", "unknown", "none", "n/a", "na", "null", "0.0.0.0"}
_TACTIC_ORDER = (
    "reconnaissance", "resource development", "initial access", "execution",
    "persistence", "privilege escalation", "defense evasion", "credential access",
    "discovery", "lateral movement", "collection", "command and control",
    "exfiltration", "impact",
)
_SEVERITY_RANK = {"low": 1, "normal": 1, "medium": 2, "high": 3, "critical": 4}


def _ensure_correlation_schema() -> None:
    """Create correlation metadata and enforce the single-active-parent invariant."""
    conn = get_connection()
    try:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS correlation_rules (
            rule_id TEXT PRIMARY KEY,
            rule_name TEXT NOT NULL,
            priority INTEGER NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            window_minutes INTEGER NOT NULL,
            min_similarity REAL NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS case_correlation_state (
            case_id TEXT PRIMARY KEY REFERENCES cases(case_id) ON DELETE CASCADE,
            company_id TEXT NOT NULL,
            first_seen TEXT,
            last_seen TEXT,
            primary_alert_id TEXT,
            occurrence_count INTEGER NOT NULL DEFAULT 0,
            risk_score REAL NOT NULL DEFAULT 0,
            tactic_sequence_json TEXT NOT NULL DEFAULT '[]',
            unique_entities_json TEXT NOT NULL DEFAULT '{}',
            escalated INTEGER NOT NULL DEFAULT 0,
            standalone INTEGER NOT NULL DEFAULT 0,
            previous_case_id TEXT,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS alert_correlation_audit (
            audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
            company_id TEXT NOT NULL,
            alert_id TEXT NOT NULL,
            case_id TEXT NOT NULL REFERENCES cases(case_id) ON DELETE CASCADE,
            matched_rule_id TEXT NOT NULL,
            matched_keys_json TEXT NOT NULL DEFAULT '[]',
            match_timestamp TEXT NOT NULL,
            alert_role TEXT NOT NULL DEFAULT 'SECONDARY',
            UNIQUE(alert_id, case_id)
        );
        CREATE INDEX IF NOT EXISTS idx_correlation_state_company ON case_correlation_state(company_id,last_seen);
        CREATE INDEX IF NOT EXISTS idx_correlation_audit_case ON alert_correlation_audit(case_id,match_timestamp);
        CREATE INDEX IF NOT EXISTS idx_correlation_audit_alert ON alert_correlation_audit(alert_id);
        """)
        state_columns = {row[1] for row in conn.execute("PRAGMA table_info(case_correlation_state)").fetchall()}
        if "standalone" not in state_columns:
            conn.execute("ALTER TABLE case_correlation_state ADD COLUMN standalone INTEGER NOT NULL DEFAULT 0")
        if "previous_case_id" not in state_columns:
            conn.execute("ALTER TABLE case_correlation_state ADD COLUMN previous_case_id TEXT")
        # Older builds allowed one alert to be linked to multiple active cases.
        # Preserve the earliest active link and retire any conflicting later links.
        duplicates = conn.execute(
            "SELECT alert_id FROM case_alerts WHERE unlinked_at IS NULL GROUP BY alert_id HAVING COUNT(*)>1"
        ).fetchall()
        now = utc_now()
        for duplicate in duplicates:
            links = conn.execute(
                "SELECT case_id FROM case_alerts WHERE alert_id=? AND unlinked_at IS NULL ORDER BY linked_at,case_id",
                (duplicate["alert_id"],),
            ).fetchall()
            for link in links[1:]:
                conn.execute(
                    "UPDATE case_alerts SET unlinked_at=? WHERE case_id=? AND alert_id=?",
                    (now, link["case_id"], duplicate["alert_id"]),
                )
        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_case_alerts_one_active_parent "
            "ON case_alerts(alert_id) WHERE unlinked_at IS NULL"
        )
        for rule_id, name, priority, window, similarity in DEFAULT_RULES:
            conn.execute(
                "INSERT OR IGNORE INTO correlation_rules(rule_id,rule_name,priority,enabled,window_minutes,min_similarity,updated_at) "
                "VALUES(?,?,?,1,?,?,?)",
                (rule_id, name, priority, window, similarity, now),
            )
        conn.commit()
    finally:
        conn.close()


def get_correlation_rules() -> list[dict[str, Any]]:
    _ensure_correlation_schema()
    conn = get_connection()
    try:
        rows = [dict(row) for row in conn.execute(
            "SELECT rule_id,rule_name,priority,enabled,window_minutes,min_similarity "
            "FROM correlation_rules ORDER BY priority,rule_id"
        ).fetchall()]
        for row in rows:
            row["enabled"] = bool(row["enabled"])
        return rows
    finally:
        conn.close()


def save_correlation_rules(updates: list[dict[str, Any]]) -> None:
    """Validate and save rule priorities, enabled states, windows and similarity threshold."""
    _ensure_correlation_schema()
    allowed = {row[0] for row in DEFAULT_RULES}
    now = utc_now()
    normalized: list[tuple[int, int, float, str]] = []
    seen_priorities: set[int] = set()
    for item in updates:
        rule_id = str(item.get("rule_id") or "")
        if rule_id not in allowed:
            raise ValueError(f"Unsupported correlation rule: {rule_id or 'blank'}")
        min_window, max_window = RULE_LIMITS[rule_id]
        priority = int(item.get("priority", 0))
        window = int(item.get("window_minutes", 0))
        similarity = float(item.get("min_similarity", 0) or 0)
        if priority < 1 or priority > 999 or priority in seen_priorities:
            raise ValueError("Correlation rule priorities must be unique integers between 1 and 999.")
        if not min_window <= window <= max_window:
            raise ValueError(f"{rule_id} window must be between {min_window} and {max_window} minutes.")
        if rule_id == "similarity_fuzzy" and not 0.50 <= similarity <= 1.0:
            raise ValueError("Fuzzy similarity threshold must be between 0.50 and 1.00.")
        seen_priorities.add(priority)
        normalized.append((priority, window, similarity, rule_id))
    if len(normalized) != len(allowed):
        raise ValueError("All seven correlation rules must be included when saving rule settings.")
    conn = get_connection()
    try:
        for item in updates:
            rule_id = str(item["rule_id"])
            priority, window, similarity, _ = next(value for value in normalized if value[3] == rule_id)
            conn.execute(
                "UPDATE correlation_rules SET priority=?,enabled=?,window_minutes=?,min_similarity=?,updated_at=? WHERE rule_id=?",
                (priority, 1 if bool(item.get("enabled", True)) else 0, window, similarity, now, rule_id),
            )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_case_correlation_summary(case_id: str, company_id: str) -> dict[str, Any] | None:
    _ensure_correlation_schema()
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM case_correlation_state WHERE case_id=? AND company_id=?",
            (case_id, company_id),
        ).fetchone()
        if not row:
            return None
        result = dict(row)
        for field in ("tactic_sequence_json", "unique_entities_json"):
            try:
                result[field.replace("_json", "")] = json.loads(result.get(field) or "{}")
            except (TypeError, ValueError):
                result[field.replace("_json", "")] = {} if field.startswith("unique") else []
        return result
    finally:
        conn.close()


def get_case_correlation_audit(case_id: str, company_id: str) -> list[dict[str, Any]]:
    _ensure_correlation_schema()
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT a.alert_id,a.matched_rule_id,a.matched_keys_json,a.match_timestamp,a.alert_role "
            "FROM alert_correlation_audit a JOIN cases c ON c.case_id=a.case_id "
            "WHERE a.case_id=? AND a.company_id=? AND c.company_id=? "
            "ORDER BY a.match_timestamp,a.audit_id",
            (case_id, company_id, company_id),
        ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            try:
                item["matched_keys"] = ", ".join(json.loads(item.pop("matched_keys_json") or "[]"))
            except (TypeError, ValueError):
                item["matched_keys"] = str(item.pop("matched_keys_json", ""))
            result.append(item)
        return result
    finally:
        conn.close()


def _norm(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value or "").strip().casefold())
    return "" if text in _EMPTY else text


def _canonical_host(value: Any) -> str:
    text = _norm(value).rstrip(".")
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        # Canonical hostnames are short names, independent of domain suffix/casing.
        return text.split(".", 1)[0]


def _canonical_user(value: Any) -> str:
    text = _norm(value)
    if "\\" in text:
        text = text.rsplit("\\", 1)[-1]
    if "@" in text:
        text = text.split("@", 1)[0]
    return text


def _canonical_ip(value: Any) -> str:
    text = _norm(value)
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text


def _first(mapping: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        value = mapping.get(key)
        if isinstance(value, (str, int, float)) and _norm(value):
            return value
    return ""


def _as_dict(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            result = json.loads(value)
            return result if isinstance(result, dict) else {}
        except (TypeError, ValueError):
            return {}
    return {}


def _alert_context(row: dict[str, Any]) -> dict[str, Any]:
    """Build canonical entities from flat and nested ECS-like alert payloads."""
    merged = dict(row)
    payload = _as_dict(row.get("original_data_json"))
    for key, value in payload.items():
        normalized = re.sub(r"\s+", "_", str(key).strip().lower())
        if normalized not in merged or merged.get(normalized) in (None, ""):
            merged[normalized] = value

    host_obj = _as_dict(payload.get("host"))
    host_context = _as_dict(payload.get("host_context"))
    user_obj = _as_dict(payload.get("user"))
    process_obj = _as_dict(payload.get("process"))
    network_obj = _as_dict(payload.get("network"))
    source_obj = _as_dict(payload.get("source"))
    destination_obj = _as_dict(payload.get("destination"))
    file_obj = _as_dict(payload.get("file"))
    url_obj = _as_dict(payload.get("url"))
    threat_obj = _as_dict(payload.get("threat"))
    tactic_obj = _as_dict(threat_obj.get("tactic"))
    if isinstance(merged.get("host"), dict):
        host_obj = merged["host"]
    if isinstance(merged.get("user"), dict):
        user_obj = merged["user"]
    if isinstance(merged.get("process"), dict):
        process_obj = merged["process"]

    host = _first(host_obj, "name", "hostname", "id") or _first(merged, "host.name", "host_name", "host", "hostname", "computer", "computer_name", "device_name", "asset")
    user = _first(user_obj, "name", "username", "id") or _first(merged, "user.name", "username", "user_name", "user_id", "account")
    process_guid = _first(process_obj, "guid", "process_guid", "entity_id") or _first(merged, "process_guid", "process.guid")
    parent_obj = _as_dict(process_obj.get("parent"))
    parent_guid = (_first(process_obj, "parent_guid", "parent_process_guid")
                   or _first(parent_obj, "guid", "entity_id")
                   or _first(merged, "parent_process_guid", "parent_process.guid", "parent.guid"))

    rule_obj = _as_dict(payload.get("rule"))
    metadata = _as_dict(payload.get("metadata"))
    src_ip = (_first(merged, "src_ip", "source.ip", "source_ip", "source_address", "src")
              or _first(source_obj, "ip", "address"))
    dst_ip = (_first(merged, "dst_ip", "destination.ip", "destination_ip", "dest_ip", "destination_address")
              or _first(destination_obj, "ip", "address"))
    domain = (_first(merged, "domain", "dns_domain", "query_name", "destination_domain", "dst_domain")
              or _first(destination_obj, "domain", "registered_domain")
              or _first(network_obj, "domain"))
    file_hash = (_first(merged, "file_hash", "sha256", "md5", "hash")
                 or _first(file_obj, "hash", "sha256", "md5"))
    url = (_first(merged, "url", "request_url", "http_url")
           or _first(url_obj, "original", "full", "domain"))
    src_host = (_first(merged, "src_host", "source_host", "source_hostname")
                or _first(source_obj, "hostname", "name", "domain"))
    dst_host = (_first(merged, "dst_host", "destination_host", "destination_hostname")
                or _first(destination_obj, "hostname", "name", "domain"))
    session_id = (_first(merged, "session_id", "network_session_id", "connection_id")
                  or _first(network_obj, "session_id", "community_id"))
    tactic = (_first(merged, "mitre_tactic", "tactic", "attack_tactic")
              or _first(tactic_obj, "name", "id")
              or (threat_obj.get("tactic") if isinstance(threat_obj.get("tactic"), str) else ""))
    rule_id = _first(rule_obj, "id", "rule_id") or _first(merged, "rule_id", "detection_id")
    disable_value = rule_obj.get("disable_correlation", merged.get("disable_correlation", False))
    disable_flag = disable_value if isinstance(disable_value, bool) else _norm(disable_value) in {"true", "1", "yes", "enabled"}
    disable_correlation = disable_flag or "#dont_corr#" in str(merged.get("description") or "").lower()
    privilege = _first(user_obj, "privilege_tier", "role", "type") or _first(merged, "user_privilege_tier", "account_type", "privilege_tier")
    raw_privileged = user_obj.get("privileged", merged.get("privileged_account", False))
    privileged_flag = raw_privileged if isinstance(raw_privileged, bool) else _norm(raw_privileged) in {"true", "1", "yes", "enabled"}
    privileged = privileged_flag or any(
        marker in _norm(privilege) for marker in ("admin", "privileged", "tier 0", "domain controller")
    )

    normalized = {
        **merged,
        "alert_id": str(merged.get("alert_id") or ""),
        "timestamp": merged.get("event_timestamp") or merged.get("timestamp"),
        "host_key": _canonical_host(host),
        "user_key": _canonical_user(user),
        "src_ip_key": _canonical_ip(src_ip),
        "dst_ip_key": _canonical_ip(dst_ip),
        "domain_key": _norm(domain),
        "file_hash_key": _norm(file_hash),
        "url_key": _norm(url),
        "src_host_key": _canonical_host(src_host),
        "dst_host_key": _canonical_host(dst_host),
        "session_key": _norm(session_id),
        "process_guid_key": _norm(process_guid),
        "parent_process_guid_key": _norm(parent_guid),
        "mitre_tactic_key": _norm(tactic).replace("_", " "),
        "rule_id_key": _norm(rule_id),
        "disable_correlation_key": disable_correlation,
        "privileged_key": privileged,
        "command_line_key": _norm(_first(merged, "command_line", "cmdline", "process_command_line") or _first(process_obj, "command_line", "command_line_full")),
        "title_key": _norm(merged.get("title") or merged.get("event_type") or merged.get("rule_name") or merged.get("description")),
        "severity_key": _norm(merged.get("severity") or merged.get("severity_hint") or "medium"),
        "asset_criticality_key": _norm(_first(merged, "asset_criticality", "criticality", "asset_tier") or _first(host_context, "criticality", "tier")),
    }
    normalized["_event_time"] = _timestamp(normalized.get("timestamp"))
    normalized["_payload"] = payload
    normalized["_metadata"] = metadata
    return normalized


def _timestamp(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def _time_text(value: datetime | None) -> str | None:
    return value.astimezone(timezone.utc).replace(microsecond=0).isoformat() if value else None


def _entity_keys(alert: dict[str, Any], include_source_ip: bool = True) -> dict[str, str]:
    keys: dict[str, str] = {}
    if alert.get("host_key"):
        keys["host.name"] = alert["host_key"]
    if alert.get("user_key"):
        keys["user.name"] = alert["user_key"]
    if include_source_ip and alert.get("src_ip_key"):
        keys["source.ip"] = alert["src_ip_key"]
    return keys


def _tactic_rank(value: str) -> int:
    try:
        return _TACTIC_ORDER.index(_norm(value).replace("_", " "))
    except ValueError:
        return -1


def _jaccard(left: str, right: str) -> float:
    token_pattern = re.compile(r"[a-z0-9_./:-]{2,}")
    a = set(token_pattern.findall(left.lower()))
    b = set(token_pattern.findall(right.lower()))
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _match_rule(alert: dict[str, Any], prior_alerts: list[dict[str, Any]], rule: dict[str, Any]) -> list[str]:
    """Return matched canonical key explanations, or an empty list when unmatched."""
    if not prior_alerts:
        return []
    incoming_time = alert.get("_event_time")
    rule_id = rule["rule_id"]
    window_seconds = int(rule["window_minutes"]) * 60
    for prior in reversed(prior_alerts):
        prior_time = prior.get("_event_time")
        if incoming_time and prior_time and abs((incoming_time - prior_time).total_seconds()) > window_seconds:
            continue
        if rule_id == "dedup_same_rule_entity":
            if not alert.get("rule_id_key") or alert.get("rule_id_key") != prior.get("rule_id_key"):
                continue
            left = _entity_keys(alert)
            right = _entity_keys(prior)
            shared = [(key, value) for key, value in left.items() if value and right.get(key) == value]
            if shared:
                return [f"{key}={value}" for key, value in shared]
        elif rule_id == "same_host_user_multi_rule":
            left = _entity_keys(alert, include_source_ip=False)
            right = _entity_keys(prior, include_source_ip=False)
            shared = [(key, value) for key, value in left.items() if value and right.get(key) == value]
            if shared:
                return [f"{key}={value}" for key, value in shared]
            # Source IP is a fallback only when a host/user pivot is not available on both alerts.
            if not left and not right and alert.get("src_ip_key") and alert.get("src_ip_key") == prior.get("src_ip_key"):
                return [f"source.ip={alert['src_ip_key']}"]
        elif rule_id == "mitre_tactic_campaign":
            same_entity = any(
                alert.get(key) and alert.get(key) == prior.get(key)
                for key in ("host_key", "user_key")
            )
            current_rank = _tactic_rank(alert.get("mitre_tactic_key", ""))
            prior_rank = _tactic_rank(prior.get("mitre_tactic_key", ""))
            if same_entity and current_rank >= 0 and prior_rank >= 0 and current_rank > prior_rank:
                keys = []
                if alert.get("host_key") and alert["host_key"] == prior.get("host_key"):
                    keys.append(f"host.name={alert['host_key']}")
                if alert.get("user_key") and alert["user_key"] == prior.get("user_key"):
                    keys.append(f"user.name={alert['user_key']}")
                keys.append(f"mitre.tactic={prior.get('mitre_tactic_key')} -> {alert.get('mitre_tactic_key')}")
                return keys
        elif rule_id == "shared_ioc_infrastructure":
            ioc_fields = (("dst_ip_key", "destination.ip"), ("domain_key", "domain"),
                          ("file_hash_key", "file.hash"), ("url_key", "url"))
            shared = [f"{label}={alert[field]}" for field, label in ioc_fields
                      if alert.get(field) and alert.get(field) == prior.get(field)]
            if shared:
                return shared
        elif rule_id == "network_graph_lateral_movement":
            if alert.get("dst_host_key") and alert.get("dst_host_key") == prior.get("src_host_key"):
                return [f"network.edge={prior.get('src_host_key')} -> {alert.get('dst_host_key')}"]
            if alert.get("src_host_key") and alert.get("src_host_key") == prior.get("dst_host_key"):
                return [f"network.edge={alert.get('src_host_key')} -> {prior.get('dst_host_key')}"]
            if alert.get("session_key") and alert.get("session_key") == prior.get("session_key"):
                return [f"network.session={alert['session_key']}"]
        elif rule_id == "process_tree_lineage":
            current_guid = alert.get("process_guid_key")
            current_parent = alert.get("parent_process_guid_key")
            prior_guid = prior.get("process_guid_key")
            prior_parent = prior.get("parent_process_guid_key")
            if current_guid and prior_parent and current_guid == prior_parent:
                return [f"process.guid={current_guid}", f"parent_process.guid={prior_parent}"]
            if current_parent and prior_guid and current_parent == prior_guid:
                return [f"process.guid={prior_guid}", f"parent_process.guid={current_parent}"]
            if current_guid and prior_guid and current_guid == prior_guid:
                return [f"process.guid={current_guid}"]
        elif rule_id == "similarity_fuzzy":
            # Command-line similarity can bridge host variants when the script itself
            # is distinctive. Title-only similarity additionally requires an entity pivot
            # to avoid merging independent hosts that trigger the same generic rule title.
            left_cmd, right_cmd = alert.get("command_line_key", ""), prior.get("command_line_key", "")
            if left_cmd and right_cmd:
                score = _jaccard(left_cmd, right_cmd)
                if score >= float(rule.get("min_similarity", 0.85)):
                    return [f"command_line_similarity={score:.2f}"]
            same_entity = any(alert.get(key) and alert.get(key) == prior.get(key) for key in ("host_key", "user_key"))
            if same_entity:
                score = _jaccard(alert.get("title_key", ""), prior.get("title_key", ""))
                if score >= float(rule.get("min_similarity", 0.85)):
                    return [f"title_similarity={score:.2f}"]
    return []


def _case_id(conn, year: int) -> str:
    prefix = f"INC-{year}-"
    rows = conn.execute("SELECT case_id FROM cases WHERE case_id LIKE ?", (f"{prefix}%",)).fetchall()
    sequence = max(
        (int(str(row[0])[len(prefix):]) for row in rows if str(row[0])[len(prefix):].isdigit()),
        default=0,
    ) + 1
    while conn.execute("SELECT 1 FROM cases WHERE case_id=?", (f"{prefix}{sequence:04d}",)).fetchone():
        sequence += 1
    return f"{prefix}{sequence:04d}"


def _priority_for(alerts: list[dict[str, Any]]) -> str:
    if not alerts:
        return "Medium"
    strongest = max(alerts, key=lambda item: _SEVERITY_RANK.get(item.get("severity_key", "medium"), 2))
    value = strongest.get("severity_key", "medium")
    return value.title() if value != "normal" else "Normal"


def _risk_score(alerts: list[dict[str, Any]]) -> float:
    if not alerts:
        return 0.0
    max_severity = max((_SEVERITY_RANK.get(item.get("severity_key", "medium"), 2) for item in alerts), default=2)
    severity_base = {1: 15.0, 2: 35.0, 3: 62.0, 4: 82.0}[max_severity]
    volume_component = min(8.0, 3.0 * math.log1p(len(alerts)))
    tactics = {item.get("mitre_tactic_key") for item in alerts if item.get("mitre_tactic_key")}
    tactic_component = min(12.0, 2.5 * len(tactics))
    critical_asset = any(item.get("asset_criticality_key") in {"critical", "tier 0", "tier 1"} for item in alerts)
    high_asset = any(item.get("asset_criticality_key") in {"high", "tier 2"} for item in alerts)
    privilege_component = 7.0 if any(item.get("privileged_key") for item in alerts) else 0.0
    asset_component = 10.0 if critical_asset else (5.0 if high_asset else 0.0)
    return round(min(100.0, severity_base + volume_component + tactic_component + privilege_component + asset_component), 1)


def _state_from_case(conn, case_row: Any, company_id: str) -> dict[str, Any]:
    links = conn.execute(
        "SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id=a.alert_id "
        "WHERE ca.case_id=? AND ca.unlinked_at IS NULL ORDER BY a.timestamp,a.alert_id",
        (case_row["case_id"],),
    ).fetchall()
    alerts = [_alert_context(dict(row)) for row in links]
    times = [item.get("_event_time") for item in alerts if item.get("_event_time")]
    saved = conn.execute("SELECT * FROM case_correlation_state WHERE case_id=?", (case_row["case_id"],)).fetchone()
    first_seen = _timestamp(saved["first_seen"]) if saved and saved["first_seen"] else (min(times) if times else _timestamp(case_row["created_at"]))
    last_seen = _timestamp(saved["last_seen"]) if saved and saved["last_seen"] else (max(times) if times else _timestamp(case_row["updated_at"]))
    primary_alert_id = saved["primary_alert_id"] if saved and saved["primary_alert_id"] else (alerts[0].get("alert_id") if alerts else None)
    return {
        "case_id": case_row["case_id"],
        "company_id": company_id,
        "status": case_row["status"],
        "closed_at": case_row["closed_at"],
        "alerts": alerts,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "primary_alert_id": primary_alert_id,
        "occurrence_count": int(saved["occurrence_count"] or 0) if saved else 0,
        "escalated": bool(saved["escalated"]) if saved else False,
        "standalone": bool(saved["standalone"]) if saved and "standalone" in saved.keys() else False,
        "previous_case_id": saved["previous_case_id"] if saved and "previous_case_id" in saved.keys() else None,
    }


def _persist_state(conn, state: dict[str, Any]) -> None:
    alerts = state["alerts"]
    tactics = sorted({item.get("mitre_tactic_key") for item in alerts if item.get("mitre_tactic_key")}, key=lambda value: _tactic_rank(value))
    entities = {
        "hosts": sorted({item.get("host_key") for item in alerts if item.get("host_key")}),
        "users": sorted({item.get("user_key") for item in alerts if item.get("user_key")}),
        "source_ips": sorted({item.get("src_ip_key") for item in alerts if item.get("src_ip_key")}),
    }
    conn.execute(
        "INSERT INTO case_correlation_state(case_id,company_id,first_seen,last_seen,primary_alert_id,occurrence_count,risk_score,tactic_sequence_json,unique_entities_json,escalated,standalone,previous_case_id,updated_at) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET "
        "company_id=excluded.company_id,first_seen=excluded.first_seen,last_seen=excluded.last_seen,"
        "primary_alert_id=excluded.primary_alert_id,occurrence_count=excluded.occurrence_count,"
        "risk_score=excluded.risk_score,tactic_sequence_json=excluded.tactic_sequence_json,"
        "unique_entities_json=excluded.unique_entities_json,escalated=excluded.escalated,standalone=excluded.standalone,previous_case_id=excluded.previous_case_id,updated_at=excluded.updated_at",
        (state["case_id"], state["company_id"], _time_text(state.get("first_seen")), _time_text(state.get("last_seen")),
         state.get("primary_alert_id"), int(state.get("occurrence_count", 0)), _risk_score(alerts),
         json.dumps(tactics), json.dumps(entities), 1 if state.get("escalated") else 0,
         1 if state.get("standalone") else 0, state.get("previous_case_id"), utc_now()),
    )


def _explain_new_case(alert: dict[str, Any]) -> list[str]:
    keys = _entity_keys(alert)
    return [f"{key}={value}" for key, value in keys.items()]


def _insert_case(conn, alert: dict[str, Any], company_id: str, actor: str, previous_case_id: str | None = None, prior_match_rule: str | None = None) -> dict[str, Any]:
    now = utc_now()
    event_name = str(alert.get("event_type") or alert.get("title") or "Security activity").strip()
    host = alert.get("host_key") or alert.get("dst_ip_key") or "unknown target"
    title = f"{event_name[:65]} on {host}"[:120]
    history_text = f" Historical context: related closed incident {previous_case_id} (matched by {prior_match_rule or 'correlation rules'})." if previous_case_id else ""
    description = (
        f"Automatically created from alert {alert.get('source_alert_id') or alert.get('alert_id')}. "
        f"Event time: {_time_text(alert.get('_event_time')) or 'unknown'}. "
        f"Canonical entity: {host}. Correlation will evaluate subsequent alerts using ordered rules." + history_text
    )
    case_id = _case_id(conn, datetime.now(timezone.utc).year)
    priority = _priority_for([alert])
    conn.execute(
        "INSERT INTO cases(case_id,title,description,owner,priority,status,created_at,updated_at,company_id) "
        "VALUES(?,?,?,?,?,?,?,?,?)",
        (case_id, title, description, "SOC Analyst", priority, "Open", now, now, company_id),
    )
    state = {
        "case_id": case_id, "company_id": company_id, "status": "Open", "alerts": [],
        "first_seen": alert.get("_event_time"), "last_seen": alert.get("_event_time"),
        "primary_alert_id": alert.get("alert_id"), "occurrence_count": 0, "escalated": False, "standalone": False,
        "previous_case_id": previous_case_id,
    }
    conn.execute(
        "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
        (case_id, "Case automatically created", description, actor, now),
    )
    if previous_case_id:
        conn.execute(
            "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
            (case_id, "Prior incident linked", f"New incident created instead of reopening closed case {previous_case_id}. Historical correlation rule: {prior_match_rule or 'related entity/indicator'}.", actor, now),
        )
    return state


def _assign_to_case(
    conn,
    state: dict[str, Any],
    alert: dict[str, Any],
    rule_id: str,
    matched_keys: list[str],
    actor: str,
) -> str:
    """Attach one alert, write the explainability record and refresh incident state."""
    existing = conn.execute(
        "SELECT case_id FROM case_alerts WHERE alert_id=? AND unlinked_at IS NULL",
        (alert["alert_id"],),
    ).fetchone()
    if existing:
        return "already_linked"
    role = "PRIMARY" if not state["alerts"] else "SECONDARY"
    now = utc_now()
    conn.execute(
        "INSERT INTO case_alerts(case_id,alert_id,linked_at,unlinked_at) VALUES(?,?,?,NULL)",
        (state["case_id"], alert["alert_id"], now),
    )
    conn.execute(
        "INSERT INTO alert_correlation_audit(company_id,alert_id,case_id,matched_rule_id,matched_keys_json,match_timestamp,alert_role) "
        "VALUES(?,?,?,?,?,?,?)",
        (state["company_id"], alert["alert_id"], state["case_id"], rule_id,
         json.dumps(matched_keys, ensure_ascii=False), now, role),
    )
    explanation = ", ".join(matched_keys) if matched_keys else "no reusable pivot; new incident anchor"
    conn.execute(
        "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
        (state["case_id"], "Alert auto-correlated", f"{alert.get('source_alert_id') or alert['alert_id']} attached as {role}. Rule: {rule_id}. Matched keys: {explanation}.", actor, now),
    )

    state["alerts"].append(alert)
    event_time = alert.get("_event_time")
    if event_time:
        available_times = [value for value in (state.get("first_seen"), event_time) if value is not None]
        state["first_seen"] = min(available_times) if available_times else None
        available_times = [value for value in (state.get("last_seen"), event_time) if value is not None]
        state["last_seen"] = max(available_times) if available_times else None
    if rule_id == "dedup_same_rule_entity":
        state["occurrence_count"] = int(state.get("occurrence_count", 0)) + 1

    # Root/primary alert is highest severity; ties retain earliest event time.
    current_primary = next((item for item in state["alerts"] if item.get("alert_id") == state.get("primary_alert_id")), None)
    best = max(state["alerts"], key=lambda item: (
        _SEVERITY_RANK.get(item.get("severity_key", "medium"), 2),
        -((item.get("_event_time") or datetime.max.replace(tzinfo=timezone.utc)).timestamp()),
    ))
    if current_primary is None or best.get("alert_id") != current_primary.get("alert_id"):
        state["primary_alert_id"] = best.get("alert_id")
        conn.execute(
            "UPDATE alert_correlation_audit SET alert_role='SECONDARY' WHERE case_id=?",
            (state["case_id"],),
        )
        conn.execute(
            "UPDATE alert_correlation_audit SET alert_role='PRIMARY' WHERE case_id=? AND alert_id=?",
            (state["case_id"], state["primary_alert_id"]),
        )
        conn.execute(
            "UPDATE case_alerts SET unlinked_at=NULL WHERE case_id=? AND alert_id=?",
            (state["case_id"], state["primary_alert_id"]),
        )

    tactics = {item.get("mitre_tactic_key") for item in state["alerts"] if item.get("mitre_tactic_key")}
    risk = _risk_score(state["alerts"])
    new_priority = _priority_for(state["alerts"])
    current_priority_rank = {"low": 1, "normal": 1, "medium": 2, "high": 3, "critical": 4}
    conn.execute(
        "UPDATE cases SET updated_at=?,priority=? WHERE case_id=?",
        (now, max((new_priority, "Medium"), key=lambda v: current_priority_rank.get(v.lower(), 2)), state["case_id"]),
    )
    primary_tactic = best.get("mitre_tactic_key") or best.get("category") or best.get("event_type") or "Security activity"
    primary_host = best.get("host_key") or best.get("dst_ip_key") or "unknown target"
    synthesized_title = f"{str(primary_tactic).title()[:48]} on {primary_host} ({len(state['alerts'])} alerts)"[:120]
    conn.execute("UPDATE cases SET title=? WHERE case_id=?", (synthesized_title, state["case_id"]))
    # Escalate only on combined strong signals; never auto-close without an approved allowlist.
    high_confidence = any(item.get("severity_key") == "critical" or str(item.get("classification", "")).lower() == "true positive" for item in state["alerts"])
    privileged_or_critical = any(item.get("privileged_key") or item.get("asset_criticality_key") == "critical" for item in state["alerts"])
    if not state.get("escalated") and risk >= 85 and len(tactics) >= 3 and high_confidence and privileged_or_critical:
        conn.execute("UPDATE cases SET status='In Progress',priority='Critical',updated_at=? WHERE case_id=?", (now, state["case_id"]))
        conn.execute(
            "INSERT INTO case_timeline(case_id,event_type,description,actor,created_at) VALUES(?,?,?,?,?)",
            (state["case_id"], "Escalation gate triggered", f"Composite risk {risk:.1f}/100 with {len(tactics)} MITRE tactics and a privileged or critical asset. Analyst review required.", actor, now),
        )
        state["escalated"] = True
        state["status"] = "In Progress"

    _persist_state(conn, state)
    return role


def _find_matching_case(alert: dict[str, Any], active_cases: list[dict[str, Any]], rules: list[dict[str, Any]]) -> tuple[dict[str, Any] | None, str | None, list[str]]:
    event_time = alert.get("_event_time")
    if not event_time:
        return None, None, []
    for rule in rules:  # strict precedence: lowest numeric priority first
        if not bool(rule.get("enabled")):
            continue
        candidates: list[tuple[datetime, str, dict[str, Any], list[str]]] = []
        for state in active_cases:
            if state.get("standalone"):
                continue
            if str(state.get("status", "")).strip().lower() not in {"open", "in progress", "investigating", "escalated"}:
                continue
            first_seen, last_seen = state.get("first_seen"), state.get("last_seen")
            if not first_seen or not last_seen:
                continue
            gap_minutes = abs((event_time - last_seen).total_seconds()) / 60.0
            full_span_minutes = (max(event_time, last_seen) - min(event_time, first_seen)).total_seconds() / 60.0
            if gap_minutes > INACTIVITY_TIMEOUT_MINUTES or full_span_minutes > MAX_INCIDENT_DURATION_MINUTES:
                continue
            if gap_minutes > int(rule["window_minutes"]):
                continue
            matched = _match_rule(alert, state["alerts"], rule)
            if matched:
                candidates.append((last_seen, str(state["case_id"]), state, matched))
        if candidates:
            # Prefer the most recently active matching incident; tie-break by case ID.
            candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
            _, _, state, matched = candidates[0]
            return state, str(rule["rule_id"]), matched
    return None, None, []


def _find_prior_closed_case(alert: dict[str, Any], closed_cases: list[dict[str, Any]], rules: list[dict[str, Any]]) -> tuple[str | None, str | None]:
    """Find related closed context without ever reopening or reusing its case ID."""
    event_time = alert.get("_event_time")
    if not event_time:
        return None, None
    for rule in rules:
        if not bool(rule.get("enabled")):
            continue
        for state in closed_cases:
            closed_at = _timestamp(state.get("closed_at"))
            last_seen = state.get("last_seen")
            if not closed_at or not last_seen or event_time <= closed_at:
                continue
            gap_minutes = (event_time - last_seen).total_seconds() / 60.0
            if gap_minutes < 0 or gap_minutes > int(rule["window_minutes"]):
                continue
            first_seen = state.get("first_seen") or event_time
            if event_time - first_seen > timedelta(minutes=MAX_INCIDENT_DURATION_MINUTES):
                continue
            if _match_rule(alert, state["alerts"], rule):
                return str(state["case_id"]), str(rule["rule_id"])
    return None, None


def auto_correlate_alerts(
    window_minutes: int = 30,
    company_id: str | None = None,
    actor_user_id: str | None = None,
) -> dict[str, Any]:
    """Correlate unassigned alerts into tenant-scoped incidents using ordered rules.

    ``window_minutes`` is accepted for backwards compatibility with older UI calls;
    per-rule windows are now read from the persisted correlation_rules table.
    """
    del window_minutes
    if not company_id:
        raise ValueError("Select a target organization before running alert correlation.")
    if not actor_user_id:
        raise PermissionError("An authenticated SOC Analyst identity is required to run correlation.")
    _ensure_correlation_schema()
    conn = get_connection()
    actor = "Correlation Engine"
    try:
        actor_row = conn.execute(
            "SELECT role FROM app_users WHERE user_id=? AND is_active=1", (actor_user_id,)
        ).fetchone()
        if not actor_row or actor_row["role"] != "SOC Analyst":
            raise PermissionError("Only an authenticated SOC Analyst may run alert correlation.")
        if not conn.execute("SELECT 1 FROM companies WHERE company_id=? AND is_active=1", (company_id,)).fetchone():
            raise ValueError("The selected organization is not active.")

        active_rows = conn.execute(
            "SELECT * FROM cases WHERE company_id=? AND lower(status) IN ('open','in progress','investigating','escalated')",
            (company_id,),
        ).fetchall()
        active_cases = [_state_from_case(conn, row, company_id) for row in active_rows]
        closed_rows = conn.execute(
            "SELECT * FROM cases WHERE company_id=? AND lower(status)='closed' AND closed_at IS NOT NULL ORDER BY closed_at DESC LIMIT 100",
            (company_id,),
        ).fetchall()
        closed_cases = [_state_from_case(conn, row, company_id) for row in closed_rows]

        # rowid preserves ingestion sequence; the engine then explicitly sorts on event time.
        raw_candidates = conn.execute(
            "SELECT a.* FROM alerts a WHERE a.company_id=? "
            "AND lower(a.classification)<>'false positive' "
            "AND NOT EXISTS (SELECT 1 FROM case_alerts ca WHERE ca.alert_id=a.alert_id AND ca.unlinked_at IS NULL) "
            "ORDER BY a.rowid ASC",
            (company_id,),
        ).fetchall()
        candidates = [_alert_context(dict(row)) for row in raw_candidates]
        candidates.sort(key=lambda item: (item.get("_event_time") or datetime.max.replace(tzinfo=timezone.utc), str(item.get("alert_id", ""))))
        if not candidates:
            conn.commit()
            return {
                "linked_to_open_cases": 0, "new_cases": 0, "alerts_grouped": 0,
                "single_alert_cases": 0, "standalone_cases": 0, "rule_matches": {},
                "benchmark": get_correlation_benchmark(company_id),
            }

        rules = [dict(row) for row in conn.execute(
            "SELECT rule_id,rule_name,priority,enabled,window_minutes,min_similarity FROM correlation_rules ORDER BY priority,rule_id"
        ).fetchall()]
        created_case_ids: set[str] = set()
        linked_to_open = new_cases = grouped_alerts = standalone_cases = 0
        rule_matches: dict[str, int] = defaultdict(int)

        for alert in candidates:
            # The explicit standalone marker bypasses every merge rule.
            matched_state: dict[str, Any] | None = None
            matched_rule = "standalone_override" if alert.get("disable_correlation_key") else None
            matched_keys: list[str] = ["rule.disable_correlation=true"] if matched_rule else []
            if not matched_rule:
                matched_state, matched_rule, matched_keys = _find_matching_case(alert, active_cases, rules)

            if matched_state is None:
                prior_case_id = None
                prior_match_rule = None
                if matched_rule != "standalone_override":
                    prior_case_id, prior_match_rule = _find_prior_closed_case(alert, closed_cases, rules)
                matched_state = _insert_case(conn, alert, company_id, actor, prior_case_id, prior_match_rule)
                active_cases.append(matched_state)
                created_case_ids.add(matched_state["case_id"])
                new_cases += 1
                if matched_rule is None:
                    matched_rule = "new_incident_anchor"
                    matched_keys = _explain_new_case(alert)
                if prior_case_id:
                    # The alert still starts a fresh case; preserve the actual historical
                    # matcher in the audit so analysts can explain why the prior case is linked.
                    matched_rule = prior_match_rule or "historical_closed_case_match"
                    matched_keys = list(matched_keys) + [f"historical_case_id={prior_case_id}", f"historical_rule={prior_match_rule}"]
                elif matched_rule == "standalone_override":
                    standalone_cases += 1
                    matched_state["standalone"] = True
            else:
                # Distinguish alerts attached to a case that existed before this call
                # from later alerts that join a case created earlier in this same batch.
                if matched_state["case_id"] not in created_case_ids:
                    linked_to_open += 1

            role = _assign_to_case(conn, matched_state, alert, matched_rule or "new_incident_anchor", matched_keys, actor)
            if role == "already_linked":
                continue
            grouped_alerts += 1
            rule_matches[matched_rule or "new_incident_anchor"] += 1

        single_alert_cases = sum(1 for state in active_cases if state["case_id"] in created_case_ids and len(state["alerts"]) == 1)
        conn.commit()
        # A correlation batch can create new cases or attach alerts to existing
        # incidents. Recalculate tenant-scoped assessments immediately after the
        # correlation transaction has committed; the engine's input hashes make
        # this safe and idempotent.
        try:
            from modules.automated_assessment import process_automated_assessments
            process_automated_assessments(company_id=company_id)
        except Exception:
            # The application-startup backfill retries any stale or failed case.
            pass
        benchmark = get_correlation_benchmark(company_id)
        return {
            "linked_to_open_cases": linked_to_open,
            "new_cases": new_cases,
            "alerts_grouped": grouped_alerts,
            "single_alert_cases": single_alert_cases,
            "standalone_cases": standalone_cases,
            "rule_matches": dict(rule_matches),
            "benchmark": benchmark,
        }
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def get_correlation_benchmark(company_id: str | None) -> dict[str, Any]:
    """Score synthetic groupings using hidden labels after correlation has completed.

    The correlation engine never reads ``metadata.expected_incident_id`` during
    matching. This function is the separate evaluation/reporting stage.
    """
    empty = {"campaigns": 0, "benchmark_alerts": 0, "benchmark_cases": 0,
             "fragmentation_rate": None, "collision_rate": None, "noise_reduction_ratio": None}
    if not company_id:
        return empty
    _ensure_correlation_schema()
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT a.alert_id,a.original_data_json,ca.case_id FROM alerts a "
            "JOIN case_alerts ca ON ca.alert_id=a.alert_id AND ca.unlinked_at IS NULL "
            "JOIN cases c ON c.case_id=ca.case_id "
            "WHERE a.company_id=? AND c.company_id=?",
            (company_id, company_id),
        ).fetchall()
        scenario_cases: dict[str, set[str]] = defaultdict(set)
        case_scenarios: dict[str, set[str]] = defaultdict(set)
        case_ids: set[str] = set()
        benchmark_alerts = 0
        for row in rows:
            payload = _as_dict(row["original_data_json"])
            metadata = _as_dict(payload.get("metadata"))
            expected = str(metadata.get("expected_incident_id") or "").strip()
            if not expected:
                continue
            benchmark_alerts += 1
            case_id = str(row["case_id"])
            case_ids.add(case_id)
            if expected.upper() == "NOISE":
                continue
            scenario_cases[expected].add(case_id)
            case_scenarios[case_id].add(expected)
        campaigns = len(scenario_cases)
        fragmented = sum(1 for cases in scenario_cases.values() if len(cases) > 1)
        benchmark_case_ids = {case_id for case_id in case_ids}
        collisions = sum(1 for scenarios in case_scenarios.values() if len(scenarios) > 1)
        # Noise reduction is the percentage of labeled alerts represented by fewer
        # resulting cases; this includes benign NOISE labels in the denominator.
        reduction = ((benchmark_alerts - len(benchmark_case_ids)) / benchmark_alerts) if benchmark_alerts else None
        return {
            "campaigns": campaigns,
            "benchmark_alerts": benchmark_alerts,
            "benchmark_cases": len(benchmark_case_ids),
            "fragmentation_rate": fragmented / campaigns if campaigns else None,
            "collision_rate": collisions / len(benchmark_case_ids) if benchmark_case_ids else None,
            "noise_reduction_ratio": max(0.0, min(1.0, reduction)) if reduction is not None else None,
        }
    finally:
        conn.close()
