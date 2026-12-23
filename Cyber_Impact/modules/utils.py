"""Input parsing, validation and formatting helpers."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from io import BytesIO
from typing import Any

import pandas as pd



TRIAGE_IMPORT_FIELDS = [
    "alert_id", "timestamp", "source", "username", "host",
    "source_ip", "event_type", "description", "severity_hint",
]
TRIAGE_REQUIRED_VALUES = {"alert_id", "timestamp"}


def _normalize_header(value: Any) -> str:
    return str(value).strip().lower().replace(" ", "_").replace("-", "_")


def _normalize_alert_timestamp(value: Any) -> str | None:
    if value is None or str(value).strip() == "":
        return None
    parsed = pd.to_datetime(value, utc=True, errors="coerce")
    if pd.isna(parsed):
        return None
    return parsed.to_pydatetime().replace(microsecond=0).isoformat()


def parse_triage_alert_upload(uploaded_file: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Strict parser for the SOC triage import schema.

    The nine canonical fields must be present. Only alert_id and timestamp must
    contain values; other blank fields are accepted and stored as empty strings.
    Original values are retained in ``original_data_json`` for traceability.
    """
    if uploaded_file is None:
        return [], ["No file was selected."]

    filename = str(getattr(uploaded_file, "name", "upload"))
    suffix = filename.lower().rsplit(".", 1)[-1] if "." in filename else ""
    try:
        raw = uploaded_file.getvalue()
    except Exception as exc:
        return [], [f"The uploaded file could not be read: {exc}"]
    if not raw:
        return [], ["The selected file is empty."]

    try:
        if suffix == "csv":
            frame = pd.read_csv(BytesIO(raw), dtype=str, keep_default_na=False, encoding="utf-8-sig")
            normalized_columns = [_normalize_header(column) for column in frame.columns]
            missing = [field for field in TRIAGE_IMPORT_FIELDS if field not in normalized_columns]
            if missing:
                return [], ["Missing required column(s): " + ", ".join(missing)]
            frame.columns = normalized_columns
            records = frame.to_dict(orient="records")
        elif suffix == "json":
            payload = json.loads(raw.decode("utf-8-sig"))
            if isinstance(payload, dict):
                wrapped = next((payload[key] for key in ("alerts", "data", "results") if key in payload), None)
                payload = wrapped if wrapped is not None else [payload]
            if not isinstance(payload, list):
                return [], ["JSON must contain an array of alert objects or a single alert object."]
            if not payload:
                return [], ["The JSON file contains no alert records."]
            if any(not isinstance(item, dict) for item in payload):
                return [], ["Every JSON alert record must be an object."]
            records = []
            for row_number, record in enumerate(payload, start=1):
                normalized = {_normalize_header(key): value for key, value in record.items()}
                missing = [field for field in TRIAGE_IMPORT_FIELDS if field not in normalized]
                if missing:
                    return [], [f"Record {row_number} is missing required field(s): " + ", ".join(missing)]
                records.append(normalized)
        else:
            return [], ["Unsupported file type. Upload a .csv or .json file."]
    except UnicodeDecodeError:
        return [], ["The file is not valid UTF-8 text. Save it as UTF-8 and try again."]
    except json.JSONDecodeError as exc:
        return [], [f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}"]
    except pd.errors.EmptyDataError:
        return [], ["The CSV file does not contain a header row."]
    except pd.errors.ParserError as exc:
        return [], [f"The CSV structure is invalid: {exc}"]
    except Exception as exc:
        return [], [f"Could not parse the uploaded file: {exc}"]

    if not records:
        return [], ["The file contains no alert records."]

    accepted: list[dict[str, Any]] = []
    errors: list[str] = []
    for row_number, original in enumerate(records, start=1):
        normalized = {_normalize_header(key): value for key, value in original.items()}
        missing = [field for field in TRIAGE_IMPORT_FIELDS if field not in normalized]
        if missing:
            errors.append(f"Row {row_number}: missing field(s): " + ", ".join(missing))
            continue

        alert_id = str(normalized.get("alert_id", "")).strip()
        timestamp_raw = normalized.get("timestamp")
        if not alert_id:
            errors.append(f"Row {row_number}: alert_id cannot be blank.")
            continue
        timestamp = _normalize_alert_timestamp(timestamp_raw)
        if timestamp is None:
            errors.append(f"Row {row_number}: timestamp is blank or invalid; use a valid date/time value.")
            continue

        severity_raw = str(normalized.get("severity_hint") or "").strip()
        if not severity_raw:
            severity = "Medium"
        else:
            severity_lookup = {value.lower(): value for value in ("Critical", "High", "Medium", "Low", "Normal")}
            severity = severity_lookup.get(severity_raw.lower())
            if severity is None:
                errors.append(
                    f"Row {row_number}: unsupported severity_hint '{severity_raw}'. "
                    "Use Critical, High, Medium, Low or Normal."
                )
                continue

        def clean(field: str) -> str:
            value = normalized.get(field, "")
            return "" if value is None else str(value).strip()

        source = clean("source")
        username = clean("username")
        host = clean("host")
        source_ip = clean("source_ip")
        destination_ip = clean("destination_ip")
        event_type = clean("event_type")
        description = clean("description")
        original_data = {str(key): value for key, value in original.items()}
        accepted.append({
            "alert_id": alert_id,
            "timestamp": timestamp,
            "source": source,
            "username": username,
            "host": host,
            "source_ip": source_ip,
            "event_type": event_type,
            "description": description,
            "severity_hint": severity_raw or "Medium",
            "severity": severity,
            "title": event_type or description[:100] or "Imported security alert",
            "hostname": host,
            "category": event_type or "General",
            "destination_ip": destination_ip,
            "classification": "Needs Review",
            "original_data_json": json.dumps(original_data, ensure_ascii=False, default=str),
            "original_filename": filename,
        })

    if not accepted and not errors:
        errors.append("The file contains no valid alert records.")
    return accepted, errors


def filter_alert_dataframe(
    alerts: pd.DataFrame,
    *,
    search: str = "",
    date_range: tuple[Any, Any] | list[Any] | None = None,
    timestamp_range: tuple[Any, Any] | list[Any] | None = None,
    severities: list[str] | None = None,
    hosts: list[str] | None = None,
    usernames: list[str] | None = None,
    classification: str = "All",
) -> pd.DataFrame:
    """Apply the alert queue filters without depending on Streamlit widgets.

    Keeping filtering logic separate from UI controls makes it testable and ensures
    the table and automated tests use the same behavior. The input DataFrame is
    never mutated.
    """
    if alerts is None or alerts.empty:
        return alerts.copy() if isinstance(alerts, pd.DataFrame) else pd.DataFrame()

    filtered = alerts.copy()
    if search.strip():
        searchable = filtered.fillna("").astype(str).agg(" ".join, axis=1).str.lower()
        filtered = filtered[searchable.str.contains(search.strip().lower(), regex=False)]
    if severities:
        filtered = filtered[filtered.get("severity", pd.Series(index=filtered.index, dtype=str)).isin(severities)]
    if hosts:
        filtered = filtered[filtered.get("host", pd.Series(index=filtered.index, dtype=str)).isin(hosts)]
    if usernames:
        filtered = filtered[filtered.get("username", pd.Series(index=filtered.index, dtype=str)).isin(usernames)]
    if classification != "All":
        filtered = filtered[filtered.get("classification", pd.Series(index=filtered.index, dtype=str)) == classification]
    if isinstance(timestamp_range, (tuple, list)) and len(timestamp_range) == 2:
        start_timestamp = pd.to_datetime(timestamp_range[0], utc=True, errors="coerce")
        end_timestamp = pd.to_datetime(timestamp_range[1], utc=True, errors="coerce")
        if pd.isna(start_timestamp) or pd.isna(end_timestamp) or start_timestamp > end_timestamp:
            return filtered.iloc[0:0].copy()
        row_timestamps = pd.to_datetime(filtered.get("timestamp"), format="mixed", utc=True, errors="coerce")
        filtered = filtered[(row_timestamps >= start_timestamp) & (row_timestamps <= end_timestamp)]
    elif isinstance(date_range, (tuple, list)) and len(date_range) == 2:
        # Backward-compatible date-only filter for other callers.
        row_dates = pd.to_datetime(filtered.get("timestamp"), format="mixed", utc=True, errors="coerce").dt.date
        filtered = filtered[(row_dates >= date_range[0]) & (row_dates <= date_range[1])]
    return filtered


FIELD_ALIASES = {
    "alert_id": ["alert_id", "id", "alertid", "event_id"],
    "timestamp": ["timestamp", "time", "event_time", "created_at", "date"],
    "title": ["title", "name", "alert_name", "rule_name", "event_name"],
    "description": ["description", "message", "details", "event_description"],
    "source_ip": ["source_ip", "src_ip", "src", "source", "source_address"],
    "destination_ip": ["destination_ip", "dst_ip", "dest_ip", "destination", "destination_address"],
    "hostname": ["hostname", "host", "device", "computer", "asset"],
    "category": ["category", "type", "event_category", "alert_type"],
    "severity": ["severity", "priority", "risk"],
    "classification": ["classification", "verdict", "disposition"],
    "notes": ["notes", "investigation_notes", "comment"],
}


def parse_alert_upload(uploaded_file: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Parse a CSV or JSON upload and normalize commonly used field names."""
    if uploaded_file is None:
        return [], ["No file was selected."]
    filename = str(getattr(uploaded_file, "name", "upload")).lower()
    raw = uploaded_file.getvalue()
    if not raw:
        return [], ["The selected file is empty."]
    try:
        if filename.endswith(".csv"):
            frame = pd.read_csv(BytesIO(raw))
            records = frame.where(pd.notna(frame), None).to_dict(orient="records")
        elif filename.endswith(".json"):
            payload = json.loads(raw.decode("utf-8-sig"))
            if isinstance(payload, dict):
                payload = payload.get("alerts", payload.get("data", payload.get("results", [payload])))
            if not isinstance(payload, list):
                raise ValueError("JSON must contain an array of alert objects or an 'alerts' array.")
            if any(not isinstance(row, dict) for row in payload):
                raise ValueError("Every item in the JSON array must be an object.")
            records = payload
        else:
            return [], ["Unsupported file type. Upload a .csv or .json file."]
    except (UnicodeDecodeError, json.JSONDecodeError, pd.errors.ParserError, ValueError) as exc:
        return [], [f"Could not read the file: {exc}"]
    except Exception as exc:  # defensive boundary for malformed uploads
        return [], [f"Unexpected file parsing error: {exc}"]

    normalized: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, record in enumerate(records, start=1):
        lowered = {str(key).strip().lower().replace(" ", "_"): value for key, value in record.items()}
        item: dict[str, Any] = {}
        for target, aliases in FIELD_ALIASES.items():
            for alias in aliases:
                if alias in lowered and lowered[alias] not in (None, ""):
                    item[target] = lowered[alias]
                    break
        if not item.get("title") and not item.get("description"):
            errors.append(f"Row {index} skipped: a title or description is required.")
            continue
        if not item.get("title"):
            item["title"] = str(item["description"])[:100]
        if item.get("timestamp") is not None:
            item["timestamp"] = str(item["timestamp"])
        normalized.append(item)
    if not normalized and not errors:
        errors.append("The file contains no alert records.")
    return normalized, errors


def money(value: Any, currency: str = "USD") -> str:
    try:
        amount = float(value or 0)
    except (TypeError, ValueError):
        amount = 0.0
    return f"{currency} {amount:,.2f}"


def display_timestamp(value: Any) -> str:
    if not value:
        return "—"
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except (ValueError, TypeError):
        return str(value)


def scenario_breakdown(values: dict[str, Any], downtime_hours: float) -> dict[str, float]:
    workforce = int(values.get("employees", 0)) * float(values.get("employee_hourly_cost", 0)) * downtime_hours
    service = float(values.get("service_cost_per_hour", 0)) * downtime_hours
    incident_response = float(values.get("incident_response_cost", 0))
    recovery = float(values.get("recovery_cost", 0))
    exposure = int(values.get("affected_records", 0)) * float(values.get("cost_per_record", 0))
    return {
        "workforce_cost": workforce,
        "service_cost": service,
        "incident_response_cost": incident_response,
        "recovery_cost": recovery,
        "data_exposure_cost": exposure,
        "total_impact": workforce + service + incident_response + recovery + exposure,
    }
