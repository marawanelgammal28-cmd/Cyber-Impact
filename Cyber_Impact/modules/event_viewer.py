"""Local Windows Event Viewer ingestion and bundled synthetic-data loading."""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import platform
import re
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from config import BASE_DIR
from modules.utils import parse_triage_alert_upload
from modules.synthetic_alerts import (
    generate_synthetic_alerts, iter_synthetic_alerts, stream_synthetic_alerts,
)

WINDOWS_EVENT_LOGS = ("System",)
SYNTHETIC_DATASET_PATH = BASE_DIR / "data" / "alerts.csv"


class _MemoryUpload:
    def __init__(self, name: str, content: bytes) -> None:
        self.name = name
        self._content = content

    def getvalue(self) -> bytes:
        return self._content


def is_windows_host() -> bool:
    """Return True when the Streamlit process is running on Windows."""
    return platform.system().lower() == "windows"


def load_synthetic_alerts(dataset_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load and validate the bundled synthetic CSV using the normal import parser."""
    path = Path(dataset_path) if dataset_path else SYNTHETIC_DATASET_PATH
    if not path.is_file():
        raise FileNotFoundError(f"The built-in synthetic dataset was not found: {path}")

    upload = _MemoryUpload(path.name, path.read_bytes())
    records, errors = parse_triage_alert_upload(upload)
    if errors:
        raise ValueError("The bundled synthetic dataset failed validation: " + "; ".join(errors[:5]))
    if not records:
        raise ValueError("The bundled synthetic dataset contains no alert records.")
    for record in records:
        record.setdefault("source", "Synthetic dataset")
        record["original_filename"] = path.name
    return records


def _severity_from_event(level: Any, event_id: Any) -> str:
    try:
        numeric_id = int(event_id)
    except (TypeError, ValueError):
        numeric_id = -1

    if numeric_id in {1102, 4719}:
        return "Critical"
    if numeric_id in {4625, 4720, 4728, 4732, 4740, 4672}:
        return "High"

    normalized = str(level or "").strip().lower()
    if normalized in {"critical", "error", "fatal"}:
        return "High"
    if normalized in {"warning", "audit failure"}:
        return "Medium"
    if normalized in {"information", "informational", "verbose", "success audit"}:
        return "Low"
    return "Medium"


def _normalize_event_timestamp(value: Any) -> str:
    from datetime import datetime, timezone

    raw = str(value or "").strip()
    if not raw:
        raise ValueError("Event timestamp is missing.")
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"Invalid Event Viewer timestamp: {raw}") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _extract_ip(message: str) -> str:
    for candidate in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w)", message or ""):
        try:
            address = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not address.is_loopback and not address.is_unspecified:
            return str(address)
    return ""


def normalize_windows_event_records(raw_events: Iterable[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    """Convert Get-WinEvent records to the application's alert import structure."""
    normalized: list[dict[str, Any]] = []
    warnings: list[str] = []

    for index, raw in enumerate(raw_events, start=1):
        if not isinstance(raw, dict):
            warnings.append(f"Event record {index} was ignored because it was not an object.")
            continue
        try:
            timestamp = _normalize_event_timestamp(raw.get("TimeCreated"))
        except ValueError as exc:
            warnings.append(f"Event record {index} was skipped: {exc}")
            continue

        log_name = str(raw.get("LogName") or "Unknown")
        event_id = raw.get("Id", "Unknown")
        provider = str(raw.get("ProviderName") or "Windows Event")
        hostname = str(raw.get("MachineName") or "")
        record_id = str(raw.get("RecordId") or index)
        message = str(raw.get("Message") or "No event message was provided.")
        level = str(raw.get("LevelDisplayName") or "")
        username = str(raw.get("UserId") or "")
        try:
            process_id = str(raw.get("ProcessId") or "")
        except Exception:
            process_id = ""

        stable_key = "|".join((hostname, log_name, record_id, provider))
        alert_id = "WEV-" + hashlib.sha256(stable_key.encode("utf-8", errors="replace")).hexdigest()[:20].upper()
        severity = _severity_from_event(level, event_id)
        raw_json = json.dumps(raw, ensure_ascii=False, default=str)
        event_type = f"{log_name} / Event ID {event_id}"
        title = f"Windows Event {event_id} - {provider}"
        description = message
        normalized.append(
            {
                "alert_id": alert_id,
                "timestamp": timestamp,
                "title": title,
                "source": f"Windows Event Viewer / {log_name}",
                "username": username,
                "host": hostname,
                "hostname": hostname,
                "source_ip": _extract_ip(message),
                "destination_ip": "",
                "event_type": event_type,
                "category": "Windows Event Viewer",
                "description": description,
                "severity": severity,
                "severity_hint": severity,
                "classification": "Needs Review",
                "status": "New",
                "original_data_json": raw_json,
                "original_filename": f"Windows Event Viewer - {log_name}",
                "process_id": process_id,
            }
        )

    return normalized, warnings


def fetch_windows_event_viewer_alerts(
    log_names: Iterable[str] = WINDOWS_EVENT_LOGS,
    hours: int = 24,
    max_events_per_log: int = 100,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Query local Windows Event Viewer through PowerShell Get-WinEvent.

    This function queries the computer hosting the Streamlit Python process. A
    cloud-hosted app cannot use it to read Event Viewer logs on a visitor's PC.
    """
    if not is_windows_host():
        raise RuntimeError(
            "Direct Windows Event Viewer access is available only when the application "
            "is running locally on Windows. A cloud-hosted app cannot read the logs "
            "from your personal computer."
        )

    selected_logs = list(dict.fromkeys(str(name) for name in log_names))
    invalid_logs = [name for name in selected_logs if name not in WINDOWS_EVENT_LOGS]
    if invalid_logs:
        raise ValueError("Unsupported Windows event log name(s): " + ", ".join(invalid_logs) + ". Only System is supported.")
    if not selected_logs:
        raise ValueError("Select at least one Windows event log.")
    if not 1 <= int(hours) <= 720:
        raise ValueError("The time window must be between 1 and 720 hours.")
    if not 1 <= int(max_events_per_log) <= 1000:
        raise ValueError("The maximum events per log must be between 1 and 1,000.")

    powershell = shutil.which("powershell.exe") or shutil.which("powershell") or shutil.which("pwsh") or "powershell.exe"
    logs_json = json.dumps(selected_logs)
    logs_b64 = base64.b64encode(logs_json.encode("utf-8")).decode("ascii")
    script = rf"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new()
$logsJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{logs_b64}'))
$logs = @($logsJson | ConvertFrom-Json)
$hours = {int(hours)}
$maxEvents = {int(max_events_per_log)}
$since = (Get-Date).AddHours(-$hours)
$items = @()
$errors = @()
foreach ($logName in $logs) {{
    try {{
        $found = @(Get-WinEvent -FilterHashtable @{{LogName=$logName; StartTime=$since}} -MaxEvents $maxEvents -ErrorAction Stop)
        foreach ($event in $found) {{
            $user = ''
            if ($event.UserId) {{ $user = [string]$event.UserId.Value }}
            $items += [pscustomobject]@{{
                TimeCreated = if ($event.TimeCreated) {{ $event.TimeCreated.ToUniversalTime().ToString('o') }} else {{ '' }}
                LogName = [string]$logName
                Id = [int]$event.Id
                ProviderName = [string]$event.ProviderName
                MachineName = [string]$event.MachineName
                RecordId = [string]$event.RecordId
                LevelDisplayName = [string]$event.LevelDisplayName
                UserId = $user
                ProcessId = [string]$event.ProcessId
                Message = [string]$event.Message
            }}
        }}
    }} catch {{
        $message = [string]$_.Exception.Message
        if ($message -notmatch 'No events were found|NoMatchingEventsFound') {{
            $errors += [pscustomobject]@{{ LogName = [string]$logName; Message = $message }}
        }}
    }}
}}
$result = [pscustomobject]@{{ events = @($items); errors = @($errors) }}
$result | ConvertTo-Json -Depth 5 -Compress
"""

    completed = subprocess.run(
        [powershell, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=90,
        check=False,
    )
    if completed.returncode != 0:
        detail = (completed.stderr or completed.stdout or "PowerShell returned a non-zero exit code.").strip()
        raise RuntimeError(f"Windows Event Viewer query failed: {detail[:1200]}")

    try:
        payload = json.loads((completed.stdout or "").strip() or "{}")
    except json.JSONDecodeError as exc:
        raise RuntimeError("PowerShell returned data that could not be parsed as JSON.") from exc

    raw_events = payload.get("events", []) if isinstance(payload, dict) else []
    raw_errors = payload.get("errors", []) if isinstance(payload, dict) else []
    if isinstance(raw_events, dict):
        raw_events = [raw_events]
    if isinstance(raw_errors, dict):
        raw_errors = [raw_errors]

    alerts, warnings = normalize_windows_event_records(raw_events)
    for error in raw_errors:
        if isinstance(error, dict):
            warnings.append(f"{error.get('LogName', 'Event log')}: {error.get('Message', 'Access failed.')}")
    return alerts, warnings
