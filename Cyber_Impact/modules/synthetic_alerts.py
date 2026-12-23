"""Scenario-driven synthetic SOC telemetry with realistic event-time behavior.

The generator intentionally uses TEST-NET IP ranges and private-use ASN values so
sample telemetry cannot be mistaken for real threat intelligence or live assets.
"""
from __future__ import annotations

import hashlib
import json
import random
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator, Literal, TypedDict

SyntheticProfile = Literal[
    "normal-operations", "brute-force-spike", "ransomware-intrusion", "mixed-shift"
]


class EventSpec(TypedDict, total=False):
    """Typed definition of one synthetic detection or telemetry template."""

    rule_id: str
    rule_name: str
    event_type: str
    description: str
    tactic: str
    technique_id: str
    technique: str
    severity: str
    confidence: tuple[float, float]
    log_source: str
    windows_event_id: int | None
    protocol: str
    destination_port: int | None
    process: str
    command_line: str

_PROFILE_NAMES = {
    "normal-operations",
    "brute-force-spike",
    "ransomware-intrusion",
    "mixed-shift",
}

_TACTIC_IDS = {
    "Initial Access": "TA0001",
    "Execution": "TA0002",
    "Persistence": "TA0003",
    "Privilege Escalation": "TA0004",
    "Defense Evasion": "TA0005",
    "Credential Access": "TA0006",
    "Discovery": "TA0007",
    "Lateral Movement": "TA0008",
    "Collection": "TA0009",
    "Exfiltration": "TA0010",
    "Command and Control": "TA0011",
    "Impact": "TA0040",
}

_HOSTS = (
    ("WKSTN-FIN-042", "a.salem", "10.24.42.18"),
    ("WKSTN-HR-017", "m.hassan", "10.24.17.31"),
    ("WKSTN-ENG-203", "r.arden", "10.24.203.44"),
    ("SRV-APP-03", "svc.appdeploy", "10.24.3.12"),
    ("SRV-FS-02", "svc.filesync", "10.24.2.16"),
)
_EXTERNAL_IPS = ("198.51.100.44", "203.0.113.57", "192.0.2.91", "198.51.100.108")
_DOMAINS = (
    "login-portal.example.test",
    "cdn-update.example.test",
    "sync-gateway.example.test",
    "fileshare-check.example.test",
)

# An event specification is deliberately a plain, immutable-by-convention mapping:
# it can be extended without changing the database-facing alert schema.
_BRUTE_FORCE_CHAIN: tuple[EventSpec, ...] = (
    {
        "rule_id": "IDP-AUTH-4625-SPRAY", "rule_name": "Identity password-spray threshold",
        "event_type": "Repeated authentication failures", "description": "Identity telemetry recorded repeated failed logons from a single external source against the same account.",
        "tactic": "Credential Access", "technique_id": "T1110.003", "technique": "Password Spraying",
        "severity": "High", "confidence": (0.78, 0.96), "log_source": "Windows Security / Identity Provider",
        "windows_event_id": 4625, "protocol": "TCP", "destination_port": 443,
    },
    {
        "rule_id": "IDP-AUTH-4624-ANOMALOUS", "rule_name": "Successful sign-in after password spray",
        "event_type": "Successful sign-in after repeated failures", "description": "A successful sign-in followed a short burst of authentication failures from the same source address.",
        "tactic": "Initial Access", "technique_id": "T1078", "technique": "Valid Accounts",
        "severity": "Critical", "confidence": (0.84, 0.98), "log_source": "Windows Security / Identity Provider",
        "windows_event_id": 4624, "protocol": "TCP", "destination_port": 443,
    },
    {
        "rule_id": "EDR-PS-4104-ENCODED", "rule_name": "Suspicious PowerShell command line",
        "event_type": "Suspicious PowerShell execution", "description": "Endpoint telemetry observed PowerShell launched with encoded or download-related command-line arguments.",
        "tactic": "Execution", "technique_id": "T1059.001", "technique": "PowerShell",
        "severity": "High", "confidence": (0.76, 0.95), "log_source": "Microsoft Defender for Endpoint",
        "windows_event_id": 4104, "protocol": "TCP", "destination_port": 443,
        "process": "powershell.exe", "command_line": "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand <SIMULATED_PAYLOAD>",
    },
    {
        "rule_id": "EDR-LSASS-ACCESS", "rule_name": "Potential LSASS credential access",
        "event_type": "LSASS process access attempt", "description": "Endpoint telemetry recorded an unusual process handle request against lsass.exe consistent with credential-access behavior.",
        "tactic": "Credential Access", "technique_id": "T1003.001", "technique": "LSASS Memory",
        "severity": "Critical", "confidence": (0.81, 0.97), "log_source": "Sysmon / EDR Process Telemetry",
        "windows_event_id": 10, "protocol": "N/A", "destination_port": None,
        "process": "rundll32.exe", "command_line": "rundll32.exe <SIMULATED_CREDENTIAL_ACCESS_ARGUMENTS>",
    },
    {
        "rule_id": "WIN-RDP-4624-REMOTE", "rule_name": "Unusual remote interactive logon",
        "event_type": "Remote service lateral movement", "description": "A remote logon from the affected workstation to an internal server was outside the account's normal access pattern.",
        "tactic": "Lateral Movement", "technique_id": "T1021.001", "technique": "Remote Desktop Protocol",
        "severity": "High", "confidence": (0.74, 0.93), "log_source": "Windows Security / EDR Network Telemetry",
        "windows_event_id": 4624, "protocol": "TCP", "destination_port": 3389,
    },
    {
        "rule_id": "NDR-C2-HTTPS-BEACON", "rule_name": "Periodic outbound HTTPS beacon",
        "event_type": "Possible command-and-control beacon", "description": "Network telemetry identified repeated outbound HTTPS sessions to a low-prevalence external domain.",
        "tactic": "Command and Control", "technique_id": "T1071.001", "technique": "Web Protocols",
        "severity": "Critical", "confidence": (0.79, 0.96), "log_source": "Network Detection and Response",
        "windows_event_id": None, "protocol": "TCP", "destination_port": 443,
    },
)

_RANSOMWARE_CHAIN: tuple[EventSpec, ...] = (
    {
        "rule_id": "SWG-PHISH-URL-CLICK", "rule_name": "Suspicious link opened from email",
        "event_type": "Phishing URL visited", "description": "Secure web gateway telemetry recorded a user opening a newly observed link delivered through an email lure.",
        "tactic": "Initial Access", "technique_id": "T1566.002", "technique": "Spearphishing Link",
        "severity": "High", "confidence": (0.72, 0.92), "log_source": "Secure Web Gateway / Email Security",
        "windows_event_id": None, "protocol": "HTTPS", "destination_port": 443,
    },
    {
        "rule_id": "EDR-LOLBin-MSHTA", "rule_name": "Unusual LOLBin execution",
        "event_type": "Suspicious mshta execution", "description": "Endpoint telemetry observed mshta.exe launched from a user-writable path with a remote content reference.",
        "tactic": "Execution", "technique_id": "T1218.005", "technique": "Mshta",
        "severity": "High", "confidence": (0.78, 0.95), "log_source": "Sysmon / EDR Process Telemetry",
        "windows_event_id": 1, "protocol": "HTTPS", "destination_port": 443,
        "process": "mshta.exe", "command_line": "mshta.exe https://cdn-update.example.test/content.hta",
    },
    {
        "rule_id": "WIN-TASK-4698-UNUSUAL", "rule_name": "Unexpected scheduled task creation",
        "event_type": "Suspicious scheduled task creation", "description": "A new scheduled task was registered under a user context and configured to execute an unusual script path.",
        "tactic": "Persistence", "technique_id": "T1053.005", "technique": "Scheduled Task",
        "severity": "High", "confidence": (0.77, 0.94), "log_source": "Windows Security / EDR",
        "windows_event_id": 4698, "protocol": "N/A", "destination_port": None,
        "process": "schtasks.exe", "command_line": "schtasks.exe /create /tn <SIMULATED_TASK> /tr <SIMULATED_SCRIPT>",
    },
    {
        "rule_id": "EDR-LSASS-ACCESS", "rule_name": "Potential LSASS credential access",
        "event_type": "LSASS process access attempt", "description": "Endpoint telemetry recorded an unusual process handle request against lsass.exe consistent with credential-access behavior.",
        "tactic": "Credential Access", "technique_id": "T1003.001", "technique": "LSASS Memory",
        "severity": "Critical", "confidence": (0.83, 0.98), "log_source": "Sysmon / EDR Process Telemetry",
        "windows_event_id": 10, "protocol": "N/A", "destination_port": None,
        "process": "rundll32.exe", "command_line": "rundll32.exe <SIMULATED_CREDENTIAL_ACCESS_ARGUMENTS>",
    },
    {
        "rule_id": "NDR-SMB-LATERAL", "rule_name": "Unusual SMB administrative share access",
        "event_type": "Lateral movement over SMB", "description": "An endpoint initiated SMB access to an internal file server outside its normal peer-to-peer communication pattern.",
        "tactic": "Lateral Movement", "technique_id": "T1021.002", "technique": "SMB/Windows Admin Shares",
        "severity": "High", "confidence": (0.76, 0.94), "log_source": "Network Detection and Response",
        "windows_event_id": None, "protocol": "TCP", "destination_port": 445,
    },
    {
        "rule_id": "NDR-C2-EXFIL-HTTPS", "rule_name": "Outbound transfer to suspicious external endpoint",
        "event_type": "Possible outbound data exfiltration", "description": "Network telemetry recorded an unusual outbound HTTPS transfer from the affected host to an external endpoint after lateral movement.",
        "tactic": "Exfiltration", "technique_id": "T1041", "technique": "Exfiltration Over C2 Channel",
        "severity": "Critical", "confidence": (0.80, 0.97), "log_source": "Network Detection and Response / Secure Web Gateway",
        "windows_event_id": None, "protocol": "TCP", "destination_port": 443,
    },
    {
        "rule_id": "EDR-SHADOW-COPY-DELETE", "rule_name": "Recovery inhibition behavior",
        "event_type": "Shadow copy deletion attempt", "description": "Endpoint telemetry observed a command associated with deleting volume shadow copies before file-impact activity.",
        "tactic": "Impact", "technique_id": "T1490", "technique": "Inhibit System Recovery",
        "severity": "Critical", "confidence": (0.87, 0.98), "log_source": "Microsoft Defender for Endpoint",
        "windows_event_id": 1, "protocol": "N/A", "destination_port": None,
        "process": "vssadmin.exe", "command_line": "vssadmin.exe delete shadows /all /quiet",
    },
    {
        "rule_id": "EDR-RANSOMWARE-FILE-BURST", "rule_name": "Mass file modification / encryption behavior",
        "event_type": "Potential ransomware file-encryption activity", "description": "Endpoint telemetry identified a rapid increase in file rewrites and extension changes across user-accessible directories.",
        "tactic": "Impact", "technique_id": "T1486", "technique": "Data Encrypted for Impact",
        "severity": "Critical", "confidence": (0.88, 0.99), "log_source": "Microsoft Defender for Endpoint / File Telemetry",
        "windows_event_id": None, "protocol": "N/A", "destination_port": None,
        "process": "unknown.exe", "command_line": "unknown.exe <SIMULATED_FILE_ACTIVITY>",
    },
)

_NORMAL_EVENTS: tuple[EventSpec, ...] = (
    {
        "rule_id": "WIN-AUTH-4624-BASELINE", "rule_name": "Routine successful authentication",
        "event_type": "Expected service authentication", "description": "A service account completed a routine authentication from an approved internal subnet.",
        "tactic": "", "technique_id": "", "technique": "", "severity": "Low", "confidence": (0.30, 0.58),
        "log_source": "Windows Security", "windows_event_id": 4624, "protocol": "TCP", "destination_port": 445,
    },
    {
        "rule_id": "DNS-QUERY-BASELINE", "rule_name": "Routine internal DNS query",
        "event_type": "Internal DNS lookup", "description": "A managed workstation queried the internal resolver for a known business application domain.",
        "tactic": "", "technique_id": "", "technique": "", "severity": "Low", "confidence": (0.25, 0.52),
        "log_source": "DNS Resolver", "windows_event_id": None, "protocol": "UDP", "destination_port": 53,
    },
    {
        "rule_id": "EDR-SOFTWARE-INVENTORY", "rule_name": "Scheduled endpoint inventory",
        "event_type": "Routine endpoint inventory", "description": "Endpoint management collected standard software and configuration inventory from a managed workstation.",
        "tactic": "", "technique_id": "", "technique": "", "severity": "Low", "confidence": (0.20, 0.45),
        "log_source": "Endpoint Management", "windows_event_id": None, "protocol": "TCP", "destination_port": 443,
    },
    {
        "rule_id": "BACKUP-JOB-COMPLETE", "rule_name": "Scheduled backup completed",
        "event_type": "Backup job completed", "description": "A scheduled backup completed successfully and reported no integrity or transfer errors.",
        "tactic": "", "technique_id": "", "technique": "", "severity": "Low", "confidence": (0.15, 0.40),
        "log_source": "Backup Management Platform", "windows_event_id": None, "protocol": "TCP", "destination_port": 443,
    },
    {
        "rule_id": "PROXY-NEW-DOMAIN-LOW", "rule_name": "Low-prevalence domain observation",
        "event_type": "Low-prevalence web destination", "description": "Proxy telemetry observed a first-seen external domain; no malicious verdict was returned at event time.",
        "tactic": "", "technique_id": "", "technique": "", "severity": "Medium", "confidence": (0.38, 0.64),
        "log_source": "Secure Web Gateway", "windows_event_id": None, "protocol": "HTTPS", "destination_port": 443,
    },
)


def _utc_now(value: datetime | None = None) -> datetime:
    result = value or datetime.now(timezone.utc)
    if result.tzinfo is None:
        result = result.replace(tzinfo=timezone.utc)
    return result.astimezone(timezone.utc)


def _lookback_delta(value: timedelta | int | float) -> timedelta:
    if isinstance(value, timedelta):
        delta = value
    else:
        try:
            delta = timedelta(minutes=float(value))
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("lookback must be a timedelta or a number of minutes.") from exc
    if delta < timedelta(minutes=15) or delta > timedelta(hours=24):
        raise ValueError("lookback must be between 15 minutes and 24 hours.")
    return delta


def _timestamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _random_token(rng: random.Random, length: int = 12) -> str:
    return f"{rng.getrandbits(length * 4):0{length}X}"


def _gap(rng: random.Random, minimum: float, maximum: float, *, mean: float | None = None) -> float:
    if mean is None:
        return rng.uniform(minimum, maximum)
    return max(minimum, min(maximum, rng.expovariate(1.0 / mean)))


def _baseline_times(count: int, start: datetime, end: datetime, rng: random.Random) -> list[datetime]:
    if count <= 0:
        return []
    span = max(1.0, (end - start).total_seconds())
    raw_gaps = [rng.expovariate(1.0) for _ in range(count)]
    total = sum(raw_gaps) or 1.0
    # Scale exponential gaps to cover most of the requested window while retaining
    # naturally unequal intervals; 500 events in 15 minutes still remain distinct.
    target_span = span * rng.uniform(0.68, 0.92)
    scale = target_span / total
    gaps = [max(1.0, item * scale) for item in raw_gaps]
    actual_total = sum(gaps)
    if actual_total > span:
        factor = span / actual_total
        gaps = [max(0.001, item * factor) for item in gaps]
    cursor = start + timedelta(seconds=rng.uniform(0, max(0.05, span * 0.025)))
    result: list[datetime] = []
    for gap in gaps:
        cursor += timedelta(seconds=gap)
        if cursor > end:
            cursor = end
        result.append(cursor)
    return result


def _stage_gap(index: int, rng: random.Random) -> float:
    """Plausible stage delay in seconds, with different ranges per transition."""
    ranges = {
        1: (12.0, 95.0),       # initial access -> execution
        2: (25.0, 160.0),      # execution -> persistence
        3: (35.0, 210.0),      # persistence -> credential access
        4: (45.0, 260.0),      # credential access -> lateral movement
        5: (20.0, 180.0),      # lateral movement -> C2 / impact
        6: (15.0, 150.0),
    }
    low, high = ranges.get(index, (20.0, 180.0))
    return rng.uniform(low, high)


def _build_campaign_specs(
    chain_type: str, slot_count: int, rng: random.Random
) -> list[tuple[float, EventSpec, str]]:
    """Return (offset_seconds, event_spec, test_case) tuples for one attack chain."""
    if slot_count <= 0:
        return []
    if chain_type == "brute-force-spike":
        stages = list(_BRUTE_FORCE_CHAIN)
        burst_count = min(12, max(1, slot_count // 2))
        events: list[tuple[float, EventSpec, str]] = []
        cursor = 0.0
        for attempt in range(burst_count):
            if attempt:
                cursor += rng.uniform(0.15, 4.0)
            events.append((cursor, stages[0], "authentication_burst"))
        remaining = slot_count - len(events)
        if remaining > 0:
            cursor += rng.uniform(2.0, 12.0)
            events.append((cursor, stages[1], "post_spray_success"))
            remaining -= 1
        for stage_index, stage in enumerate(stages[2:], start=2):
            if remaining <= 0:
                break
            cursor += _stage_gap(stage_index - 1, rng)
            events.append((cursor, stage, ""))
            remaining -= 1
        while remaining > 0:
            cursor += rng.uniform(18.0, 75.0)
            events.append((cursor, stages[-1], "beacon_retry"))
            remaining -= 1
        return events[:slot_count]

    stages = list(_RANSOMWARE_CHAIN if chain_type == "ransomware-intrusion" else _BRUTE_FORCE_CHAIN[1:])
    events = []
    cursor = 0.0
    for stage_index in range(min(slot_count, len(stages))):
        if stage_index:
            cursor += _stage_gap(stage_index, rng)
        events.append((cursor, stages[stage_index], ""))
    # For a larger ransomware allocation, model follow-on file activity as a short
    # series of observations (still a single coherent campaign and correlation ID).
    if chain_type == "ransomware-intrusion" and len(events) < slot_count:
        impact_stage = stages[-1]
        while len(events) < slot_count:
            cursor += rng.uniform(0.4, 3.5)
            events.append((cursor, impact_stage, "ransomware_file_burst"))
    return events[:slot_count]


def _raw_event_text(
    spec: EventSpec, host: str, username: str, source_ip: str,
    destination_ip: str, source_port: int, destination_port: int | None,
    process_name: str, command_line: str, domain: str,
) -> str:
    event_id = spec.get("windows_event_id")
    if event_id in {4624, 4625}:
        status = "0x0" if event_id == 4624 else "0xC000006A"
        return (
            f"EventID={event_id} TargetUserName={username} Computer={host} "
            f"IpAddress={source_ip} DestinationAddress={destination_ip} "
            f"LogonType=3 Status={status} SourcePort={source_port}"
        )
    if event_id == 4104:
        return (
            f"EventID=4104 Provider=Microsoft-Windows-PowerShell Computer={host} "
            f"ScriptBlockText={command_line} User={username}"
        )
    if event_id == 4698:
        return (
            f"EventID=4698 Provider=Microsoft-Windows-Security-Auditing Computer={host} "
            f"TaskName=\\Microsoft\\Windows\\Maintenance\\<SIMULATED_TASK> User={username}"
        )
    if event_id == 10:
        return (
            f"Sysmon EventID=10 SourceImage={process_name} TargetImage=C:\\Windows\\System32\\lsass.exe "
            f"GrantedAccess=0x1010 SourceUser={username} Computer={host}"
        )
    if event_id == 1:
        return (
            f"Sysmon EventID=1 Image={process_name} CommandLine={command_line} "
            f"User={username} Computer={host}"
        )
    transport = str(spec.get("protocol") or "TCP").upper()
    return (
        f"telemetry=network-flow src={source_ip}:{source_port} dst={destination_ip}:"
        f"{destination_port if destination_port is not None else 'n/a'} protocol={transport} "
        f"host={host} user={username} domain={domain or 'n/a'}"
    )


def _make_record(
    *, rng: random.Random, batch_id: str, timestamp: datetime, scenario_id: str,
    profile: str, spec: EventSpec, host: str, username: str, host_ip: str,
    attacker_ip: str, destination_ip: str, destination_host: str, domain: str,
    session_id: str, correlation_id: str, process_parent_guid: str,
    noise: bool, test_case: str = "", campaign_index: int = 0,
) -> dict[str, Any]:
    alert_id = f"ALT-SYN-{batch_id}-{_random_token(rng, 10)}"
    source_port = rng.randint(49152, 65535)
    destination_port = spec.get("destination_port")
    protocol = str(spec.get("protocol") or "TCP").upper()
    process_name = str(spec.get("process") or "")
    command_line = str(spec.get("command_line") or "")
    if not process_name and spec.get("windows_event_id") in {4624, 4625}:
        process_name = "lsass.exe"
    elif not process_name:
        process_name = "svchost.exe" if noise else "unknown.exe"
    domain = domain or (rng.choice(_DOMAINS) if not noise else "intranet.corp.example")
    confidence_low, confidence_high = spec.get("confidence", (0.45, 0.75))
    confidence = round(rng.uniform(float(confidence_low), float(confidence_high)), 3)
    severity = str(spec.get("severity") or "Low").title()
    event_timestamp = _timestamp(timestamp)
    detection_lag = rng.uniform(0.2, 15.0)
    detected_at = timestamp + timedelta(seconds=rng.uniform(0.2, detection_lag))
    ingested_at = timestamp + timedelta(seconds=detection_lag)
    tactic = str(spec.get("tactic") or "")
    technique_id = str(spec.get("technique_id") or "")
    technique_name = str(spec.get("technique") or "")
    event_type = str(spec.get("event_type") or "Security telemetry event")
    rule_id = str(spec.get("rule_id") or "GENERIC-TELEMETRY")
    rule_name = str(spec.get("rule_name") or event_type)
    source = str(spec.get("log_source") or "Synthetic SIEM")
    raw_event = _raw_event_text(
        spec, host, username, attacker_ip if noise is False and tactic in {"Initial Access", "Credential Access"} else host_ip,
        destination_ip, source_port, destination_port, process_name, command_line, domain,
    )
    file_hash = hashlib.sha256(f"{batch_id}|{correlation_id}|{rule_id}|{host}".encode("utf-8")).hexdigest()
    tactic_id = _TACTIC_IDS.get(tactic, "")
    ip_role = "external-test-net" if destination_ip in _EXTERNAL_IPS or attacker_ip in _EXTERNAL_IPS else "internal-rfc1918"
    asset_criticality = "Critical" if host.startswith(("SRV-", "SQL-")) else "High" if host.startswith("WKSTN-FIN") else "Medium"
    network = {
        "transport": protocol.lower(),
        "protocol": protocol,
        "source_ip": attacker_ip if not noise and tactic in {"Initial Access", "Credential Access"} else host_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "session_id": session_id,
        "direction": "outbound" if destination_ip in _EXTERNAL_IPS else "internal",
    }
    payload: dict[str, Any] = {
        "alert_id": alert_id,
        "timestamp": event_timestamp,
        "event_timestamp": event_timestamp,
        "detectedAt": _timestamp(detected_at),
        "ingestedAt": _timestamp(ingested_at),
        "source": source,
        "source_product": "Synthetic SOC Telemetry Generator",
        "username": username,
        "user": {
            "name": username,
            "domain": "CORP",
            "privilege_tier": "Privileged" if username.startswith("svc.") else "Standard",
            "privileged": username.startswith("svc.admin"),
        },
        "host": {"name": host, "hostname": host, "ip": host_ip, "criticality": asset_criticality},
        "host_context": {"name": host, "criticality": asset_criticality, "environment": "production" if host.startswith("SRV-") else "corporate-endpoint"},
        "source_ip": network["source_ip"],
        "attacker_ip": attacker_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "network": network,
        "src_host": host,
        "dst_host": destination_host,
        "domain": domain,
        "session_id": session_id,
        "correlation_id": correlation_id,
        "test_case": test_case,
        "event_type": event_type,
        "description": str(spec.get("description") or event_type),
        "severity_hint": severity,
        "severity": severity,
        "confidence": confidence,
        "rule": {"id": rule_id, "name": rule_name, "category": "Synthetic Detection"},
        "rule_id": rule_id,
        "rule_name": rule_name,
        "mitre_tactic": tactic,
        "mitre_tactic_id": tactic_id,
        "mitre_technique_id": technique_id,
        "mitre_technique_name": technique_name,
        "threat": {
            "tactic": {"id": tactic_id, "name": tactic} if tactic else {},
            "technique": {"id": technique_id, "name": technique_name} if technique_id else {},
            "indicator": attacker_ip if not noise else "",
            "indicator_reputation": "simulated-suspicious" if not noise else "not-applicable",
        },
        "process": {
            "name": process_name,
            "command_line": command_line,
            "guid": f"proc-{batch_id}-{campaign_index}-{_random_token(rng, 8)}",
            "parent_guid": process_parent_guid,
            "executable": f"C:\\Windows\\System32\\{process_name}" if process_name else "",
        },
        "windows_event_id": spec.get("windows_event_id"),
        "log_source": source,
        "raw_event": raw_event,
        "file_hash": file_hash,
        "asset_criticality": asset_criticality,
        "ip_context": {
            "classification": ip_role,
            "asn": "AS64512" if ip_role == "external-test-net" else "RFC1918",
            "asn_name": "Private-use synthetic ASN" if ip_role == "external-test-net" else "Internal network",
            "reputation": "simulated-suspicious" if not noise and ip_role == "external-test-net" else "not-scored",
        },
        "metadata": {
            "expected_incident_id": "NOISE" if noise else scenario_id,
            "generator_batch_id": batch_id,
            "generator_profile": profile,
            "test_case": test_case,
            "synthetic": True,
            "ip_ranges_note": "External indicators use RFC 5737 TEST-NET documentation ranges; no real threat IPs are represented.",
        },
    }
    return {
        "alert_id": alert_id,
        "timestamp": event_timestamp,
        "event_timestamp": event_timestamp,
        "source": source,
        "username": username,
        "host": host,
        "hostname": host,
        "source_ip": network["source_ip"],
        "attacker_ip": attacker_ip,
        "destination_ip": destination_ip,
        "source_port": source_port,
        "destination_port": destination_port,
        "protocol": protocol,
        "session_id": session_id,
        "correlation_id": correlation_id,
        "test_case": test_case,
        "event_type": event_type,
        "title": event_type,
        "description": str(spec.get("description") or event_type),
        "severity_hint": severity,
        "severity": severity,
        "confidence": confidence,
        "category": "Benign Background" if noise else f"Attack: {tactic or 'Security Activity'}",
        "classification": "Needs Review",
        "status": "New",
        "rule_id": rule_id,
        "mitre_tactic": tactic,
        "mitre_tactic_id": tactic_id,
        "mitre_technique_id": technique_id,
        "mitre_technique_name": technique_name,
        "original_data_json": json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
        "original_filename": f"synthetic_{profile}_{batch_id}.json",
    }


def generate_synthetic_alerts(
    count: int = 12,
    *,
    profile: SyntheticProfile = "mixed-shift",
    seed: int | str | None = None,
    lookback: timedelta | int | float = timedelta(hours=8),
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Generate an event-time-ordered batch of synthetic SOC alerts.

    Args:
        count: Number of alerts to create (1-500). The original positional API is preserved.
        profile: ``normal-operations``, ``brute-force-spike``, ``ransomware-intrusion`` or ``mixed-shift``.
        seed: Optional integer/string seed. The same seed and inputs reproduce the same batch.
        lookback: Event-time window as a ``timedelta`` or a number of minutes (15 minutes-24 hours).
        now: Optional UTC reference time, mainly useful for deterministic tests.

    Returned records retain the original triage fields and put richer telemetry in
    ``original_data_json``. Timestamps are event times, not database insertion times.
    """
    try:
        count = int(count)
    except (TypeError, ValueError) as exc:
        raise ValueError("Synthetic record count must be a whole number.") from exc
    if not 1 <= count <= 500:
        raise ValueError("Generate between 1 and 500 synthetic records per batch.")
    if profile not in _PROFILE_NAMES:
        raise ValueError(f"Unknown synthetic profile '{profile}'. Choose one of: {', '.join(sorted(_PROFILE_NAMES))}.")

    window = _lookback_delta(lookback)
    rng = random.Random(seed)
    batch_id = _random_token(rng, 10)
    generation_time = _utc_now(now)
    # Leave enough headroom for the maximum modeled ingestion lag and any
    # one-second de-collision adjustment applied after chronological sorting.
    end = generation_time - timedelta(seconds=30)
    start = generation_time - window

    if profile == "normal-operations":
        campaign_count = 0
        attack_total = 0
    elif profile in {"brute-force-spike", "ransomware-intrusion"}:
        campaign_count = 1
        attack_total = max(1, min(count, round(count * 0.82)))
    else:
        campaign_count = 1 if count < 24 else min(4, max(2, count // 20))
        attack_total = max(1, min(count, round(count * 0.68)))

    noise_total = count - attack_total
    campaign_sizes = [attack_total // campaign_count] * campaign_count if campaign_count else []
    for index in range(attack_total % campaign_count if campaign_count else 0):
        campaign_sizes[index] += 1

    planned: list[tuple[datetime, dict[str, Any]]] = []
    for campaign_index, campaign_size in enumerate(campaign_sizes, start=1):
        if campaign_size <= 0:
            continue
        if profile == "brute-force-spike":
            chain_type = "brute-force-spike"
        elif profile == "ransomware-intrusion":
            chain_type = "ransomware-intrusion"
        elif profile == "mixed-shift":
            chain_type = rng.choice(("brute-force-spike", "ransomware-intrusion"))
        else:
            continue

        host, username, host_ip = _HOSTS[(campaign_index - 1) % len(_HOSTS)]
        attacker_ip = _EXTERNAL_IPS[(campaign_index - 1) % len(_EXTERNAL_IPS)]
        target_hosts = (
            ("SRV-AD-01", "SRV-APP-03", "SRV-DB-01", "SRV-FS-02")
            if chain_type == "brute-force-spike"
            else ("SRV-FS-02", "SRV-APP-03", "SRV-DB-01", "SRV-AD-01")
        )
        target_ips = {
            "SRV-AD-01": "10.24.1.10",
            "SRV-FS-02": "10.24.2.16",
            "SRV-APP-03": "10.24.3.12",
            "SRV-DB-01": "10.24.4.20",
        }
        destination_host = target_hosts[(campaign_index - 1) % len(target_hosts)]
        target_ip = target_ips[destination_host]
        domain = rng.choice(_DOMAINS)
        session_id = f"sess-{batch_id}-{campaign_index:02d}-{_random_token(rng, 6)}"
        correlation_id = f"corr-{batch_id}-{campaign_index:02d}"
        scenario_id = f"CAMPAIGN-{batch_id}-{campaign_index:02d}"
        parent_guid = f"proc-root-{batch_id}-{campaign_index:02d}"

        # Start each campaign inside the window. If a long chain would exceed the
        # selected end time, shift the entire chain left without changing its gaps.
        relative_start = (end - start).total_seconds() * rng.uniform(0.12, 0.48)
        campaign_start = start + timedelta(seconds=relative_start)
        specs = _build_campaign_specs(chain_type, campaign_size, rng)
        if not specs:
            continue
        last_offset = specs[-1][0]
        latest_start = end - timedelta(seconds=last_offset)
        if campaign_start > latest_start:
            campaign_start = latest_start
        for event_index, (offset, spec, test_case) in enumerate(specs, start=1):
            timestamp = campaign_start + timedelta(seconds=offset)
            # Keep every sample within the requested sliding event-time window.
            timestamp = min(max(timestamp, start), end)
            stage_host = host
            stage_host_ip = host_ip
            stage_destination = target_ip
            stage_destination_host = destination_host
            technique_id = str(spec.get("technique_id") or "")
            if spec.get("tactic") in {"Command and Control", "Exfiltration"} or technique_id in {"T1566.002", "T1218.005"}:
                stage_destination = _EXTERNAL_IPS[(campaign_index + 1) % len(_EXTERNAL_IPS)]
                stage_destination_host = domain
            elif spec.get("tactic") == "Impact" or spec.get("tactic") in {"Persistence", "Credential Access"}:
                stage_destination = host_ip
                stage_destination_host = host
            elif spec.get("tactic") == "Lateral Movement":
                stage_destination = target_ip
                stage_destination_host = destination_host
            elif spec.get("tactic") == "Initial Access":
                stage_destination = "10.24.1.10" if chain_type == "brute-force-spike" else host_ip
            elif spec.get("tactic") == "Execution":
                stage_destination = host_ip
                stage_destination_host = stage_host

            if spec.get("windows_event_id") in {4624, 4625}:
                stage_source = attacker_ip
                stage_port = 443
            else:
                stage_source = host_ip
                stage_port = rng.randint(49152, 65535)
            record = _make_record(
                rng=rng, batch_id=batch_id, timestamp=timestamp, scenario_id=scenario_id,
                profile=profile, spec=spec, host=stage_host, username=username, host_ip=stage_host_ip,
                attacker_ip=attacker_ip, destination_ip=stage_destination, destination_host=stage_destination_host,
                domain=domain, session_id=session_id, correlation_id=correlation_id,
                process_parent_guid=parent_guid, noise=False, test_case=test_case, campaign_index=campaign_index,
            )
            # Source IP should reflect the actual direction of this telemetry event.
            record["source_ip"] = stage_source
            record["source_port"] = stage_port
            payload = json.loads(record["original_data_json"])
            payload["source_ip"] = stage_source
            payload["source_port"] = stage_port
            payload["network"]["source_ip"] = stage_source
            payload["network"]["source_port"] = stage_port
            payload["raw_event"] = _raw_event_text(
                spec, stage_host, username, stage_source, stage_destination, stage_port,
                spec.get("destination_port"), str(spec.get("process") or "unknown.exe"),
                str(spec.get("command_line") or ""), domain,
            )
            record["original_data_json"] = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
            planned.append((timestamp, record))
            parent_guid = json.loads(record["original_data_json"])["process"]["guid"]

    noise_specs: list[EventSpec] = list(_NORMAL_EVENTS)
    noise_times = _baseline_times(noise_total, start, end, rng)
    for noise_index, timestamp in enumerate(noise_times, start=1):
        spec = rng.choice(noise_specs)
        host = f"WKSTN-OPS-{noise_index:03d}"
        username = f"svc.inventory{noise_index:03d}"
        host_ip = f"10.25.{noise_index // 250 + 1}.{noise_index % 250 + 1}"
        # Most routine activity is internal; a smaller share is a low-risk outbound proxy event.
        if spec["log_source"] == "Secure Web Gateway":
            destination_ip = rng.choice(_EXTERNAL_IPS)
            domain = rng.choice(_DOMAINS)
        else:
            destination_ip = f"10.24.{rng.randint(1, 30)}.{rng.randint(5, 240)}"
            domain = "intranet.corp.example"
        noise_id = f"NOISE-{batch_id}-{noise_index:03d}"
        record = _make_record(
            rng=rng, batch_id=batch_id, timestamp=timestamp, scenario_id="NOISE",
            profile=profile, spec=spec, host=host, username=username, host_ip=host_ip,
            attacker_ip="", destination_ip=destination_ip, destination_host="SRV-APP-03",
            domain=domain, session_id=f"sess-{batch_id}-noise-{noise_index:03d}",
            correlation_id=noise_id, process_parent_guid="", noise=True,
            campaign_index=0,
        )
        planned.append((timestamp, record))

    if not planned:
        # Defensive fallback; profile allocation should always produce at least one event.
        fallback = _NORMAL_EVENTS[0]
        timestamp = start + (end - start) / 2
        record = _make_record(
            rng=rng, batch_id=batch_id, timestamp=timestamp, scenario_id="NOISE",
            profile=profile, spec=fallback, host="WKSTN-OPS-011", username="svc.inventory",
            host_ip="10.24.11.9", attacker_ip="", destination_ip="10.24.1.20",
            destination_host="SRV-APP-03", domain="intranet.corp.example",
            session_id=f"sess-{batch_id}-fallback", correlation_id=f"NOISE-{batch_id}",
            process_parent_guid="", noise=True,
        )
        planned.append((timestamp, record))

    # Event time is always returned in chronological order. Preserve 150 ms spacing
    # inside one authentication burst and at least one second between other events.
    planned.sort(key=lambda pair: pair[0])
    results: list[dict[str, Any]] = []
    previous: datetime | None = None
    previous_record: dict[str, Any] | None = None
    for timestamp, record in planned:
        if previous is not None:
            gap = (timestamp - previous).total_seconds()
            same_burst = bool(
                previous_record
                and previous_record.get("correlation_id") == record.get("correlation_id")
                and previous_record.get("test_case") == "authentication_burst"
                and record.get("test_case") == "authentication_burst"
            )
            minimum_gap = 0.15 if same_burst else 1.0
            if gap < minimum_gap:
                timestamp = previous + timedelta(seconds=minimum_gap)
                text = _timestamp(timestamp)
                record["timestamp"] = text
                record["event_timestamp"] = text
                payload = json.loads(record["original_data_json"])
                old_time = datetime.fromisoformat(payload["timestamp"].replace("Z", "+00:00"))
                shift = timestamp - old_time
                payload["timestamp"] = text
                payload["event_timestamp"] = text
                # Preserve the generated ingestion-delay distribution when an event
                # needs a tiny chronological adjustment.
                current_detected = datetime.fromisoformat(payload["detectedAt"].replace("Z", "+00:00"))
                current_ingested = datetime.fromisoformat(payload["ingestedAt"].replace("Z", "+00:00"))
                payload["detectedAt"] = _timestamp(current_detected + shift)
                payload["ingestedAt"] = _timestamp(current_ingested + shift)
                record["original_data_json"] = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        previous = timestamp
        previous_record = record
        results.append(record)

    if len(results) != count:
        raise RuntimeError(f"Synthetic batch generator produced {len(results)} records; expected {count}.")
    ids = [record["alert_id"] for record in results]
    if len(ids) != len(set(ids)):
        raise RuntimeError("A duplicate synthetic alert ID was generated; use a different seed.")
    return results


def iter_synthetic_alerts(
    count: int = 12,
    *,
    profile: SyntheticProfile = "mixed-shift",
    seed: int | str | None = None,
    lookback: timedelta | int | float = timedelta(minutes=15),
    pace: bool = False,
) -> Iterator[dict[str, Any]]:
    """Yield synthetic telemetry in event-time order.

    ``pace=False`` replays a historical batch immediately while preserving its event
    timestamps. ``pace=True`` waits each modeled inter-arrival interval and rewrites
    event time to the current UTC clock, providing a simple blocking live-feed source
    for a consumer that wants tick-based events. It is opt-in because baseline gaps
    can be minutes long.
    """
    records = generate_synthetic_alerts(count, profile=profile, seed=seed, lookback=lookback)
    previous_planned: datetime | None = None
    for record in records:
        planned_time = datetime.fromisoformat(str(record["timestamp"]).replace("Z", "+00:00"))
        if pace and previous_planned is not None:
            delay = max(0.0, (planned_time - previous_planned).total_seconds())
            if delay:
                time.sleep(delay)
            current = datetime.now(timezone.utc)
            event_text = _timestamp(current)
            payload = json.loads(record["original_data_json"])
            payload["timestamp"] = event_text
            payload["event_timestamp"] = event_text
            payload["detectedAt"] = _timestamp(current + timedelta(seconds=0.5))
            payload["ingestedAt"] = _timestamp(current + timedelta(seconds=1.0))
            record["timestamp"] = event_text
            record["event_timestamp"] = event_text
            record["original_data_json"] = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        elif pace:
            current = datetime.now(timezone.utc)
            event_text = _timestamp(current)
            payload = json.loads(record["original_data_json"])
            payload["timestamp"] = event_text
            payload["event_timestamp"] = event_text
            payload["detectedAt"] = _timestamp(current + timedelta(seconds=0.5))
            payload["ingestedAt"] = _timestamp(current + timedelta(seconds=1.0))
            record["timestamp"] = event_text
            record["event_timestamp"] = event_text
            record["original_data_json"] = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        previous_planned = planned_time
        yield record


# Explicit alias makes the intended use discoverable to future stream consumers.
stream_synthetic_alerts = iter_synthetic_alerts
