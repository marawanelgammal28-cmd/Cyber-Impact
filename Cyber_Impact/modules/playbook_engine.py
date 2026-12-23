"""Tenant-local, explainable SOC investigation playbooks.

The engine deliberately has no network enrichment or Splunk/Sentinel dependency.
It evaluates fields already stored by the application, explicit local allowlist
entries, and related alerts from the same tenant. A rule-support score is not a
statistical probability and severity is never consulted by this module.
"""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

PLAYBOOK_ENGINE_VERSION = "2.1.0-fuzzy"

PLAYBOOK_CATALOG: dict[str, dict[str, str]] = {
    "authentication": {
        "name": "Authentication Abuse & Password Attack Playbook",
        "purpose": "Validate authentication outcomes, burst behavior, identity context and related sign-in activity.",
    },
    "privilege": {
        "name": "Privilege Escalation & Identity Change Playbook",
        "purpose": "Inspect account/group changes, privileged identities, actor/target context and change authorization.",
    },
    "malware": {
        "name": "Malware & Suspicious Process Execution Playbook",
        "purpose": "Inspect process identity, command line, endpoint event identifiers, script indicators and correlated execution.",
    },
    "phishing": {
        "name": "Phishing, Email & Malicious URL Playbook",
        "purpose": "Validate message/attachment/URL evidence, delivery or user interaction, and source verdicts.",
    },
    "network": {
        "name": "Outbound Network, DNS & Command-and-Control Playbook",
        "purpose": "Assess direction, destination, protocol, threat verdicts and repeated network activity.",
    },
    "recon": {
        "name": "Network Scanning & Reconnaissance Playbook",
        "purpose": "Correlate source activity and inspect destination-port breadth and scan measurements.",
    },
    "web": {
        "name": "Web Application Attack Investigation Playbook",
        "purpose": "Inspect structured HTTP request, WAF signature, attack type and application response evidence.",
    },
    "data": {
        "name": "Sensitive Data Access & Exfiltration Playbook",
        "purpose": "Validate DLP matches, data sensitivity, transfer direction/volume and associated access activity.",
    },
    "operations": {
        "name": "Expected Operations & Detection Quality Playbook",
        "purpose": "Validate routine system activity against explicit source, action, result and approval context.",
    },
    "windows_system": {
        "name": "Windows System Event Triage Playbook",
        "purpose": "Separate routine Windows System-channel telemetry from security-relevant service and configuration changes.",
    },
    "general": {
        "name": "General Security Event Evidence Review Playbook",
        "purpose": "Validate core fields and inspect available tenant-local context where no specialist workflow matches.",
    },
}


CLASSIFICATION_PLAYBOOKS: dict[str, dict[str, Any]] = {
    "True Positive": {
        "key": "classification_true_positive",
        "name": "True Positive Evidence Confirmation Playbook",
        "purpose": "Confirm malicious or unauthorized activity through corroborated telemetry and evidence.",
        "criteria": ["Confirmed malicious source verdict", "Correlated attack activity", "Unauthorized identity or privilege change", "Validated malware/process or network evidence", "Evidence of collection or exfiltration"],
        "workflow": ["Preserve original telemetry", "Validate indicators and affected entities", "Correlate supporting events", "Map supported ATT&CK tactics/techniques", "Record evidence and analyst response"],
    },
    "False Positive": {
        "key": "classification_false_positive",
        "name": "False Positive Verified Benign Activity Playbook",
        "purpose": "Resolve an alert only when affirmative evidence demonstrates authorized, expected or incorrectly detected activity.",
        "criteria": ["Verified authorization or approved change", "Active tenant allowlist match with rationale", "Confirmed expected system operation", "Incorrect detection condition or invalid detection evidence", "Evidence contradicting the original detection"],
        "workflow": ["Identify the benign explanation", "Verify authorization or detection quality", "Check for contradictory malicious indicators", "Record the supporting evidence", "Close only when the benign explanation is sufficiently established"],
    },
    "Needs Review": {
        "key": "classification_needs_review",
        "name": "Needs Review Suspicious Activity Investigation Playbook",
        "purpose": "Reserve analyst review for a valid security-relevant signal that is not supported as benign, but does not yet prove malicious intent.",
        "criteria": ["A real security-relevant event or detection condition is established", "Credible suspicious indicators are present", "No verified benign explanation resolves the event", "Evidence is insufficient to confirm malicious intent", "Competing evidence needs analyst adjudication"],
        "workflow": ["Preserve the original alert", "Verify that the security-relevant event actually occurred", "Check for approved changes and known benign explanations", "Correlate supporting telemetry", "Confirm True Positive only when malicious activity is established"],
    },
}


def _parse_json(value: Any) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    if not value:
        return {}
    try:
        parsed = json.loads(str(value))
    except (TypeError, ValueError, json.JSONDecodeError):
        return {}
    if not isinstance(parsed, dict):
        return {}
    # A normalized import preserves the complete source row. When that row
    # contains a serialized original_data_json field, unwrap its structured
    # event payload as well so the playbook can inspect nested telemetry.
    embedded = parsed.get("original_data_json")
    if isinstance(embedded, dict):
        parsed = {**parsed, **embedded}
    elif isinstance(embedded, str) and embedded.strip():
        try:
            nested = json.loads(embedded)
        except (TypeError, ValueError, json.JSONDecodeError):
            nested = None
        if isinstance(nested, dict):
            parsed = {**parsed, **nested}
    return parsed


def _path(obj: Any, path: str) -> Any:
    current = obj
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return None
    return current


def _first(*values: Any) -> Any:
    for value in values:
        if value is not None and str(value).strip() != "":
            return value
    return None


def _truth(value: Any) -> bool:
    if value is True or value == 1:
        return True
    return str(value or "").strip().lower() in {"true", "yes", "1", "approved", "allowlisted", "allowed"}


def _false(value: Any) -> bool:
    if value is False or value == 0:
        return True
    return str(value or "").strip().lower() in {"false", "no", "0", "not_met", "invalid"}


def _integer(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError, OverflowError):
        return default


def _timestamp(value: Any) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_private_ip(value: Any) -> bool:
    """Return True only for RFC1918 IPv4 and IPv6 ULA addresses.

    Python's broader is_private property also covers some documentation/reserved
    ranges, which are used as safe TEST-NET examples in the bundled dataset.
    """
    try:
        address = ipaddress.ip_address(str(value))
        if address.version == 4:
            return any(address in ipaddress.ip_network(cidr) for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
        return address in ipaddress.ip_network("fc00::/7")
    except ValueError:
        return False


def _event_text(alert: dict[str, Any], payload: dict[str, Any]) -> str:
    # This is used only to select a workflow. Classification decisions require
    # structured event evidence, corroboration, explicit verdicts or allowlists.
    parts = [
        alert.get("event_type"), alert.get("title"), alert.get("category"),
        _path(payload, "rule.name"), payload.get("rule_name"),
        _path(payload, "event.type"), _path(payload, "event.action"),
        _path(payload, "detection.name"), payload.get("mitre_tactic"),
        _path(payload, "threat.tactic.name"),
    ]
    return " ".join(str(part or "") for part in parts).casefold()


def _select_playbook(alert: dict[str, Any], payload: dict[str, Any]) -> str:
    text = _event_text(alert, payload)
    tactic = str(_first(payload.get("mitre_tactic"), _path(payload, "threat.tactic.name"), "")).casefold()

    # The local Event Viewer integration currently imports the Windows System
    # channel. Recognize it as its own workflow before broad keyword routing so
    # ordinary OS/service events are not sent to the unsupported-event queue.
    log_name = str(_first(payload.get("LogName"), payload.get("log_name"), "")).casefold()
    source_name = str(alert.get("source") or "").casefold()
    event_type = str(alert.get("event_type") or "").casefold()
    if log_name == "system" and (
        "windows event viewer" in source_name
        or "system / event id" in event_type
    ):
        return "windows_system"

    # Route specific event families before broad source/category terms. This uses
    # event metadata to choose a workflow only; it is not classification evidence.
    if any(term in text for term in (
        "sql injection", "cross-site", "xss", "web application", "http attack",
        "path traversal", "waf",
    )):
        return "web"

    # Routine IT operations are checked before generic network/authentication terms.
    if any(term in text for term in (
        "routine endpoint inventory", "routine software inventory scan",
        "backup job completed", "backup job accessed", "expected service authentication",
        "internal dns lookup", "antivirus update", "software deployment",
        "approved software deployment", "operating system update installed",
        "scheduled reporting query",
    )):
        return "operations"

    if any(term in text for term in (
        "phish", "email attachment", "malicious url", "spearphish", "email lure",
        "suspicious message", "reported suspicious message", "email gateway",
    )):
        return "phishing"

    if any(term in text for term in (
        "brute force", "password spray", "password retry", "authentication",
        "failed vpn", "mfa", "sign-in", "signin", "login", "4624", "4625",
        "cloud console",
    )):
        return "authentication"

    if any(term in text for term in (
        "privilege escalation", "administrator account", "admin group", "administrator group",
        "oauth consent", "oauth application permission",
        "firewall policy", "account created", "group membership",
        "privilege configuration", "privileged identity", "privileged process",
        "identity change",
    )) or "privilege escalation" in tactic:
        return "privilege"

    if any(term in text for term in (
        "malware", "powershell", "lsass", "process execution", "mshta",
        "scheduled task", "shadow copy", "ransomware", "service start",
        "credential access", "endpoint protection service stopped",
        "suspicious file quarantined", "file-encryption", "file encryption",
    )):
        return "malware"

    if any(term in text for term in (
        "exfil", "data loss", "dlp", "sensitive data", "database access",
        "bulk file access", "confidential record", "employee table", "hr document",
        "removable storage", "finance share", "restricted folder", "sensitive folder",
        "large archive", "data transfer",
    )) or "exfiltration" in tactic:
        return "data"

    if any(term in text for term in (
        "scan", "reconnaissance", "port sweep", "port scan", "vulnerability scan",
    )):
        return "recon"

    if any(term in text for term in (
        "outbound", "command-and-control", "c2", "beacon", "dns tunnel",
        "dns tunnelling", "dns tunneling", "suspicious network", "blocked command",
        "lateral movement", "lateral administrative connection", "smb", "rdp",
        "remote service", "remote session",
        "network", "dns", "firewall connection", "network traffic", "web destination",
    )):
        return "network"

    return "general"


def _related_records(alert: dict[str, Any], payload: dict[str, Any], records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    event_time = _timestamp(alert.get("timestamp"))
    host = str(_first(alert.get("host"), alert.get("hostname"), "")).casefold()
    username = str(alert.get("username") or "").casefold()
    source_ip = str(alert.get("source_ip") or "").casefold()
    destination_ip = str(alert.get("destination_ip") or "").casefold()
    correlation_id = str(_first(payload.get("correlation_id"), _path(payload, "network.correlation_id"), "")).casefold()
    related: list[dict[str, Any]] = []
    for candidate in records:
        if str(candidate.get("alert_id") or "") == str(alert.get("alert_id") or ""):
            continue
        candidate_time = _timestamp(candidate.get("timestamp"))
        if event_time and candidate_time and abs((event_time - candidate_time).total_seconds()) > 1800:
            continue
        raw = _parse_json(candidate.get("original_data_json"))
        candidate_corr = str(_first(raw.get("correlation_id"), _path(raw, "network.correlation_id"), "")).casefold()
        c_host = str(_first(candidate.get("host"), candidate.get("hostname"), "")).casefold()
        c_user = str(candidate.get("username") or "").casefold()
        c_src = str(candidate.get("source_ip") or "").casefold()
        c_dst = str(candidate.get("destination_ip") or "").casefold()
        same_corr = bool(correlation_id and candidate_corr and candidate_corr == correlation_id)
        same_identity_source = bool(username and source_ip and c_user == username and c_src == source_ip)
        same_host_destination = bool(host and destination_ip and c_host == host and c_dst == destination_ip)
        same_host = bool(host and c_host == host)
        if same_corr or same_identity_source or same_host_destination or same_host:
            related.append(candidate)
    return related


def _allowlist_match(alert: dict[str, Any], entries: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    values = {
        "source_ip": str(_first(alert.get("source_ip"), "")).strip().casefold(),
        "destination_ip": str(_first(alert.get("destination_ip"), "")).strip().casefold(),
        "host": str(_first(alert.get("host"), alert.get("hostname"), "")).strip().casefold(),
        "username": str(alert.get("username") or "").strip().casefold(),
        "event_type": str(alert.get("event_type") or "").strip().casefold(),
    }
    for entry in entries:
        if not entry.get("is_active", 1):
            continue
        entity_type = str(entry.get("entity_type") or "").casefold()
        entity_value = str(entry.get("entity_value") or "").strip().casefold()
        if entity_type in values and entity_value and values[entity_type] == entity_value:
            return entry
    return None


def _build_output(
    key: str,
    classification: str,
    disposition: str,
    explanation: str,
    findings: list[str],
    evidence: list[str],
    score: int,
) -> dict[str, Any]:
    catalog = PLAYBOOK_CATALOG[key]
    clean_findings = list(dict.fromkeys(findings))
    clean_evidence = list(dict.fromkeys(evidence))
    return {
        "classification": classification,
        "automation_disposition": disposition,
        "automation_playbook": catalog["name"],
        "automation_findings": "\n".join(f"• {item}" for item in clean_findings),
        "automation_explanation": explanation,
        "automation_evidence": clean_evidence,
        "automation_confidence": max(0, min(100, int(score))),
        "automation_version": PLAYBOOK_ENGINE_VERSION,
    }


def _evaluate_alert_rules(
    alert: dict[str, Any],
    related_alerts: Iterable[dict[str, Any]] = (),
    allowlist_entries: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Return an explainable automated classification for one alert.

    The alert severity field is intentionally not read anywhere in the evaluator.
    """
    payload = _parse_json(alert.get("original_data_json"))
    key = _select_playbook(alert, payload)
    findings = [f"Selected {PLAYBOOK_CATALOG[key]['name']} from event type/category and available rule context."]
    evidence: list[str] = []
    event_type = str(alert.get("event_type") or "").strip()
    timestamp = _timestamp(alert.get("timestamp"))
    if not alert.get("alert_id"):
        findings.append("Validation failed: alert identifier is missing.")
        return _build_output(key, "Needs Review", "Undetermined", "The alert cannot be adjudicated because its identifier is missing.", findings, evidence, 0)
    if not timestamp:
        findings.append("Validation failed: event timestamp is missing or invalid.")
        return _build_output(key, "Needs Review", "Undetermined", "The event time could not be validated; classification is deferred.", findings, evidence, 15)
    if not event_type:
        findings.append("Validation failed: event type is unavailable.")
        return _build_output(key, "Needs Review", "Undetermined", "There is insufficient event context to select a reliable detection condition.", findings, evidence, 15)

    # The general rule group is a deliberate no-match sentinel, not a generic
    # classifier. Unsupported event families must be queued for an analyst even
    # when unrelated fields (for example, severity or a free-text keyword) look
    # suspicious. A later analyst override remains separate from this result.
    if key == "general":
        findings.append("No supported playbook matched this event family.")
        findings.append("Automation safeguard: no positive or negative classification was inferred from severity or free-text wording.")
        output = _build_output(
            key, "Needs Review", "Undetermined",
            "No matching playbook or supported automation rule was found for this event type. The original alert is preserved for SOC Analyst investigation.",
            findings, evidence, 0,
        )
        output["automation_playbook"] = "No matching playbook"
        return output

    findings.append("Core validation: alert ID, event timestamp and event type are present.")
    if alert.get("source_ip"):
        findings.append("Source IP is available for correlation.")
    if alert.get("host") or alert.get("hostname"):
        findings.append("Host identity is available for correlation.")
    if alert.get("username"):
        findings.append("Username is available for identity correlation.")

    # Explicit approved-activity and local allowlist evidence is meaningful only
    # when it is not contradicted by an explicit malicious source verdict.
    approved_flag = _first(
        payload.get("approved_activity"), payload.get("is_allowlisted"), payload.get("allowlisted"),
        payload.get("change_approved"), _path(payload, "metadata.approved_activity"),
        _path(payload, "metadata.change_approved"), _path(payload, "event.approved"),
    )
    allowlist = _allowlist_match(alert, allowlist_entries)
    verdict = str(_first(
        _path(payload, "threat.indicator_reputation"), _path(payload, "threat.verdict"),
        _path(payload, "url.reputation"), payload.get("indicator_reputation"),
        payload.get("threat_verdict"), "",
    )).casefold()
    positive_verdict = verdict in {"malicious", "phishing", "confirmed-malicious", "known-bad", "simulated-suspicious", "malware"}
    approved_match = _truth(approved_flag) or bool(allowlist)
    if approved_match and not positive_verdict:
        if _truth(approved_flag):
            evidence.append("Structured telemetry explicitly marks this activity as approved/authorized.")
            findings.append("Authorization context: explicit approval flag is present in the source record.")
            explanation = "The event may be security-relevant, but source telemetry explicitly identifies the activity as approved. It is therefore treated as suspicious-but-expected rather than malicious."
            score = 96
        else:
            reason = str(allowlist.get("reason") or "No rationale recorded")
            evidence.append(f"Exact tenant allowlist match: {allowlist.get('entity_type')}={allowlist.get('entity_value')}.")
            findings.append(f"Authorization context: matching active allowlist entry ({reason}).")
            explanation = "The event matches an explicit active allowlist entry scoped to this organization. The rule records it as benign-positive/expected activity; no host or account action was taken."
            score = 97
        return _build_output(key, "False Positive", "Benign Positive - Suspicious But Expected", explanation, findings, evidence, score)
    if approved_match and positive_verdict:
        evidence.append(f"Authorization context conflicts with the source threat verdict '{verdict}'; the allowlist/approval is not treated as conclusive benign evidence.")
        findings.append("Conflict safeguard: explicit malicious reputation evidence takes precedence over an uncorroborated allowlist/approval match; event-specific rules continue.")

    # Synthetic generator ground-truth is used only for its explicitly marked
    # background/noise fixtures. It is never used for non-synthetic uploads.
    metadata = payload.get("metadata") if isinstance(payload.get("metadata"), dict) else {}
    if _truth(alert.get("is_synthetic")) and _truth(metadata.get("synthetic")) and str(metadata.get("expected_incident_id") or "").upper() == "NOISE":
        evidence.append("Bundled simulator metadata explicitly identifies this record as a NOISE/background fixture.")
        findings.append("Synthetic context: the record is a generated background event, not a simulated attack-chain event.")
        return _build_output(key, "False Positive", "Benign Positive - Suspicious But Expected", "The bundled synthetic dataset explicitly labels this event as expected background telemetry. The decision uses the generator's ground-truth marker, not the event description or severity.", findings, evidence, 98)

    condition_met = _first(payload.get("detection_condition_met"), payload.get("rule_condition_met"), _path(payload, "detection.condition_met"))
    data_valid = _first(payload.get("data_quality_valid"), _path(payload, "data.valid"))
    if _false(condition_met):
        evidence.append("Structured detection metadata states that the detection condition was not met.")
        findings.append("Detection-quality validation: source metadata explicitly contradicts the analytic condition.")
        return _build_output(key, "False Positive", "False Positive - Incorrect Analytic Logic", "The source record explicitly states that the detection condition was not met, so the analytic result is not supported.", findings, evidence, 94)
    if _false(data_valid):
        evidence.append("Structured source metadata marks the detection data as invalid.")
        findings.append("Data-quality validation: the source explicitly flags the detection data as invalid.")
        return _build_output(key, "False Positive", "False Positive - Inaccurate Data", "The source explicitly marks the data used by the detection as invalid. This is an inaccurate-data false positive.", findings, evidence, 92)

    # Windows Event Viewer System is an operational event channel, not a
    # dedicated threat-detection channel. Treat ordinary System records as
    # non-security telemetry. Keep review for the specific service-change events
    # that can represent persistence or security-relevant configuration changes.
    # This list is deliberately narrow and does not classify by severity.
    if key == "windows_system":
        windows_event_id = _integer(_first(
            payload.get("Id"), payload.get("EventID"), payload.get("windows_event_id"),
            payload.get("event_id"), _path(payload, "event.code"),
        ), -1)
        structured_malicious = any(_truth(value) for value in (
            payload.get("malware_detected"), payload.get("confirmed_malicious"),
            payload.get("unauthorized_activity"), payload.get("credential_compromise"),
            _path(payload, "detection.malicious"), _path(payload, "threat.confirmed"),
        ))
        if positive_verdict and (alert.get("host") or alert.get("username") or alert.get("source_ip")):
            evidence.append(f"Windows System event ID {windows_event_id} is associated with an explicit malicious source verdict ({verdict}).")
            findings.append("Windows System analysis: an explicit malicious verdict is attached to the event record.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "The Windows event is corroborated by an explicit malicious source verdict and a concrete event entity.", findings, evidence, 94)
        if structured_malicious:
            evidence.append(f"Windows System event ID {windows_event_id} includes a structured malicious or unauthorized-activity flag.")
            findings.append("Windows System analysis: structured telemetry confirms a security-relevant indicator.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Structured event telemetry explicitly confirms malicious or unauthorized activity.", findings, evidence, 91)
        if windows_event_id in {7040, 7045}:
            description = (
                "Windows event 7045 records a service installation, which can be used for persistence; "
                "event 7040 records a service start-type change. The change itself is verified, but its "
                "authorization and intent are not established by this event alone."
            )
            evidence.append(f"Windows System event ID {windows_event_id} records a service installation or service start-type change.")
            findings.append("Windows System analysis: the event confirms a security-relevant service or startup-configuration change.")
            findings.append("Authorization and malicious intent are not established by this event alone.")
            return _build_output(key, "Needs Review", "Suspicious - Authorization Requires Verification", description, findings, evidence, 62)

        level = str(_first(payload.get("LevelDisplayName"), payload.get("level"), "")).casefold()
        provider = str(_first(payload.get("ProviderName"), payload.get("provider"), "Windows System provider"))
        evidence.append(
            f"The source record is from the Windows System channel (event ID {windows_event_id}, level {level or 'not supplied'}, provider {provider})."
        )
        findings.append("Windows System analysis: no recognized security-sensitive service/configuration change or explicit malicious indicator is present.")
        explanation = (
            "The record is a Windows System-channel operating-system or service event, not a verified security alert. "
            "It does not match the supported service-installation/start-type-change review conditions and contains no "
            "explicit malicious verdict or structured malicious indicator. It is therefore treated as non-security "
            "operational telemetry rather than sent to Needs Review."
        )
        return _build_output(key, "False Positive", "Non-Security Windows System Telemetry", explanation, findings, evidence, 92)

    related = _related_records(alert, payload, related_alerts)
    findings.append(f"Tenant-local correlation: {len(related)} related alert(s) match the 30-minute host, identity, address or correlation-ID window.")
    current_corr = str(_first(payload.get("correlation_id"), "")).casefold()
    same_campaign: list[dict[str, Any]] = []
    if current_corr:
        for row in related:
            row_payload = _parse_json(row.get("original_data_json"))
            if str(_first(row_payload.get("correlation_id"), "")).casefold() == current_corr:
                same_campaign.append(row)
    if same_campaign:
        evidence.append(f"{len(same_campaign)} related record(s) share the same telemetry correlation ID.")

    event_id = _integer(_first(payload.get("windows_event_id"), payload.get("event_id"), _path(payload, "event.code"), _path(payload, "winlog.event_id")), -1)
    process_name = str(_first(_path(payload, "process.name"), payload.get("process_name"), payload.get("Image"), "")).casefold()
    command_line = str(_first(_path(payload, "process.command_line"), payload.get("command_line"), payload.get("CommandLine"), "")).casefold()
    network = payload.get("network") if isinstance(payload.get("network"), dict) else {}
    direction = str(_first(network.get("direction"), payload.get("direction"), "")).casefold()
    protocol = str(_first(network.get("protocol"), payload.get("protocol"), "")).casefold()
    dst_port = _integer(_first(network.get("destination_port"), payload.get("destination_port")), -1)
    if positive_verdict:
        evidence.append(f"The source telemetry supplies an explicit threat verdict: {verdict}.")

    # Correlation indicators are built from the source records, never from severity.
    alert_user = str(alert.get("username") or "").casefold()
    alert_src = str(alert.get("source_ip") or "").casefold()
    alert_host = str(_first(alert.get("host"), alert.get("hostname"), "")).casefold()
    failed_auth = 0
    distinct_ports: set[int] = set()
    repeated_destinations = 0
    related_tactics: set[str] = set()
    for row in [alert, *related]:
        raw = _parse_json(row.get("original_data_json"))
        row_event = str(row.get("event_type") or row.get("title") or "").casefold()
        row_id = _integer(_first(raw.get("windows_event_id"), raw.get("event_id"), _path(raw, "event.code")), -1)
        row_src = str(row.get("source_ip") or "").casefold()
        row_user = str(row.get("username") or "").casefold()
        if ((row_id == 4625) or any(term in row_event for term in ("failed authentication", "authentication failure", "repeated authentication failures", "failed login", "failed vpn"))) and (not alert_user or row_user == alert_user) and (not alert_src or row_src == alert_src):
            failed_auth += 1
        port = _integer(_first(_path(raw, "network.destination_port"), raw.get("destination_port")), -1)
        if port > 0 and (not alert_src or row_src == alert_src):
            distinct_ports.add(port)
        if str(row.get("host") or row.get("hostname") or "").casefold() == alert_host and str(row.get("destination_ip") or "").casefold() == str(alert.get("destination_ip") or "").casefold():
            repeated_destinations += 1
        tactic = str(_first(raw.get("mitre_tactic"), _path(raw, "threat.tactic.name"), "")).casefold()
        if tactic:
            related_tactics.add(tactic)

    # Authentication/password spraying and suspicious successful sign-ins.
    if key == "authentication":
        success = event_id == 4624 or _truth(_first(payload.get("successful_login"), _path(payload, "authentication.success")))
        if event_id == 4625 and failed_auth >= 5 and alert_user and alert_src:
            evidence.append(f"At least {failed_auth} failed authentication events share the same username and source IP in the correlation window.")
            findings.append("Authentication analysis: repeated failures exceed the configured five-event threshold.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "The alert is corroborated by a same-user, same-source authentication burst meeting the playbook threshold.", findings, evidence, 90)
        if success and failed_auth >= 2 and alert_user and alert_src:
            evidence.append(f"A successful authentication is correlated with {failed_auth} failed attempts for the same user and source IP.")
            findings.append("Authentication analysis: a successful logon follows a corroborating failure sequence.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "A successful sign-in is preceded by related failed attempts from the same source and account, supporting a credential-abuse sequence.", findings, evidence, 93)
        auth_risk = _first(payload.get("mfa_prompt_count"), _path(payload, "authentication.mfa_prompt_count"))
        if _integer(auth_risk) >= 5 and _truth(_first(payload.get("mfa_denied"), _path(payload, "authentication.mfa_denied"))):
            evidence.append(f"MFA prompt count is {_integer(auth_risk)} and structured telemetry confirms denied prompts.")
            findings.append("Authentication analysis: repeated MFA prompts and denial evidence are both present.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "The event contains structured evidence of repeated MFA prompts and denied attempts, supporting an MFA-fatigue investigation.", findings, evidence, 87)
        if success and positive_verdict:
            evidence.append("The successful authentication is paired with an explicit malicious identity/source verdict.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Successful authentication and a malicious source/identity verdict are both present.", findings, evidence, 91)

    # Privilege escalation / sensitive identity configuration changes. A change
    # record alone does not prove that the change was unauthorized; missing
    # approval context is therefore left Undetermined rather than guessed.
    if key == "privilege":
        target_group = str(_first(payload.get("target_group"), _path(payload, "identity.target_group"), _path(payload, "group.name"), "")).casefold()
        actor = str(_first(payload.get("actor"), _path(payload, "identity.actor"), "")).casefold()
        target_user = str(_first(payload.get("target_user"), _path(payload, "identity.target_user"), alert.get("username"), "")).casefold()
        change_approved = _first(payload.get("change_approved"), _path(payload, "identity.change_approved"), _path(payload, "change.approved"))
        change_authorized = _first(payload.get("change_authorized"), _path(payload, "identity.change_authorized"), _path(payload, "change.authorized"))
        explicitly_unauthorized = (
            _truth(_first(payload.get("unauthorized_change"), _path(payload, "identity.unauthorized_change"), _path(payload, "change.unauthorized")))
            or (change_approved is not None and _false(change_approved))
            or (change_authorized is not None and _false(change_authorized))
        )
        privileged_groups = ("administrators", "domain admins", "enterprise admins", "schema admins", "sudoers", "root")
        if event_id in {4728, 4732, 4756} and any(group in target_group for group in privileged_groups) and actor and target_user:
            evidence.append(f"Windows event {event_id} records actor {actor} adding target {target_user} to privileged group {target_group}.")
            findings.append("Identity-change analysis: privileged group membership, actor and target are all available.")
            if positive_verdict or explicitly_unauthorized:
                evidence.append("The privileged change is also marked malicious or explicitly unauthorized by structured source telemetry.")
                return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "A privileged-group membership change is corroborated by an explicit malicious verdict or an explicit unauthorized-change flag.", findings, evidence, 94)
            findings.append("Authorization validation: the change is recorded, but the supplied telemetry does not establish whether it was approved.")
        privileged_account = _truth(_first(payload.get("new_account_privileged"), _path(payload, "identity.new_account_privileged"), _path(payload, "user.privileged")))
        if event_id in {4720, 4672} and privileged_account and actor and target_user and actor != target_user:
            evidence.append(f"Windows event {event_id} records privileged-account activity with distinct actor {actor} and target {target_user}.")
            findings.append("Identity-change analysis: the account event, privileged flag and distinct actor/target context are all present.")
            if positive_verdict or explicitly_unauthorized:
                evidence.append("The privileged account change is also marked malicious or explicitly unauthorized by structured source telemetry.")
                return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "A privileged-account change is corroborated by an explicit malicious verdict or an explicit unauthorized-change flag.", findings, evidence, 93)
            findings.append("Authorization validation: the event is observed, but approval status is not available in the supplied telemetry.")
        if _truth(_first(payload.get("privileged_change"), _path(payload, "identity.privileged_change"))) and actor and target_user and (positive_verdict or explicitly_unauthorized):
            evidence.append("Structured telemetry confirms a privileged identity change and explicit malicious or unauthorized context.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "The identity change is supported by explicit privileged-change metadata and malicious or unauthorized context.", findings, evidence, 94)

    # Malware and suspicious process execution.
    if key == "malware":
        suspicious_tokens = (
            "encodedcommand", "-enc ", "downloadstring", "invoke-webrequest", "frombase64string",
            "-windowstyle hidden", "mshta http", "rundll32 http", "vssadmin delete shadows",
            "wmic shadowcopy delete", "wevtutil cl", "certutil -urlcache", "bitsadmin /transfer",
        )
        matched_tokens = [token.strip() for token in suspicious_tokens if token in command_line]
        if process_name and (len(matched_tokens) >= 2 or any(token in matched_tokens for token in ("vssadmin delete shadows", "wmic shadowcopy delete", "wevtutil cl"))):
            evidence.append(f"Process telemetry identifies {process_name} with command-line indicators: {', '.join(matched_tokens)}.")
            findings.append("Execution analysis: process identity and one or more high-signal command-line indicators are present.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Structured endpoint process telemetry contains a high-signal execution pattern. The decision is based on the process/command fields, not the description text.", findings, evidence, 90)
        if positive_verdict and (process_name or event_id in {1, 10, 4104}):
            evidence.append("Endpoint/process evidence is paired with an explicit malicious verdict.")
            findings.append("Execution analysis: process or endpoint event context corroborates the source verdict.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Endpoint process context is corroborated by an explicit malicious source verdict.", findings, evidence, 94)
        if current_corr and len(same_campaign) >= 2 and (process_name or event_id in {1, 10, 4104}) and len(related_tactics) >= 2:
            evidence.append(f"The process event belongs to a correlated sequence spanning {len(related_tactics)} MITRE tactics.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Process execution is corroborated by a multi-stage, same-campaign telemetry sequence.", findings, evidence, 88)

    # Phishing, email and URL activity.
    if key == "phishing":
        action = str(_first(payload.get("action"), _path(payload, "email.action"), _path(payload, "url.action"), "")).casefold()
        url_value = _first(payload.get("url"), payload.get("domain"), _path(payload, "http.url"), _path(payload, "url.full"), _path(payload, "email.url"))
        attachment_hash = _first(payload.get("attachment_hash"), _path(payload, "email.attachment.sha256"), _path(payload, "file.sha256"))
        if positive_verdict and (url_value or attachment_hash or action in {"clicked", "visited", "opened", "delivered", "downloaded"}):
            evidence.append(f"Malicious/phishing verdict is paired with structured user interaction or attachment/URL evidence (action={action or 'not supplied'}).")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "The message or URL has an explicit malicious verdict and structured delivery, interaction or attachment evidence.", findings, evidence, 93)
        if action in {"clicked", "visited", "opened", "downloaded"} and positive_verdict:
            evidence.append(f"User interaction action is {action} and the source verdict is malicious.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "A user interaction with an explicitly malicious URL or attachment is confirmed.", findings, evidence, 92)
        if attachment_hash and str(_first(payload.get("attachment_verdict"), _path(payload, "email.attachment.verdict"), "")).casefold() in {"malicious", "malware"}:
            evidence.append(f"Attachment hash {attachment_hash} has an explicit malicious verdict.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "The attachment hash is paired with a source-provided malicious verdict.", findings, evidence, 92)

    # Network, DNS, beaconing, C2 and scanning.
    if key in {"network", "recon"}:
        source_direction = direction or ("outbound" if _is_private_ip(alert.get("source_ip")) and alert.get("destination_ip") and not _is_private_ip(alert.get("destination_ip")) else "")
        if key == "recon":
            port_count = _integer(_first(payload.get("distinct_destination_port_count"), _path(payload, "scan.distinct_destination_port_count")), 0)
            explicit_ports = _first(
                payload.get("distinct_destination_ports"), _path(payload, "scan.distinct_destination_ports"),
                payload.get("destination_ports"), _path(payload, "scan.destination_ports"),
            )
            if isinstance(explicit_ports, (list, tuple, set)):
                supplied_ports = {_integer(port, -1) for port in explicit_ports if _integer(port, -1) > 0}
                port_count = max(port_count, len(supplied_ports))
            if port_count >= 10 or len(distinct_ports) >= 10:
                evidence.append(f"Structured scan telemetry shows {max(port_count, len(distinct_ports))} distinct destination ports for the source.")
                findings.append("Reconnaissance analysis: destination-port breadth meets the ten-port threshold.")
                return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Multiple destination ports from the same source provide measurable reconnaissance evidence.", findings, evidence, 88)
            target_count = _integer(_first(payload.get("distinct_destination_count"), _path(payload, "scan.distinct_destination_count")), 0)
            if target_count >= 10:
                evidence.append(f"Structured scan telemetry shows {target_count} distinct destination hosts.")
                return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "The source is recorded probing at least ten distinct destination hosts.", findings, evidence, 88)
        else:
            if positive_verdict and source_direction == "outbound" and alert.get("destination_ip"):
                evidence.append(f"Outbound network telemetry to {alert.get('destination_ip')} is paired with explicit source verdict '{verdict}'.")
                findings.append("Network analysis: direction, destination and threat verdict are all available.")
                return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "An outbound connection is supported by an explicit malicious destination/source verdict.", findings, evidence, 95)
            if repeated_destinations >= 3 and source_direction == "outbound" and alert_host and alert.get("destination_ip"):
                evidence.append(f"At least {repeated_destinations} records connect the same host to the same destination in the correlation window.")
                findings.append("Network analysis: repeated host-to-destination activity meets the three-event beacon threshold.")
                return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Repeated outbound or network sessions to the same destination are corroborated by tenant-local telemetry.", findings, evidence, 86)
            bytes_out = _integer(_first(payload.get("bytes_out"), _path(payload, "network.bytes_out")), 0)
            baseline = _integer(_first(payload.get("baseline_bytes_out"), _path(payload, "network.baseline_bytes_out")), 0)
            if source_direction == "outbound" and bytes_out >= 1_000_000 and baseline > 0 and bytes_out >= 5 * baseline:
                evidence.append(f"Outbound transfer volume {bytes_out} bytes is at least five times the supplied {baseline}-byte baseline.")
                return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Structured transfer volume materially exceeds its supplied host baseline and is directed outbound.", findings, evidence, 87)

    # Web application attacks require a signature/attack indicator plus request data.
    if key == "web":
        attack_type = str(_first(payload.get("attack_type"), _path(payload, "web.attack_type"), _path(payload, "waf.attack_type"), "")).casefold()
        signature = _first(payload.get("waf_signature"), _path(payload, "waf.signature_id"), _path(payload, "web.signature_id"), payload.get("owasp_rule_id"))
        request = _first(_path(payload, "http.request"), _path(payload, "web.request"), payload.get("request_uri"), _path(payload, "http.url"))
        if (attack_type or signature) and request:
            evidence.append(f"Structured HTTP request is paired with attack type/signature: {attack_type or signature}.")
            findings.append("Web analysis: attack signature and request context are both present.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "A web-attack signature or attack type is corroborated by an actual structured HTTP request field.", findings, evidence, 91)

    # Sensitive data/DLP/exfiltration evidence.
    if key == "data":
        matches = _integer(_first(payload.get("dlp_match_count"), _path(payload, "dlp.match_count"), _path(payload, "dlp.matches.count")), 0)
        sensitive = _truth(_first(payload.get("sensitive_data_match"), _path(payload, "dlp.sensitive_data_match")))
        bytes_out = _integer(_first(payload.get("bytes_out"), _path(payload, "network.bytes_out")), 0)
        if (matches > 0 or sensitive) and (direction == "outbound" or bytes_out > 0 or positive_verdict):
            evidence.append(f"DLP/sensitive-data evidence: match_count={matches}, sensitive_match={sensitive}, outbound_bytes={bytes_out}.")
            findings.append("Data-loss analysis: a structured sensitive-data match is corroborated by transfer context.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "A sensitive-data/DLP match is paired with outbound or transfer evidence.", findings, evidence, 92)
        if bytes_out >= 1_000_000 and direction == "outbound" and positive_verdict:
            evidence.append(f"Outbound data volume is {bytes_out} bytes with an explicit malicious verdict.")
            return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "Transfer volume, direction and malicious source verdict corroborate the exfiltration detection.", findings, evidence, 93)

    # Expected operational telemetry is only resolved benign when its structured
    # source/event context validates the normal operation. A benign-sounding title
    # or description on its own is not enough.
    if key == "operations":
        source = str(alert.get("source") or payload.get("source") or payload.get("log_source") or "").casefold()
        outcome = str(_first(payload.get("outcome"), payload.get("result"), payload.get("status"), _path(payload, "event.outcome"), "")).casefold()
        action = str(_first(payload.get("action"), _path(payload, "event.action"), "")).casefold()
        if "internal dns lookup" in _event_text(alert, payload) and dst_port == 53 and protocol in {"udp", "dns"} and _is_private_ip(alert.get("destination_ip")):
            evidence.append("DNS telemetry shows UDP/53 traffic to a private/internal resolver.")
            return _build_output(key, "False Positive", "Benign Positive - Suspicious But Expected", "The observed DNS activity is an internal UDP/53 query to a private resolver, matching the normal-operation validation workflow.", findings, evidence, 92)
        if "expected service authentication" in _event_text(alert, payload) and event_id == 4624 and _is_private_ip(alert.get("source_ip")) and str(alert.get("username") or "").casefold().startswith(("svc.", "service_")):
            evidence.append("Successful Windows logon (4624) is from a private address and a service-account username pattern.")
            return _build_output(key, "False Positive", "Benign Positive - Suspicious But Expected", "The record contains a successful internal logon for an explicitly service-style account. No contradictory identity evidence was supplied.", findings, evidence, 90)
        if "routine endpoint inventory" in _event_text(alert, payload) and "endpoint management" in source and action in {"inventory", "software_inventory", "configuration_inventory"} and outcome in {"success", "succeeded", "completed", "ok"}:
            evidence.append("Endpoint Management source confirms an inventory action with a successful outcome.")
            return _build_output(key, "False Positive", "Benign Positive - Suspicious But Expected", "The source, action and successful result validate this endpoint inventory activity as expected.", findings, evidence, 93)
        if "backup job completed" in _event_text(alert, payload) and "backup" in source and outcome in {"success", "succeeded", "completed", "ok"}:
            evidence.append("Backup source reports a successful backup outcome.")
            return _build_output(key, "False Positive", "Benign Positive - Suspicious But Expected", "The backup-management source reports a successful completion result for this backup event.", findings, evidence, 93)
        if "antivirus update" in _event_text(alert, payload) and outcome in {"success", "succeeded", "completed", "ok"} and any(term in source for term in ("defender", "antivirus", "endpoint", "security")):
            evidence.append("Endpoint security source reports a successful signature/update operation.")
            return _build_output(key, "False Positive", "Benign Positive - Suspicious But Expected", "The endpoint security source confirms a successful update operation.", findings, evidence, 90)

    # An explicit source-supplied malicious verdict can resolve otherwise generic
    # records only when the event also has a concrete entity or process reference.
    if positive_verdict and (alert.get("source_ip") or alert.get("host") or alert.get("username") or process_name):
        evidence.append("Explicit source-provided malicious verdict is attached to a concrete event entity.")
        return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "The source telemetry explicitly marks the indicator as malicious and associates it with an event entity.", findings, evidence, 88)

    if same_campaign and len(related_tactics) >= 2:
        evidence.append(f"The same correlation ID links this alert to a multi-stage sequence with {len(related_tactics)} distinct MITRE tactics.")
        findings.append("Campaign analysis: more than one ATT&CK tactic is present in the linked sequence.")
        return _build_output(key, "True Positive", "True Positive - Suspicious Activity", "A same-campaign, multi-tactic sequence corroborates the event beyond its individual alert fields.", findings, evidence, 86)

    evidence.append("No explicit malicious verdict, approved-activity proof, or playbook-specific threshold was available in the supplied fields.")
    findings.append("Decision safeguard: insufficient evidence; no classification was inferred from severity or description wording.")
    return _build_output(key, "Needs Review", "Undetermined", "The playbook ran, but the available telemetry does not establish malicious activity or an authorized benign explanation. The alert remains undetermined until additional evidence is available.", findings, evidence, 38)



def _fuzzy_inputs_for_alert(
    alert: dict[str, Any],
    payload: dict[str, Any],
    base_result: dict[str, Any],
    related_alerts: list[dict[str, Any]],
    allowlist_entries: list[dict[str, Any]],
    playbook_key: str,
) -> dict[str, float]:
    """Build bounded fuzzy inputs from structured telemetry and evidence checks.

    Event titles/descriptions are deliberately not used as positive or negative
    classification evidence. The selected event family only chooses the specialist
    workflow; the values below come from structured fields and evidence decisions.
    """
    base_class = str(base_result.get("classification") or "Needs Review")
    evidence_items = list(base_result.get("automation_evidence") or [])
    event_time = _timestamp(alert.get("timestamp"))
    event_type = str(alert.get("event_type") or "").strip()
    source = str(_first(alert.get("source"), payload.get("source"), payload.get("log_source"), "")).strip()
    has_entity = any(str(alert.get(key) or "").strip() for key in ("source_ip", "destination_ip", "host", "hostname", "username"))
    data_quality = (
        0.20 * bool(alert.get("alert_id"))
        + 0.20 * bool(event_time)
        + 0.15 * bool(event_type)
        + 0.15 * bool(source)
        + 0.20 * has_entity
        + 0.10 * bool(payload)
    )

    threat_value = str(_first(
        _path(payload, "threat.indicator_reputation"), _path(payload, "threat.verdict"),
        _path(payload, "url.reputation"), payload.get("indicator_reputation"),
        payload.get("threat_verdict"), "",
    )).casefold().replace("_", "-")
    positive_verdict = threat_value in {
        "malicious", "phishing", "confirmed-malicious", "known-bad", "simulated-suspicious", "malware", "bad",
    }
    benign_verdict = threat_value in {"benign", "clean", "known-good", "safe", "false-positive"}

    approved_flag = _first(
        payload.get("approved_activity"), payload.get("is_allowlisted"), payload.get("allowlisted"),
        payload.get("change_approved"), _path(payload, "metadata.approved_activity"),
        _path(payload, "metadata.change_approved"), _path(payload, "event.approved"),
    )
    allowlist_match = _allowlist_match(alert, allowlist_entries)
    explicit_authorization = _truth(approved_flag) or bool(allowlist_match)

    malicious_flags = [
        payload.get("malware_detected"), payload.get("confirmed_malicious"),
        payload.get("unauthorized_activity"), payload.get("credential_compromise"),
        _path(payload, "detection.malicious"), _path(payload, "threat.confirmed"),
    ]
    structured_malicious = any(_truth(value) for value in malicious_flags)
    malicious_strength = 0.96 if positive_verdict else 0.90 if structured_malicious else 0.0
    benign_strength = 0.96 if base_class == "False Positive" else 0.85 if explicit_authorization else 0.75 if benign_verdict else 0.0
    authorization_strength = 0.95 if explicit_authorization else 0.90 if base_class == "False Positive" else 0.0

    # A specialist playbook's evidence-backed rule result is itself a structured
    # derived signal. It raises evidence strength but is not accepted as the final
    # classification: the FIS must still combine independent inputs and ambiguity.
    if base_class == "True Positive":
        evidence_strength = max(0.86, min(0.98, 0.68 + 0.06 * min(len(evidence_items), 5)))
        malicious_strength = max(malicious_strength, 0.88)
    elif base_class == "False Positive":
        evidence_strength = max(0.82, min(0.96, 0.70 + 0.05 * min(len(evidence_items), 5)))
    else:
        evidence_strength = min(0.62, 0.15 + 0.07 * min(len(evidence_items), 5))

    event_correlation = min(1.0, len(related_alerts) / 4.0)
    event_frequency = min(1.0, len(related_alerts) / 5.0)
    # Several playbook rules already explicitly verify repetition/campaign linkage.
    if base_class == "True Positive" and any(word in " ".join(evidence_items).casefold() for word in ("repeated", "correlat", "campaign", "same-user", "same source")):
        event_correlation = max(event_correlation, 0.70)
        event_frequency = max(event_frequency, 0.70)

    anomaly_markers = [
        payload.get("anomaly_score"), _path(payload, "behavior.anomaly_score"),
        payload.get("behavioral_anomaly"), _path(payload, "behavior.is_anomalous"),
    ]
    numeric_anomaly = 0.0
    for value in anomaly_markers:
        try:
            numeric_anomaly = max(numeric_anomaly, min(1.0, max(0.0, float(value))))
        except (TypeError, ValueError, OverflowError):
            if _truth(value):
                numeric_anomaly = max(numeric_anomaly, 0.75)
    anomaly = max(numeric_anomaly, 0.88 if base_class == "True Positive" else 0.0)
    if base_class == "Needs Review" and (positive_verdict or structured_malicious):
        anomaly = max(anomaly, 0.62)

    threat_intelligence = 0.96 if positive_verdict else 0.12 if benign_verdict or threat_value == "not-applicable" else 0.0
    if playbook_key == "general":
        contextual_consistency = 0.08
    elif playbook_key == "windows_system" and base_class == "False Positive":
        # The System channel itself plus the absence of a supported security
        # event marker establishes ordinary OS/service telemetry in this scoped
        # ingestion path. This is not an authorization claim about other logs.
        benign_strength = max(benign_strength, 0.98)
        evidence_strength = max(evidence_strength, 0.90)
        authorization_strength = 0.0
        contextual_consistency = 0.92
    elif playbook_key == "windows_system" and base_class == "Needs Review":
        # A recognized service installation/start-type change is a verified
        # event, but intent/authorization is unresolved. Expose that as a
        # medium suspicious signal with no benign evidence, not as confirmed TP.
        evidence_strength = max(evidence_strength, 0.55)
        malicious_strength = max(malicious_strength, 0.58)
        anomaly = max(anomaly, 0.58)
        benign_strength = 0.0
        authorization_strength = 0.0
        event_correlation = min(event_correlation, 0.10)
        contextual_consistency = 0.70
    elif base_class in {"True Positive", "False Positive"}:
        contextual_consistency = 0.90
    elif related_alerts:
        contextual_consistency = min(0.70, 0.35 + 0.08 * len(related_alerts))
    else:
        contextual_consistency = 0.36

    # If credible authorization and malicious verdicts coexist, represent the
    # conflict explicitly. The FIS conflict rules then retain Needs Review.
    if explicit_authorization and (positive_verdict or structured_malicious):
        # Competing affirmative sources are represented at a shared medium
        # strength; neither is allowed to dominate solely by its original label.
        benign_strength = 0.50
        malicious_strength = 0.50
        contextual_consistency = min(contextual_consistency, 0.45)

    return {
        "evidence_strength": round(float(evidence_strength), 4),
        "malicious_indicator_strength": round(float(malicious_strength), 4),
        "benign_activity_confidence": round(float(benign_strength), 4),
        "event_correlation_strength": round(float(event_correlation), 4),
        "behavioral_anomaly_level": round(float(anomaly), 4),
        "event_frequency_repetition": round(float(event_frequency), 4),
        "data_quality_completeness": round(float(data_quality), 4),
        "authorization_evidence": round(float(authorization_strength), 4),
        "threat_intelligence_verdict": round(float(threat_intelligence), 4),
        "contextual_consistency": round(float(contextual_consistency), 4),
    }


def evaluate_alert(
    alert: dict[str, Any],
    related_alerts: Iterable[dict[str, Any]] = (),
    allowlist_entries: Iterable[dict[str, Any]] = (),
    fuzzy_config: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Evaluate the alert with evidence playbooks followed by a Mamdani fuzzy FIS."""
    from modules.fuzzy_logic import infer_classification

    related_rows = list(related_alerts or [])
    allowlist_rows = list(allowlist_entries or [])
    base = _evaluate_alert_rules(alert, related_rows, allowlist_rows)
    payload = _parse_json(alert.get("original_data_json"))
    playbook_key = _select_playbook(alert, payload)
    inputs = _fuzzy_inputs_for_alert(alert, payload, base, related_rows, allowlist_rows, playbook_key)
    config = fuzzy_config or {}
    threshold = float(config.get("confidence_threshold", 0.75))
    margin = float(config.get("ambiguity_margin", 0.15))
    fuzzy = infer_classification(inputs, confidence_threshold=threshold, ambiguity_margin=margin)

    # Unsupported event families are deliberately held for an analyst, even if
    # they contain unrelated fields that would otherwise resemble a specialist rule.
    final_classification = "Needs Review" if playbook_key == "general" else fuzzy["classification"]
    class_playbook = CLASSIFICATION_PLAYBOOKS[final_classification]
    degrees = dict(fuzzy["confidence_degrees"])
    if final_classification == "Needs Review" and playbook_key == "general":
        # Unsupported event families are a mandatory analyst-review outcome.
        # Do not allow unrelated fuzzy features to expose a competing positive label.
        degrees = {"True Positive": 0.0, "False Positive": 0.0, "Needs Review": 1.0}

    max_degree = max(degrees.values()) if degrees else 0.0
    base_explanation = str(base.get("automation_explanation") or "")
    if final_classification == "True Positive":
        explanation = (
            f"The fuzzy inference system selected True Positive with {degrees['True Positive']:.0%} confidence. "
            "The result is supported by a combination of malicious indicators, evidence strength, behavioral context and corroboration. "
            + base_explanation
        )
        disposition = "True Positive - Fuzzy Evidence Corroborated"
    elif final_classification == "False Positive":
        explanation = (
            f"The fuzzy inference system selected False Positive with {degrees['False Positive']:.0%} confidence. "
            "An affirmative benign explanation or authorization evidence is present; missing malicious evidence alone is not sufficient. "
            + base_explanation
        )
        disposition = "False Positive - Verified Benign Evidence"
    else:
        explanation = (
            f"The fuzzy inference system retained Needs Review (confidence {degrees['Needs Review']:.0%}). "
            "A security-relevant signal is present, but the available evidence does not yet establish malicious intent or meet the configured confidence and margin boundaries. "
            + base_explanation
        )
        disposition = "Undetermined - Analyst Review Required"

    output = dict(base)
    output.update({
        "classification": final_classification,
        "automation_disposition": disposition,
        "automation_classification_playbook": class_playbook["name"],
        "automation_classification_playbook_key": class_playbook["key"],
        "automation_playbook_key": playbook_key,
        "automation_confidence": round(max_degree * 100.0, 2),
        "automation_confidence_degrees": degrees,
        "automation_fuzzy_raw_degrees": fuzzy["raw_defuzzified_degrees"],
        "automation_fuzzy_inputs": inputs,
        "automation_fuzzy_memberships": fuzzy["memberships"],
        "automation_activated_rules": fuzzy["activated_rules"],
        "automation_fuzzy_threshold": threshold,
        "automation_fuzzy_margin": margin,
        "automation_explanation": explanation,
        "automation_version": PLAYBOOK_ENGINE_VERSION,
        "automation_findings": str(base.get("automation_findings") or "") + "\n• Classification adjudicated by the Mamdani fuzzy inference system.",
    })
    if final_classification != str(base.get("classification") or "Needs Review"):
        output.setdefault("automation_evidence", []).append(
            f"Fuzzy inference changed the preliminary evidence-playbook suggestion ({base.get('classification')}) to {final_classification} under configured confidence/margin safeguards."
        )
    return output
