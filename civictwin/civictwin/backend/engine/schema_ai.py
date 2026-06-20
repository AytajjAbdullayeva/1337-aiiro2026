"""AI-assisted schema-evolution parser.

Maps renamed / evolved vendor fields (device->device_id, level->severity,
evidence.fc->data.function_code, ...) onto a canonical Event without any
hand-written regex parsers.
"""
from __future__ import annotations
from typing import Any
from engine.models import Event, clamp_severity

TOP_LEVEL_ALIASES = {
    "device_id": ["device_id", "device", "asset", "asset_id", "node", "node_id"],
    "event_type": ["event_type", "event", "type", "event_name", "event_code", "category"],
    "severity": ["severity", "level", "risk", "priority", "impact"],
    "source": ["source", "origin", "collector", "adapter", "module"],
    "message": ["message", "msg", "description", "summary", "text"],
}
DATA_ALIASES = {
    "src_ip": ["src_ip", "source_ip", "source_address", "client_ip", "remote_ip"],
    "dst_ip": ["dst_ip", "destination_ip", "destination_address", "server_ip", "target_ip"],
    "function_code": ["function_code", "modbus_function", "fc"],
    "function_name": ["function_name", "modbus_function_name"],
    "register": ["register", "register_address", "holding_register"],
    "parameter": ["parameter", "process_parameter", "tag", "point", "process_tag"],
    "old_value": ["old_value", "previous_value", "before"],
    "new_value": ["new_value", "current_value", "after"],
    "authorized": ["authorized", "is_authorized", "auth_status", "authorization_status"],
    "last_seen_sec_ago": ["last_seen_sec_ago", "seconds_since_last_seen", "missing_for_seconds"],
    "expected_interval_sec": ["expected_interval_sec", "heartbeat_interval_seconds", "expected_heartbeat_seconds"],
    "possible_evasion": ["possible_evasion", "evasion_suspected", "suppression_suspected"],
    "firmware_hash": ["firmware_hash", "fw_hash"],
    "domain": ["domain", "host", "fqdn"],
}
EVENT_TYPE_ALIASES = {
    "control_command_write": "modbus_write",
    "modbus_register_write": "modbus_write",
    "write_single_register": "modbus_write",
    "telemetry_suppression": "heartbeat_missing",
    "telemetry_suppression_candidate": "heartbeat_missing",
}


def _find_first(payload, aliases):
    for key in aliases:
        if isinstance(payload, dict) and key in payload:
            return key, payload[key]
    return None, None


def _normalize_event_type(value):
    et = str(value or "unknown_event").strip()
    return EVENT_TYPE_ALIASES.get(et, et)


def _normalize_source(value):
    src = str(value or "unknown").strip()
    return "modbus" if src.startswith("modbus_adapter") else src


def _normalize_authorized(value):
    if isinstance(value, str):
        low = value.lower().strip()
        if low in {"unauthorized", "not_authorized", "false", "denied", "blocked"}:
            return False
        if low in {"authorized", "true", "allowed", "approved"}:
            return True
    return value


def _extract_nested(payload):
    for key in ["data", "details", "evidence", "attributes", "fields", "payload"]:
        if isinstance(payload.get(key), dict):
            return key, payload[key]
    return "data", {}


def _schema_paths(value, prefix=""):
    if isinstance(value, dict):
        out = []
        for k, v in value.items():
            p = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_schema_paths(v, p))
        return out or [prefix or "$ROOT"]
    return [prefix or "$ROOT"]


def normalize_event_payload(payload: dict):
    """Return (Event, parser_metadata)."""
    if not isinstance(payload, dict):
        raise ValueError("Event payload must be a JSON object")
    mapping, canonical = {}, {}
    for field, aliases in TOP_LEVEL_ALIASES.items():
        raw_key, value = _find_first(payload, aliases)
        if raw_key is not None:
            canonical[field] = value
            if raw_key != field:
                mapping[raw_key] = field

    container, evidence = _extract_nested(payload)
    data, data_mapping, mapped = {}, {}, set()
    for field, aliases in DATA_ALIASES.items():
        raw_key, value = _find_first(evidence, aliases)
        if raw_key is not None:
            if field == "authorized":
                value = _normalize_authorized(value)
            data[field] = value
            mapped.add(raw_key)
            src_p, tgt_p = f"{container}.{raw_key}", f"data.{field}"
            if src_p != tgt_p:
                data_mapping[src_p] = tgt_p
    for k, v in evidence.items():
        if k not in mapped and k not in data:
            data[k] = v

    parser = {
        "ai_parser": True,
        "parser_version": "auto-template-v3",
        "raw_container": container,
        "top_level_mappings": mapping,
        "data_mappings": data_mapping,
        "raw_schema_paths": _schema_paths(payload),
        "raw_payload_sample": payload,
    }
    data["_parser"] = parser
    event = Event(
        device_id=str(canonical.get("device_id") or "UNKNOWN-DEVICE"),
        event_type=_normalize_event_type(canonical.get("event_type")),
        severity=clamp_severity(canonical.get("severity")),
        source=_normalize_source(canonical.get("source")),
        message=str(canonical.get("message") or "AI parsed raw vendor log"),
        data=data,
    )
    return event, parser
