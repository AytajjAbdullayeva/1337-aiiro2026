"""Intelligent collector layer: schema evolution, semantic dedup, device trust.

Fully deterministic and offline. Schema field-rename suggestions use a
semantic alias dictionary (no external model required).
"""
from __future__ import annotations
import json
import re
from typing import Any
from engine.integrity import hash_json
from engine.store import LOCK, connect, insert_alert, now_iso

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HEX_RE = re.compile(r"\b[a-fA-F0-9]{8,}\b")
NUM_RE = re.compile(r"\b\d+(?:\.\d+)?\b")
SPACE_RE = re.compile(r"\s+")

SCHEMA_ALIAS_GROUPS = [
    ["device_id", "device", "asset"], ["event_type", "event", "type"],
    ["severity", "level", "risk"], ["source", "origin", "collector"],
    ["message", "msg", "description"],
    ["data.src_ip", "details.source_address", "evidence.client_ip"],
    ["data.dst_ip", "details.destination_address", "evidence.server_ip"],
    ["data.function_code", "details.modbus_function", "evidence.fc"],
    ["data.register", "details.register_address", "evidence.holding_register"],
    ["data.parameter", "details.process_parameter", "evidence.tag"],
    ["data.old_value", "details.previous_value", "evidence.before"],
    ["data.new_value", "details.current_value", "evidence.after"],
    ["data.authorized", "details.is_authorized", "evidence.auth_status"],
    ["data.last_seen_sec_ago", "details.seconds_since_last_seen"],
    ["data.expected_interval_sec", "details.heartbeat_interval_seconds"],
]


def flatten_schema(value, prefix="") -> dict:
    out = {}
    if isinstance(value, dict):
        if not value:
            out[prefix or "$ROOT"] = "object(empty)"
        for k, v in value.items():
            out.update(flatten_schema(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(value, list):
        out[prefix or "$ROOT"] = "array"
        if value:
            out.update(flatten_schema(value[0], f"{prefix}[]" if prefix else "[]"))
    elif value is None:
        out[prefix or "$ROOT"] = "null"
    elif isinstance(value, bool):
        out[prefix or "$ROOT"] = "bool"
    elif isinstance(value, int):
        out[prefix or "$ROOT"] = "int"
    elif isinstance(value, float):
        out[prefix or "$ROOT"] = "float"
    else:
        out[prefix or "$ROOT"] = "str"
    return out


def extract_event_schema(event) -> dict:
    parser = (event.data or {}).get("_parser") if isinstance(event.data, dict) else None
    if isinstance(parser, dict) and isinstance(parser.get("raw_payload_sample"), dict):
        return flatten_schema(parser["raw_payload_sample"])
    return flatten_schema({
        "device_id": event.device_id, "event_type": event.event_type, "severity": event.severity,
        "source": event.source, "message": event.message, "data": event.data or {}})


def suggest_alias_mappings(old_schema, new_schema, removed, added):
    out, rset, aset = [], set(removed), set(added)
    for group in SCHEMA_ALIAS_GROUPS:
        olds = [x for x in group if x in rset]
        news = [x for x in group if x in aset]
        for o in olds:
            for n in news:
                out.append({"old_field": o, "new_field": n, "old_type": old_schema.get(o),
                            "new_type": new_schema.get(n), "similarity": 0.97,
                            "method": "semantic_alias_ai"})
    return out


def diff_schema(old_schema, new_schema):
    ok, nk = set(old_schema), set(new_schema)
    added, removed = sorted(nk - ok), sorted(ok - nk)
    type_changed = sorted({k: {"old": old_schema[k], "new": new_schema[k]}
                           for k in ok & nk if old_schema[k] != new_schema[k]}.items())
    renames = suggest_alias_mappings(old_schema, new_schema, removed, added)
    for r in removed:
        for a in added:
            if old_schema.get(r) == new_schema.get(a):
                renames.append({"old_field": r, "new_field": a, "type": new_schema.get(a),
                                "method": "type_match_fallback"})
    seen, uniq = set(), []
    for it in renames:
        pair = (it.get("old_field"), it.get("new_field"))
        if pair not in seen:
            seen.add(pair)
            uniq.append(it)
    return {"added_fields": added, "removed_fields": removed,
            "type_changes": [{"field": k, **v} for k, v in type_changed],
            "rename_candidates": uniq[:10]}


def schema_drift_severity(changes):
    if changes.get("removed_fields") or changes.get("type_changes"):
        return "high"
    if len(changes.get("added_fields", [])) >= 3:
        return "medium"
    return "low" if changes.get("added_fields") else "info"


def register_schema_observation(event, evidence_event_id=None):
    schema = extract_event_schema(event)
    schema_hash = hash_json(schema)
    now = now_iso()
    with LOCK, connect() as conn:
        row = conn.execute("SELECT * FROM schema_templates WHERE source=? AND event_type=? "
                           "ORDER BY version DESC LIMIT 1", (event.source, event.event_type)).fetchone()
        if not row:
            conn.execute("INSERT INTO schema_templates(source, event_type, schema_hash, schema_json, "
                         "version, first_seen, last_seen) VALUES (?,?,?,?,1,?,?)",
                         (event.source, event.event_type, schema_hash, json.dumps(schema, sort_keys=True), now, now))
            return {"schema_status": "new_template", "schema_hash": schema_hash, "version": 1, "changes": None}
        if row["schema_hash"] == schema_hash:
            conn.execute("UPDATE schema_templates SET last_seen=? WHERE id=?", (now, row["id"]))
            return {"schema_status": "known", "schema_hash": schema_hash, "version": row["version"], "changes": None}
        old_schema = json.loads(row["schema_json"])
        changes = diff_schema(old_schema, schema)
        new_version = int(row["version"]) + 1
        parser = (event.data or {}).get("_parser") if isinstance(event.data, dict) else None
        suggested = {"source": event.source, "event_type": event.event_type, "version": new_version,
                     "schema_hash": schema_hash, "schema": schema,
                     "parser_mapping_suggestions": changes.get("rename_candidates", []),
                     "auto_parser_metadata": parser or {}}
        conn.execute("INSERT INTO schema_templates(source, event_type, schema_hash, schema_json, version, "
                     "first_seen, last_seen) VALUES (?,?,?,?,?,?,?)",
                     (event.source, event.event_type, schema_hash, json.dumps(schema, sort_keys=True),
                      new_version, now, now))
        conn.execute("INSERT INTO schema_drifts(timestamp, device_id, source, event_type, old_schema_hash, "
                     "new_schema_hash, changes_json, suggested_template_json, evidence_event_id) "
                     "VALUES (?,?,?,?,?,?,?,?,?)",
                     (now, event.device_id, event.source, event.event_type, row["schema_hash"], schema_hash,
                      json.dumps(changes, sort_keys=True), json.dumps(suggested, sort_keys=True), evidence_event_id))
    sev = schema_drift_severity(changes)
    insert_alert(event.device_id, "schema_evolution_detected", sev,
                 f"Log schema changed for {event.source}/{event.event_type}. Parser template v{new_version} suggested.",
                 evidence_event_id)
    return {"schema_status": "schema_drift", "schema_hash": schema_hash, "version": new_version,
            "changes": changes, "suggested_template": suggested}


def normalize_message(message):
    m = (message or "").lower().strip()
    m = IP_RE.sub("<IP>", m); m = HEX_RE.sub("<HASH>", m); m = NUM_RE.sub("<NUM>", m)
    return SPACE_RE.sub(" ", m)


def semantic_key(event):
    return hash_json({"device_id": event.device_id, "event_type": event.event_type,
                      "source": event.source, "message": normalize_message(event.message)})


SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def max_severity(a, b):
    return a if SEV_RANK.get(str(a).lower(), 0) >= SEV_RANK.get(str(b).lower(), 0) else b


def register_semantic_dedup(event, evidence_event_id=None):
    normalized = normalize_message(event.message or "")
    key = semantic_key(event)
    now = now_iso()
    with LOCK, connect() as conn:
        row = conn.execute("SELECT * FROM dedup_groups WHERE semantic_key=?", (key,)).fetchone()
        if not row:
            summary = f"{event.event_type} observed on {event.device_id}: {normalized}"
            conn.execute("INSERT INTO dedup_groups(semantic_key, device_id, event_type, source, normalized_message, "
                         "first_seen, last_seen, count, severity, sample_message, summary, last_event_id, "
                         "dedup_method, last_similarity) VALUES (?,?,?,?,?,?,?,1,?,?,?,?,?,?)",
                         (key, event.device_id, event.event_type, event.source, normalized, now, now,
                          event.severity, event.message, summary, evidence_event_id, "semantic_normalized_hash", None))
            return {"dedup_status": "new_group", "semantic_key": key, "count": 1, "summary": summary,
                    "noise_reduced": False, "method": "semantic_normalized_hash"}
        new_count = int(row["count"]) + 1
        new_sev = max_severity(row["severity"], event.severity)
        summary = f"{row['event_type']} repeated {new_count} times on {row['device_id']}. Context: {row['normalized_message']}"
        conn.execute("UPDATE dedup_groups SET last_seen=?, count=?, severity=?, summary=?, last_event_id=? WHERE id=?",
                     (now, new_count, new_sev, summary, evidence_event_id, row["id"]))
    if new_count in {5, 10, 25, 50, 100}:
        insert_alert(event.device_id, "semantic_log_burst", "medium" if new_count < 25 else "high",
                     f"Noisy log pattern grouped: {new_count} similar logs. {summary}", evidence_event_id)
    return {"dedup_status": "grouped", "semantic_key": key, "count": new_count, "summary": summary,
            "noise_reduced": True, "method": "semantic_normalized_hash"}


def verify_telemetry_hash_chain(limit=5000):
    with LOCK, connect() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY id ASC LIMIT ?", (limit,)).fetchall()
    previous, broken, checked = "GENESIS", [], 0
    for r in rows:
        payload = {"previous_hash": previous, "device_id": r["device_id"], "event_type": r["event_type"],
                   "severity": r["severity"], "source": r["source"], "message": r["message"],
                   "data": json.loads(r["data_json"] or "{}")}
        expected = hash_json(payload)
        if r["previous_hash"] != previous or r["evidence_hash"] != expected:
            broken.append({"event_id": r["id"], "expected_hash": expected, "actual_hash": r["evidence_hash"]})
        previous = r["evidence_hash"]
        checked += 1
    return {"valid": len(broken) == 0, "checked_events": checked, "broken_count": len(broken), "broken_events": broken[:20]}


def calculate_device_trust(device_id: str):
    with LOCK, connect() as conn:
        device = conn.execute("SELECT * FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if not device:
            return {"device_id": device_id, "score": 0, "status": "unknown", "reasons": ["device not registered"]}
        alerts = conn.execute("SELECT alert_type FROM alerts WHERE device_id=? ORDER BY id DESC LIMIT 100", (device_id,)).fetchall()
        firmware = conn.execute("SELECT 1 FROM firmware WHERE device_id=?", (device_id,)).fetchone()
        config = conn.execute("SELECT 1 FROM configs WHERE device_id=?", (device_id,)).fetchone()
        heartbeat = conn.execute("SELECT 1 FROM heartbeats WHERE device_id=?", (device_id,)).fetchone()
    types = {a["alert_type"] for a in alerts}
    score, reasons = 100, []
    identity_status = "ok" if device["fingerprint"] else "weak"
    if not device["fingerprint"]:
        score -= 15; reasons.append("device fingerprint missing")
    firmware_status = "ok"
    if "firmware_integrity_change" in types:
        firmware_status = "changed"; score -= 35; reasons.append("firmware hash changed")
    elif not firmware:
        firmware_status = "unknown"; score -= 10; reasons.append("firmware baseline missing")
    config_status = "ok"
    if "configuration_drift" in types:
        config_status = "drift"; score -= 20; reasons.append("configuration drift detected")
    elif not config:
        config_status = "unknown"; score -= 5; reasons.append("configuration baseline missing")
    health_status = "ok"
    if types & {"high_cpu", "high_memory", "high_temperature", "low_battery"}:
        health_status = "degraded"; score -= 10; reasons.append("health alerts detected")
    telemetry_status = "ok"
    if "telemetry_suppression" in types:
        telemetry_status = "suppressed"; score -= 25; reasons.append("telemetry suppression detected")
    elif not heartbeat:
        telemetry_status = "unknown"; score -= 10; reasons.append("heartbeat baseline missing")
    if not verify_telemetry_hash_chain()["valid"]:
        telemetry_status = "tampered"; score -= 30; reasons.append("telemetry hash-chain broken")
    score = max(0, min(100, score))
    status = ("trusted" if score >= 85 else "watch" if score >= 65 else "suspicious" if score >= 40 else "compromised")
    result = {"device_id": device_id, "score": score, "status": status, "identity_status": identity_status,
              "firmware_status": firmware_status, "telemetry_status": telemetry_status,
              "config_status": config_status, "health_status": health_status,
              "reasons": reasons or ["no major trust violations detected"], "updated_at": now_iso()}
    with LOCK, connect() as conn:
        conn.execute("INSERT INTO device_trust(device_id, score, status, identity_status, firmware_status, "
                     "telemetry_status, config_status, health_status, reasons_json, updated_at) "
                     "VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET score=excluded.score, "
                     "status=excluded.status, identity_status=excluded.identity_status, "
                     "firmware_status=excluded.firmware_status, telemetry_status=excluded.telemetry_status, "
                     "config_status=excluded.config_status, health_status=excluded.health_status, "
                     "reasons_json=excluded.reasons_json, updated_at=excluded.updated_at",
                     (result["device_id"], result["score"], result["status"], result["identity_status"],
                      result["firmware_status"], result["telemetry_status"], result["config_status"],
                      result["health_status"], json.dumps(result["reasons"]), result["updated_at"]))
    return result


def list_device_trust():
    with LOCK, connect() as conn:
        rows = conn.execute("SELECT device_id FROM devices ORDER BY device_id").fetchall()
    return [calculate_device_trust(r["device_id"]) for r in rows]


def process_collector_intelligence(event, event_id=None):
    return {"schema_evolution": register_schema_observation(event, event_id),
            "semantic_dedup": register_semantic_dedup(event, event_id),
            "device_trust": calculate_device_trust(event.device_id)}
