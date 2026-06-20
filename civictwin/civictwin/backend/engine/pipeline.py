"""Ingestion pipeline + JSON scenario runner.

Single place that turns raw payloads into hash-chained events, runs collector
intelligence, and (for scenarios) evaluates incidents end-to-end.
"""
from __future__ import annotations
from engine import store, data_loader, analyzers, incidents, playbooks
from engine.models import Event
from engine.schema_ai import normalize_event_payload
from engine.integrity import build_evidence_hash
from engine.intelligence import process_collector_intelligence


def _persist(event: Event):
    prev = store.get_last_event_hash()
    h, prev = build_evidence_hash(event, prev)
    event_id = store.insert_event(event, h, prev)
    intel = process_collector_intelligence(event, event_id)
    return event_id, h, prev, intel


def ingest_event(payload: dict):
    event, parser = normalize_event_payload(payload)
    event_id, h, prev, intel = _persist(event)
    return {"ok": True, "event_id": event_id, "normalized_event": event.model_dump(),
            "parser": parser, "evidence_hash": h, "previous_hash": prev, "intelligence": intel}


def ingest_config(payload: dict):
    device_id = payload["device_id"]
    store.ensure_device(device_id)
    drift = analyzers.update_config_and_detect_drift(device_id, payload.get("config", {}))
    event = Event(device_id=device_id, event_type="configuration_state",
                  severity="medium" if drift else "info", source="config_collector",
                  message="Configuration drift detected" if drift else "Configuration state received",
                  data={"config": payload.get("config", {}), "drift": drift})
    event_id, h, prev, intel = _persist(event)
    return {"ok": True, "event_id": event_id, "drift": drift, "intelligence": intel}


def ingest_firmware(payload: dict):
    device_id = payload["device_id"]
    store.ensure_device(device_id)
    change = analyzers.update_firmware_and_detect_change(
        device_id, payload.get("firmware_version"), payload.get("firmware_hash"), payload.get("vendor"))
    event = Event(device_id=device_id, event_type="firmware_integrity",
                  severity="critical" if change else "info", source="firmware_collector",
                  message="Firmware integrity change detected" if change else "Firmware integrity state received",
                  data={**{k: payload.get(k) for k in ("firmware_version", "firmware_hash", "vendor")}, "change": change})
    event_id, h, prev, intel = _persist(event)
    return {"ok": True, "event_id": event_id, "change": change, "intelligence": intel}


def ingest_health(payload: dict):
    device_id = payload["device_id"]
    store.ensure_device(device_id)
    event = Event(device_id=device_id, event_type="device_health", severity="info",
                  source="health_collector", message="Device health telemetry received", data=payload)
    event_id, h, prev, intel = _persist(event)
    alerts = analyzers.analyze_health(device_id, payload)
    return {"ok": True, "event_id": event_id, "alerts_created": len(alerts), "intelligence": intel}


def ingest_heartbeat(payload: dict):
    device_id = payload["device_id"]
    store.ensure_device(device_id)
    with store.LOCK, store.connect() as conn:
        conn.execute("INSERT INTO heartbeats(device_id, last_seen) VALUES (?, ?) "
                     "ON CONFLICT(device_id) DO UPDATE SET last_seen=excluded.last_seen",
                     (device_id, store.now_iso()))
    return {"ok": True, "device_id": device_id}


_DEVICE_FIELDS = ("device_id", "device_type", "vendor", "model", "ip_address", "protocol", "criticality", "asset_id", "zone")


def register_device(payload: dict):
    d = {k: payload.get(k) for k in _DEVICE_FIELDS}
    d["device_type"] = d.get("device_type") or "unknown"
    d["criticality"] = d.get("criticality") or "low"
    store.upsert_device(d)
    return {"ok": True, "device_id": d["device_id"]}


_HANDLERS = {
    "/collector/devices/register": register_device,
    "/collector/ingest/event": ingest_event,
    "/collector/ingest/config": ingest_config,
    "/collector/ingest/firmware": ingest_firmware,
    "/collector/ingest/health": ingest_health,
    "/collector/ingest/heartbeat": ingest_heartbeat,
}


def execute_logdb_item(item: dict):
    endpoint = item.get("endpoint")
    handler = _HANDLERS.get(endpoint)
    if not handler:
        return {"ok": False, "error": f"Unsupported endpoint: {endpoint}"}
    result = handler(item.get("payload", {}))
    result["endpoint"] = endpoint
    return result


def register_logdb_devices():
    created = []
    for payload in data_loader.load("devices.json").get("devices", []):
        register_device(payload)
        created.append(payload.get("device_id"))
    return created


def seed_baseline():
    register_logdb_devices()
    results = [execute_logdb_item(it) for it in data_loader.load("telemetry_events.json").get("baseline", [])]
    return results


def _event_index():
    return {e["event_id"]: e for e in data_loader.load("telemetry_events.json").get("events", [])}


def run_scenario(scenario_id: str, include_baseline=True, evaluate=True):
    store.init_db()
    if include_baseline:
        seed_baseline()
    scenarios = data_loader.load("attack_scenarios.json").get("scenarios", [])
    scenario = next((s for s in scenarios if s.get("scenario_id") == scenario_id), None)
    if not scenario:
        return {"ok": False, "error": f"Scenario not found: {scenario_id}"}

    index = _event_index()
    results = []
    for eid in scenario.get("event_ids", []):
        item = index.get(eid)
        if not item:
            results.append({"ok": False, "event_id": eid, "error": "missing event"})
            continue
        r = execute_logdb_item(item)
        r["event_id_from_json"] = eid
        results.append(r)

    incidents_created = incidents.evaluate_incidents() if evaluate else []
    playbooks_created = [playbooks.generate_playbook(inc) for inc in
                         [{**i, "intelligence": i} for i in incidents_created]] if evaluate else []

    return {"ok": True, "scenario_id": scenario_id, "scenario_name": scenario.get("name"),
            "events_executed": len(results), "results": results,
            "incidents_created": len(incidents_created), "incidents": incidents_created,
            "playbooks_created": len(playbooks_created)}


def run_all(include_baseline=True, evaluate=True):
    store.init_db()
    if include_baseline:
        seed_baseline()
    results = []
    for eid, item in _event_index().items():
        r = execute_logdb_item(item)
        r["event_id_from_json"] = eid
        results.append(r)
    incidents_created = incidents.evaluate_incidents() if evaluate else []
    if evaluate:
        for inc in incidents_created:
            playbooks.generate_playbook({**inc, "intelligence": inc})
    return {"ok": True, "events_executed": len(results), "results": results,
            "incidents_created": len(incidents_created)}
