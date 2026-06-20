"""Smart Incident Engine.

Correlates collector events into operational incidents using incident_rules.json,
then enriches each incident with severity, blast radius, citizen impact, threat
intel, an explainable reasoning narrative, the agent mesh, and a governance-checked
simulation of the recommended response.
"""
from __future__ import annotations
import json
from engine import data_loader, store, severity, topology, threatintel, reasoning, agents, simulation
from engine.models import Event
from engine.intelligence import verify_telemetry_hash_chain


def _asset_maps():
    """Build device_id <-> asset_id and asset criticality maps from topology + devices."""
    dev_to_asset, asset_to_devices, asset_crit, asset_name = {}, {}, {}, {}
    topo = data_loader.load("infrastructure_topology.json")
    for n in topo["nodes"]:
        aid, did = n["asset_id"], n.get("device_id")
        asset_crit[aid] = n.get("criticality", "low")
        asset_name[aid] = n.get("name", aid)
        if did:
            dev_to_asset[did] = aid
            asset_to_devices.setdefault(aid, []).append(did)
    # Augment with asset_id declared in the log-database device registry.
    try:
        for d in data_loader.load("devices.json").get("devices", []):
            did, aid = d.get("device_id"), d.get("asset_id")
            if did and aid:
                dev_to_asset.setdefault(did, aid)
                if did not in asset_to_devices.get(aid, []):
                    asset_to_devices.setdefault(aid, []).append(did)
    except Exception:
        pass
    return dev_to_asset, asset_to_devices, asset_crit, asset_name


def _recent_events(limit=400):
    rows = store.list_rows("events", limit, order="id DESC")
    out = []
    for r in rows:
        out.append(Event(device_id=r["device_id"], event_type=r["event_type"], severity=r["severity"],
                         source=r["source"], message=r["message"], data=json.loads(r["data_json"] or "{}")))
    return list(reversed(out))  # chronological


def _events_for_asset(events, asset_id, dev_to_asset, asset_to_devices):
    devices = set(asset_to_devices.get(asset_id, []))
    return [e for e in events if e.device_id in devices or dev_to_asset.get(e.device_id) == asset_id]


def _existing_incident_ids():
    return {r["incident_id"] for r in store.list_rows("incidents", 1000)}


def enrich_incident(rule, asset_id, asset_crit, asset_name, asset_events):
    meta = {"asset_id": asset_id, "type": rule["incident"].get("type"),
            "title": rule["incident"].get("title"), "mitre": rule["incident"].get("mitre")}

    threat_hits = threatintel.match_events(asset_events)
    blast = topology.blast_radius(asset_id)
    citizens = topology.citizen_impact(asset_id)
    crit = asset_crit.get(asset_id, "low")

    # time-to-failure heuristic: safety-limit events imply imminent physical failure
    ttf = 5 if any(e.event_type == "process_safety_limit_exceeded" for e in asset_events) else None
    sev = severity.compute(rule["incident"].get("severity", "medium"), crit,
                           citizens.get("citizens_affected", 0), blast.get("affected_count", 1),
                           time_to_failure_min=ttf, threat_intel_hits=len(threat_hits))

    integrity_valid = verify_telemetry_hash_chain()["valid"]
    narrative = reasoning.build_narrative(meta, asset_events, threat_hits, blast, citizens, sev)
    mesh = agents.run_mesh(meta, asset_events, threat_hits, blast, citizens, sev, integrity_valid)
    gov = simulation.governance_check(meta, blast)

    return {
        "rule_id": rule["rule_id"],
        "title": rule["incident"].get("title"),
        "type": rule["incident"].get("type"),
        "mitre": rule["incident"].get("mitre"),
        "asset_id": asset_id,
        "asset_name": asset_name.get(asset_id, asset_id),
        "base_severity": rule["incident"].get("severity"),
        "rule_reason": rule["incident"].get("reason"),
        "correlated_events": [{"event_type": e.event_type, "severity": e.severity,
                               "device_id": e.device_id, "message": e.message} for e in asset_events],
        "severity": sev,
        "threat_intel": threat_hits,
        "blast_radius": blast,
        "citizen_impact": citizens,
        "reasoning": narrative,
        "agent_mesh": mesh,
        "governance": gov,
    }


def evaluate_incidents(persist=True):
    """Scan recent events, fire matching incident rules, return enriched incidents."""
    store.init_db()
    dev_to_asset, asset_to_devices, asset_crit, asset_name = _asset_maps()
    events = _recent_events()
    rules = data_loader.load("incident_rules.json").get("rules", [])
    existing = _existing_incident_ids()
    created = []

    for rule in rules:
        if not rule.get("enabled", True):
            continue
        asset_id = rule.get("asset_id")
        asset_events = _events_for_asset(events, asset_id, dev_to_asset, asset_to_devices)
        if not asset_events:
            continue
        present = {e.event_type for e in asset_events}
        required = [req.get("event_type") for req in rule.get("requires", []) if req.get("event_type")]
        if required and not all(r in present for r in required):
            continue

        incident_id = f"INC-{rule['rule_id']}-{asset_id}"
        if incident_id in existing:
            continue

        enriched = enrich_incident(rule, asset_id, asset_crit, asset_name, asset_events)
        enriched["incident_id"] = incident_id
        enriched["status"] = "open"
        summary = enriched["reasoning"]["narrative"][:400]
        primary_device = asset_to_devices.get(asset_id, [None])[0]

        if persist:
            with store.LOCK, store.connect() as conn:
                conn.execute(
                    "INSERT OR IGNORE INTO incidents(incident_id, created_at, rule_id, title, type, severity, "
                    "asset_id, device_id, status, mitre, summary, intelligence_json) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (incident_id, store.now_iso(), rule["rule_id"], enriched["title"], enriched["type"],
                     enriched["severity"]["band"], asset_id, primary_device, "open", enriched["mitre"],
                     summary, json.dumps(enriched)))
        created.append(enriched)

    return created


def list_incidents():
    rows = store.list_rows("incidents", 200)
    out = []
    for r in rows:
        try:
            intel = json.loads(r["intelligence_json"] or "{}")
        except Exception:
            intel = {}
        out.append({**{k: r[k] for k in r.keys() if k != "intelligence_json"},
                    "asset_name": intel.get("asset_name", r["asset_id"]), "intelligence": intel})
    return out


def get_incident(incident_id):
    for inc in list_incidents():
        if inc["incident_id"] == incident_id:
            return inc
    return None
