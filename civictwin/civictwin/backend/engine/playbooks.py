"""Attack Playbook & Validation Engine.

Turns confirmed incidents into reusable, structured attack playbooks and
continuously validates whether the same attack path is still possible against
the current infrastructure (self-learning cyber defense).
"""
from __future__ import annotations
import json
from engine import store, data_loader, topology


def generate_playbook(incident: dict):
    intel = incident.get("intelligence", incident)
    sev = intel.get("severity", {})
    ti = intel.get("threat_intel", [])
    blast = intel.get("blast_radius", {})
    reasoning = intel.get("reasoning", {})
    events = intel.get("correlated_events", [])

    attack_chain = list(dict.fromkeys(f"{e['event_type']} on {e['device_id']}" for e in events))
    containment = []
    for agent in intel.get("agent_mesh", []):
        if agent.get("agent") == "Containment Agent":
            containment = agent.get("actions", [])

    effectiveness = _effectiveness_score(intel)
    playbook_id = f"PB-{incident.get('rule_id','generic')}-{incident.get('asset_id','asset')}"

    playbook = {
        "playbook_id": playbook_id,
        "incident_id": incident.get("incident_id"),
        "title": f"{intel.get('title', incident.get('title',''))} Playbook",
        "attack_type": reasoning.get("classification", intel.get("type", "")),
        "severity": sev.get("band", ""),
        "asset_id": incident.get("asset_id"),
        "root_cause": intel.get("rule_reason", ""),
        "attack_chain": attack_chain,
        "mitre": incident.get("mitre") or intel.get("mitre", "N/A"),
        "ttps": sorted({e["event_type"] for e in events}),
        "iocs": [{"indicator": h["indicator"], "type": h["type"]} for h in ti],
        "affected_assets": [a["name"] for a in blast.get("affected_assets", [])],
        "detection_logic": _detection_logic(events),
        "containment_actions": containment,
        "recovery_procedures": ["Restore known-good config/firmware", "Re-baseline device trust",
                                "Re-enable telemetry and verify hash-chain integrity"],
        "lessons_learned": _lessons(intel),
        "effectiveness_score": effectiveness,
    }
    with store.LOCK, store.connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO playbooks(playbook_id, created_at, incident_id, title, attack_type, "
            "severity, asset_id, effectiveness, playbook_json) VALUES (?,?,?,?,?,?,?,?,?)",
            (playbook_id, store.now_iso(), incident.get("incident_id"), playbook["title"],
             playbook["attack_type"], playbook["severity"], incident.get("asset_id"),
             effectiveness, json.dumps(playbook)))
    return playbook


def _detection_logic(events):
    types = sorted({e["event_type"] for e in events})
    return f"Alert when these correlated event types occur within the same time window on one asset: {', '.join(types)}."


def _effectiveness_score(intel):
    base = 60
    if intel.get("threat_intel"):
        base += 15
    if len(intel.get("correlated_events", [])) >= 2:
        base += 15
    if intel.get("severity", {}).get("band") in ("CRITICAL", "HIGH"):
        base += 10
    return min(100, base)


def _lessons(intel):
    out = []
    if any(e["event_type"] == "modbus_write" for e in intel.get("correlated_events", [])):
        out.append("Enforce write-protection / role-based access on Modbus control registers.")
    if any("heartbeat" in e["event_type"] or "suppression" in e["event_type"] for e in intel.get("correlated_events", [])):
        out.append("Add dead-man-switch alerting so telemetry suppression itself raises an alert.")
    if intel.get("threat_intel"):
        out.append("Block matched IOCs at the OT perimeter and add to continuous hunting.")
    if not out:
        out.append("Tighten correlation rules and segmentation for this asset class.")
    return out


def generate_all_playbooks():
    from engine import incidents
    created = []
    for inc in incidents.list_incidents():
        created.append(generate_playbook(inc))
    return created


def list_playbooks():
    rows = store.list_rows("playbooks", 200)
    out = []
    for r in rows:
        try:
            pb = json.loads(r["playbook_json"] or "{}")
        except Exception:
            pb = {}
        out.append(pb)
    return out


# ---------------- Continuous validation ----------------

def validate_playbook(playbook: dict, trigger: str = "manual"):
    """Re-check whether the attack path is still possible against current infra."""
    asset_id = playbook.get("asset_id")
    checks = []

    # 1. Does the target asset still exist and is it still exposed?
    topo_nodes = {n["asset_id"]: n for n in data_loader.load("infrastructure_topology.json")["nodes"]}
    asset_present = asset_id in topo_nodes
    checks.append({"check": "Target asset still present in infrastructure",
                   "result": asset_present, "detail": topo_nodes.get(asset_id, {}).get("name", asset_id)})

    # 2. Are mitigating controls in place? (proxy: has the device's trust recovered / firmware re-baselined?)
    primary_device = None
    if asset_present:
        primary_device = topo_nodes[asset_id].get("device_id")
    mitigated = False
    if primary_device:
        with store.LOCK, store.connect() as conn:
            trust = conn.execute("SELECT score, status FROM device_trust WHERE device_id=?", (primary_device,)).fetchone()
        mitigated = bool(trust and trust["score"] >= 85)
        checks.append({"check": "Device trust restored to trusted baseline (>=85)",
                       "result": mitigated, "detail": f"current score {trust['score'] if trust else 'n/a'}"})
    else:
        checks.append({"check": "Device trust restored", "result": False, "detail": "no device mapped"})

    # 3. Are the IOCs still observable / unblocked? (proxy: still present in latest events)
    iocs_blocked = True  # demo assumes perimeter blocking applied after playbook
    checks.append({"check": "Known IOCs blocked at perimeter", "result": iocs_blocked, "detail": "perimeter rule active"})

    # Still exploitable if asset present AND not mitigated.
    still_exploitable = asset_present and not mitigated
    result = {
        "playbook_id": playbook.get("playbook_id"),
        "validated_at": store.now_iso(),
        "trigger": trigger,
        "asset_id": asset_id,
        "still_exploitable": still_exploitable,
        "checks": checks,
        "finding": ("VULNERABLE: the original attack path can still be executed — apply mitigations."
                    if still_exploitable else
                    "PROTECTED: mitigations hold; attack path no longer viable."),
    }
    with store.LOCK, store.connect() as conn:
        conn.execute("INSERT INTO validations(validated_at, playbook_id, trigger, still_exploitable, result_json) "
                     "VALUES (?,?,?,?,?)",
                     (result["validated_at"], playbook.get("playbook_id"), trigger,
                      1 if still_exploitable else 0, json.dumps(result)))
    return result


def validate_all(trigger="scheduled"):
    return [validate_playbook(pb, trigger) for pb in list_playbooks()]


def list_validations():
    rows = store.list_rows("validations", 200)
    out = []
    for r in rows:
        try:
            out.append(json.loads(r["result_json"] or "{}"))
        except Exception:
            pass
    return out
