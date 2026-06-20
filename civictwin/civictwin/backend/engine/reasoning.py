"""AI reasoning engine.

Synthesizes the correlated signals (events, threat intel, blast radius,
citizen impact) into an explainable cyber-physical attack narrative.
Deterministic template-based generation — no external LLM required.
"""
from __future__ import annotations


def _event_phrase(ev):
    et = ev.event_type
    d = ev.data if isinstance(ev.data, dict) else {}
    if et == "modbus_write":
        reg = d.get("register", "a control register")
        old, new = d.get("old_value"), d.get("new_value")
        if old is not None and new is not None:
            return f"an unauthorized Modbus write changed register {reg} from {old} to {new}"
        return f"an unauthorized Modbus write targeted register {reg}"
    if et == "process_safety_limit_exceeded":
        p = d.get("parameter", "a process value")
        return f"the physical process value '{p}' exceeded its safe operating range"
    if et in ("heartbeat_missing", "telemetry_suppression"):
        return "device telemetry went silent, consistent with a suppression / evasion attempt"
    if et == "configuration_state" or "drift" in et:
        return "a configuration drift altered safety-relevant parameters"
    if et == "firmware_integrity":
        return "the firmware hash diverged from its trusted baseline"
    if et == "hospital_iot_gateway_isolation":
        return "the hospital IoT gateway was isolated from the monitoring network"
    if et == "ntcip_timing_change":
        return "traffic-signal timing was changed outside the approved schedule"
    return f"a {et.replace('_', ' ')} event was observed"


def build_narrative(incident_meta, events, threat_hits, blast, citizens, sev):
    parts = []
    asset_name = blast.get("origin_name") or incident_meta.get("asset_id", "the asset")

    # 1. What happened
    observed = [_event_phrase(e) for e in events]
    if observed:
        joined = "; ".join(dict.fromkeys(observed))  # dedupe, keep order
        parts.append(f"On {asset_name}, {joined}.")

    # 2. Why it is an attack (correlation logic)
    et_set = {e.event_type for e in events}
    if {"modbus_write"} & et_set and {"process_safety_limit_exceeded"} & et_set:
        parts.append("An unauthorized control command immediately preceded a physical safety-limit "
                     "violation, which is the signature of a cyber-physical manipulation rather than an "
                     "operational fault.")
    if {"heartbeat_missing", "telemetry_suppression"} & et_set:
        parts.append("Telemetry suppression at the same time suggests the attacker tried to hide the "
                     "physical effects from operators.")
    if threat_hits:
        ind = ", ".join(f"{h['indicator']} ({h['threat']})" for h in threat_hits[:3])
        parts.append(f"Indicators in this incident matched known threat intelligence: {ind}.")

    # 3. What will be affected
    if blast.get("known") and blast.get("affected_count", 0) > 1:
        names = ", ".join(a["name"] for a in blast["affected_assets"][1:4])
        parts.append(f"Because of infrastructure dependencies, impact can cascade to {names}.")

    # 4. Citizen consequence
    if citizens.get("known") and citizens.get("citizens_affected"):
        crit = citizens.get("critical_services", [])
        crit_txt = (" Critical services at risk: " + ", ".join(s["label"] for s in crit) + ".") if crit else ""
        parts.append(f"An estimated {citizens['citizens_affected']:,} citizens could be affected.{crit_txt}")

    # 5. Verdict
    classification = ("cyber-physical manipulation attack"
                      if ({"modbus_write"} & et_set and {"process_safety_limit_exceeded"} & et_set)
                      else incident_meta.get("type", "security incident").replace("_", " "))
    parts.append(f"Assessment: this is best classified as a {classification} at {sev['band']} severity "
                 f"(score {sev['score']}/100).")

    return {
        "classification": classification,
        "confidence": min(0.99, 0.6 + 0.1 * len(events) + 0.1 * bool(threat_hits)),
        "narrative": " ".join(parts),
        "key_signals": sorted(et_set),
    }
