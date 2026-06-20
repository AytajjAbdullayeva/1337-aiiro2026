"""Agent Mesh.

Specialized agents collaborate on each incident. Deterministic reasoning so
the demo is reproducible. Each agent returns a role, finding, and actions.
"""
from __future__ import annotations


def triage_agent(sev, citizens):
    pr = ("P1" if sev["band"] == "CRITICAL" else "P2" if sev["band"] == "HIGH"
          else "P3" if sev["band"] == "MEDIUM" else "P4")
    return {
        "agent": "Triage Agent",
        "role": "Prioritizes the incident",
        "finding": f"Priority {pr} — severity {sev['band']} ({sev['score']}/100), "
                   f"~{citizens.get('citizens_affected', 0):,} citizens potentially affected.",
        "actions": [f"Assign {pr} queue", "Page on-call OT SOC analyst" if pr in ("P1", "P2") else "Standard queue"],
        "priority": pr,
    }


def threat_intel_agent(threat_hits):
    if not threat_hits:
        return {"agent": "Threat Intelligence Agent", "role": "Correlates external intelligence",
                "finding": "No matches against the current threat-intel feed.",
                "actions": ["Continue monitoring for known IOCs"]}
    top = threat_hits[0]
    return {
        "agent": "Threat Intelligence Agent",
        "role": "Correlates external intelligence",
        "finding": f"{len(threat_hits)} IOC match(es). Highest confidence: {top['indicator']} "
                   f"— {top['threat']} ({top['confidence']}%).",
        "actions": ["Block matched indicators at perimeter", "Enrich with MISP event context",
                    "Hunt for the same IOCs across other assets"],
    }


def forensics_agent(events, integrity_valid):
    return {
        "agent": "Forensics Agent",
        "role": "Performs evidence analysis",
        "finding": (f"{len(events)} correlated events captured. Telemetry hash-chain integrity is "
                    f"{'INTACT — evidence admissible' if integrity_valid else 'BROKEN — possible tampering'}."),
        "actions": ["Preserve hash-chained evidence", "Export chain-of-custody record",
                    "Snapshot affected device configs and firmware"],
    }


def containment_agent(incident_meta, blast):
    asset = blast.get("origin_name", incident_meta.get("asset_id"))
    actions = [f"Isolate {asset} control network segment",
               "Revoke unauthorized engineering-station credentials",
               "Restore last known-good configuration / firmware"]
    return {
        "agent": "Containment Agent",
        "role": "Generates response actions",
        "finding": f"Recommended containment generated for {asset}. "
                   f"{blast.get('affected_count', 1)} dependent asset(s) must be considered before isolation.",
        "actions": actions,
    }


def skeptic_agent(events, threat_hits, citizens):
    et = {e.event_type for e in events}
    challenges = []
    if "false_positive_admin_login" in et or any("false_positive" in e.event_type for e in events):
        challenges.append("One signal looks like an approved-maintenance false positive — verify change ticket.")
    if not threat_hits:
        challenges.append("No external IOC corroboration; confidence rests on internal correlation only.")
    if {"modbus_write"} & et and {"process_safety_limit_exceeded"} & et:
        challenges.append("Counter-check: rule out a legitimate operator setpoint change with a valid work order.")
    if not challenges:
        challenges.append("Correlation is strong; no obvious benign explanation found.")
    verdict = "uphold" if ({"modbus_write"} & et and {"process_safety_limit_exceeded"} & et) or threat_hits else "review"
    return {
        "agent": "Skeptic Agent",
        "role": "Challenges conclusions to reduce false positives",
        "finding": " ".join(challenges),
        "actions": ["Confirm no approved change window covers this activity",
                    "Validate sensor readings against a second source"],
        "verdict": verdict,
    }


def run_mesh(incident_meta, events, threat_hits, blast, citizens, sev, integrity_valid):
    return [
        triage_agent(sev, citizens),
        threat_intel_agent(threat_hits),
        forensics_agent(events, integrity_valid),
        containment_agent(incident_meta, blast),
        skeptic_agent(events, threat_hits, citizens),
    ]
