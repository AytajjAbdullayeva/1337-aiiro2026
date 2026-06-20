"""Automated reporting: SOC, Operator, Executive and Regulator views of an incident."""
from __future__ import annotations


def generate_reports(incident: dict):
    intel = incident.get("intelligence", incident)
    sev = intel.get("severity", {})
    blast = intel.get("blast_radius", {})
    ci = intel.get("citizen_impact", {})
    ti = intel.get("threat_intel", [])
    reasoning = intel.get("reasoning", {})
    gov = intel.get("governance", {})
    title = incident.get("title") or intel.get("title", "Security Incident")

    soc = {
        "audience": "SOC Team",
        "headline": f"{title} — {sev.get('band','')} ({sev.get('score','')}/100)",
        "technical_findings": [
            f"MITRE technique: {incident.get('mitre') or intel.get('mitre','N/A')}",
            f"Correlated events: {len(intel.get('correlated_events', []))}",
            f"Threat-intel IOC matches: {len(ti)}",
            f"Classification: {reasoning.get('classification','')}",
        ],
        "iocs": [h["indicator"] for h in ti],
        "recommended_actions": _containment_actions(intel),
    }
    operator = {
        "audience": "OT Operators",
        "headline": f"Operational impact on {blast.get('origin_name', incident.get('asset_id',''))}",
        "operational_impact": [a["name"] for a in blast.get("affected_assets", [])],
        "services_at_risk": [s["label"] for s in ci.get("services", [])],
        "safe_response": gov.get("governance_note", ""),
    }
    executive = {
        "audience": "Executives",
        "headline": f"{title}: ~{ci.get('citizens_affected', 0):,} citizens potentially affected",
        "business_impact": ci.get("consequences", []),
        "severity": sev.get("band", ""),
        "bottom_line": reasoning.get("narrative", "")[:280],
    }
    regulator = {
        "audience": "Regulators",
        "headline": f"Compliance record for incident {incident.get('incident_id','')}",
        "evidence_integrity": "Hash-chained, tamper-evident telemetry preserved",
        "classification": reasoning.get("classification", ""),
        "affected_critical_services": [s["label"] for s in ci.get("critical_services", [])],
        "mitre": incident.get("mitre") or intel.get("mitre", "N/A"),
    }
    return {"soc": soc, "operator": operator, "executive": executive, "regulator": regulator}


def _containment_actions(intel):
    for agent in intel.get("agent_mesh", []):
        if agent.get("agent") == "Containment Agent":
            return agent.get("actions", [])
    return []
