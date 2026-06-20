"""Simulation & Governance engine.

Before recommending a containment action, simulate its consequence on the
dependency graph: would isolating an asset interrupt critical services that
citizens depend on? Prevents defensive actions from causing greater harm.
"""
from __future__ import annotations
from engine import topology


def simulate_containment(asset_id: str, action: str = "isolate"):
    """Simulate isolating an asset and report downstream service disruption."""
    br = topology.blast_radius(asset_id)
    ci = topology.citizen_impact(asset_id)
    if not br.get("known"):
        return {"asset_id": asset_id, "action": action, "known": False,
                "recommendation": "manual_review", "safe": False}

    downstream = br["affected_assets"][1:]  # exclude origin
    critical_services = ci.get("critical_services", [])
    disrupts_critical = len(critical_services) > 0
    citizens = ci.get("citizens_affected", 0)

    if action == "isolate" and disrupts_critical:
        recommendation = "staged_isolation"
        rationale = ("Full isolation would interrupt critical services that citizens depend on. "
                     "Recommend staged isolation: apply protocol-level write-blocking and credential "
                     "revocation first, keep monitoring online, and isolate only the compromised segment.")
        safe = False
    elif action == "isolate":
        recommendation = "proceed"
        rationale = "No critical downstream services depend on this asset. Isolation is safe to execute."
        safe = True
    else:
        recommendation = "proceed"
        rationale = f"Action '{action}' has no modeled critical-service conflict."
        safe = True

    return {
        "asset_id": asset_id,
        "asset_name": br["origin_name"],
        "action": action,
        "known": True,
        "downstream_assets": [a["name"] for a in downstream],
        "critical_services_at_risk": [s["label"] for s in critical_services],
        "citizens_potentially_impacted_by_action": citizens if disrupts_critical else 0,
        "disrupts_critical_services": disrupts_critical,
        "recommendation": recommendation,
        "rationale": rationale,
        "safe": safe,
    }


def governance_check(incident_meta, blast):
    """Evaluate the containment agent's recommendation against governance rules."""
    asset_id = incident_meta.get("asset_id")
    sim = simulate_containment(asset_id, "isolate")
    return {
        "simulated_action": "isolate control network segment",
        "result": sim,
        "approved": sim.get("safe", False),
        "governance_note": ("Auto-approved: no citizen-facing critical service impacted."
                            if sim.get("safe") else
                            "Requires human authorization: action could disrupt critical citizen services. "
                            "Safer staged response proposed."),
    }
