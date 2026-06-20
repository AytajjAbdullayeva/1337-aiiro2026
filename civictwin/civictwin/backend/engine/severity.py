"""Advanced severity engine.

Severity = f(technical risk, infrastructure value, population impact,
dependency cascade, time-to-failure). Produces a 0-100 score and band.
"""
from __future__ import annotations

CRIT_VALUE = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25, "info": 0.1}
TECH_RISK = {"critical": 1.0, "high": 0.8, "medium": 0.55, "low": 0.3, "info": 0.1}


def _band(score):
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 35:
        return "MEDIUM"
    return "LOW"


def compute(base_severity, asset_criticality, citizens_affected, cascade_count,
            time_to_failure_min=None, threat_intel_hits=0):
    technical = TECH_RISK.get(str(base_severity).lower(), 0.3)
    infra = CRIT_VALUE.get(str(asset_criticality).lower(), 0.25)
    # Population factor: log-ish scaling, saturates near large populations.
    pop = min(1.0, (citizens_affected / 100000) ** 0.5) if citizens_affected else 0.0
    cascade = min(1.0, cascade_count / 5.0)
    ttf = 0.0
    if time_to_failure_min is not None:
        ttf = max(0.0, min(1.0, (60 - time_to_failure_min) / 60.0))
    ti = min(0.2, threat_intel_hits * 0.1)

    score = 100 * (0.28 * technical + 0.24 * infra + 0.22 * pop + 0.16 * cascade + 0.10 * ttf) + ti * 100
    score = round(min(100, score), 1)
    return {
        "score": score,
        "band": _band(score),
        "factors": {
            "technical_risk": round(technical, 2),
            "infrastructure_value": round(infra, 2),
            "population_impact": round(pop, 2),
            "dependency_cascade": round(cascade, 2),
            "time_to_failure": round(ttf, 2),
            "threat_intel_boost": round(ti, 2),
        },
        "inputs": {
            "base_severity": base_severity,
            "asset_criticality": asset_criticality,
            "citizens_affected": citizens_affected,
            "cascade_count": cascade_count,
            "time_to_failure_min": time_to_failure_min,
            "threat_intel_hits": threat_intel_hits,
        },
    }
