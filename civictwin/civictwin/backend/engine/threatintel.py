"""MISP-style threat-intelligence correlation.

Scans an event's data for IPs / domains / firmware hashes and matches them
against the local threat_intel.json feed.
"""
from __future__ import annotations
import re
from engine import data_loader

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)


def _feed():
    try:
        return data_loader.load("threat_intel.json").get("indicators", [])
    except Exception:
        return []


def _collect_candidates(event):
    """Pull observable IOCs out of an event payload."""
    ips, domains, hashes = set(), set(), set()
    data = event.data if isinstance(event.data, dict) else {}

    def walk(v):
        if isinstance(v, dict):
            for k, val in v.items():
                if k == "_parser":
                    continue
                if k in ("firmware_hash", "fw_hash") and val:
                    hashes.add(str(val))
                if k in ("domain", "host", "fqdn") and val:
                    domains.add(str(val))
                walk(val)
        elif isinstance(v, list):
            for it in v:
                walk(it)
        elif isinstance(v, str):
            for ip in IP_RE.findall(v):
                ips.add(ip)

    walk(data)
    blob = " ".join(str(x) for x in [event.message, data])
    for ip in IP_RE.findall(blob):
        ips.add(ip)
    return ips, domains, hashes


def match_event(event):
    ips, domains, hashes = _collect_candidates(event)
    hits = []
    for ind in _feed():
        t, val = ind.get("type"), str(ind.get("value", ""))
        matched = (
            (t == "ip" and val in ips) or
            (t == "domain" and val.lower() in {d.lower() for d in domains}) or
            (t == "firmware_hash" and val in hashes)
        )
        if matched:
            hits.append({"indicator": val, "type": t, "category": ind.get("category"),
                         "threat": ind.get("threat"), "confidence": ind.get("confidence", 50),
                         "tags": ind.get("tags", [])})
    return hits


def match_events(events):
    """Aggregate IOC hits across a list of Event objects."""
    seen, all_hits = set(), []
    for ev in events:
        for h in match_event(ev):
            key = (h["indicator"], h["type"])
            if key not in seen:
                seen.add(key)
                all_hits.append(h)
    return all_hits
