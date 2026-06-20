"""Telemetry integrity hash chain (tamper-evident evidence)."""
from __future__ import annotations
import hashlib
import json
from typing import Tuple


def hash_json(data) -> str:
    raw = json.dumps(data, sort_keys=True, default=str).encode()
    return hashlib.sha256(raw).hexdigest()


def evidence_payload(event, previous_hash: str) -> dict:
    return {
        "previous_hash": previous_hash,
        "device_id": event.device_id,
        "event_type": event.event_type,
        "severity": event.severity,
        "source": event.source,
        "message": event.message,
        "data": event.data,
    }


def build_evidence_hash(event, previous_hash: str) -> Tuple[str, str]:
    """Return (evidence_hash, previous_hash) linking this event to the last one."""
    payload = evidence_payload(event, previous_hash)
    return hash_json(payload), previous_hash
