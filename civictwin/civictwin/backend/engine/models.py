"""Lightweight, dependency-free event model.

Replaces the pydantic models so the whole engine runs on stdlib only.
Provides the same `.model_dump()` surface the rest of the code expects.
"""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Any, Dict

SEVERITIES = ["info", "low", "medium", "high", "critical"]


def clamp_severity(value: Any) -> str:
    s = str(value or "info").lower().strip()
    return s if s in SEVERITIES else "info"


@dataclass
class Event:
    device_id: str
    event_type: str
    message: str
    severity: str = "info"
    source: str = "http"
    data: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self):
        self.device_id = str(self.device_id or "UNKNOWN-DEVICE")
        self.event_type = str(self.event_type or "unknown_event")
        self.message = str(self.message or "")
        self.severity = clamp_severity(self.severity)
        self.source = str(self.source or "http")
        if not isinstance(self.data, dict):
            self.data = {}

    def model_dump(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class Device:
    device_id: str
    device_type: str = "unknown"
    vendor: str | None = None
    model: str | None = None
    ip_address: str | None = None
    protocol: str | None = None
    criticality: str = "low"

    def model_dump(self) -> Dict[str, Any]:
        return asdict(self)
