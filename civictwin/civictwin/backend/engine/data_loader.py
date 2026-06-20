"""Loads the JSON 'log database' (devices, events, rules, topology, threat intel)."""
from __future__ import annotations
import json
from pathlib import Path

LOG_DB_DIR = Path(__file__).resolve().parent.parent / "log_database"
BASE_DIR = Path(__file__).resolve().parent.parent


def load(filename: str):
    path = LOG_DB_DIR / filename
    if not path.exists():
        raise FileNotFoundError(f"Missing log database file: {filename}")
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def smart_city_devices():
    with open(BASE_DIR / "devices.json", "r", encoding="utf-8") as f:
        return json.load(f)
