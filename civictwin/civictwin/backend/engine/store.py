"""SQLite storage (stdlib only). Single source of truth for all engine state."""
from __future__ import annotations
import json
import sqlite3
import threading
import hashlib
from datetime import datetime, timezone
from pathlib import Path

LOCK = threading.RLock()
_DB_PATH = Path(__file__).resolve().parent.parent / "civictwin.db"


def set_db_path(path):
    global _DB_PATH
    _DB_PATH = Path(path)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect():
    conn = sqlite3.connect(_DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY, device_type TEXT, vendor TEXT, model TEXT,
    ip_address TEXT, protocol TEXT, criticality TEXT, fingerprint TEXT,
    asset_id TEXT, zone TEXT, first_seen TEXT, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, device_id TEXT,
    event_type TEXT, severity TEXT, source TEXT, message TEXT, data_json TEXT,
    evidence_hash TEXT, previous_hash TEXT
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, device_id TEXT,
    alert_type TEXT, severity TEXT, message TEXT, evidence_event_id INTEGER
);
CREATE TABLE IF NOT EXISTS configs (
    device_id TEXT PRIMARY KEY, config_hash TEXT, config_json TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS firmware (
    device_id TEXT PRIMARY KEY, firmware_version TEXT, firmware_hash TEXT,
    vendor TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS heartbeats (
    device_id TEXT PRIMARY KEY, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS schema_templates (
    id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT, event_type TEXT,
    schema_hash TEXT, schema_json TEXT, version INTEGER, first_seen TEXT, last_seen TEXT
);
CREATE TABLE IF NOT EXISTS schema_drifts (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT, device_id TEXT, source TEXT,
    event_type TEXT, old_schema_hash TEXT, new_schema_hash TEXT, changes_json TEXT,
    suggested_template_json TEXT, evidence_event_id INTEGER
);
CREATE TABLE IF NOT EXISTS dedup_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT, semantic_key TEXT UNIQUE, device_id TEXT,
    event_type TEXT, source TEXT, normalized_message TEXT, first_seen TEXT, last_seen TEXT,
    count INTEGER, severity TEXT, sample_message TEXT, summary TEXT, last_event_id INTEGER,
    dedup_method TEXT, last_similarity REAL
);
CREATE TABLE IF NOT EXISTS device_trust (
    device_id TEXT PRIMARY KEY, score INTEGER, status TEXT, identity_status TEXT,
    firmware_status TEXT, telemetry_status TEXT, config_status TEXT, health_status TEXT,
    reasons_json TEXT, updated_at TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT UNIQUE, created_at TEXT,
    rule_id TEXT, title TEXT, type TEXT, severity TEXT, asset_id TEXT, device_id TEXT,
    status TEXT, mitre TEXT, summary TEXT, intelligence_json TEXT
);
CREATE TABLE IF NOT EXISTS playbooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT, playbook_id TEXT UNIQUE, created_at TEXT,
    incident_id TEXT, title TEXT, attack_type TEXT, severity TEXT, asset_id TEXT,
    effectiveness INTEGER, playbook_json TEXT
);
CREATE TABLE IF NOT EXISTS validations (
    id INTEGER PRIMARY KEY AUTOINCREMENT, validated_at TEXT, playbook_id TEXT,
    trigger TEXT, still_exploitable INTEGER, result_json TEXT
);
"""


def init_db():
    with LOCK, connect() as conn:
        conn.executescript(SCHEMA)


def reset_db():
    with LOCK, connect() as conn:
        for t in ["devices", "events", "alerts", "configs", "firmware", "heartbeats",
                  "schema_templates", "schema_drifts", "dedup_groups", "device_trust",
                  "incidents", "playbooks", "validations"]:
            conn.execute(f"DELETE FROM {t}")


# ---------- devices ----------
def ensure_device(device_id: str):
    ts = now_iso()
    with LOCK, connect() as conn:
        conn.execute(
            "INSERT INTO devices(device_id, device_type, criticality, first_seen, last_seen) "
            "VALUES (?, 'unknown', 'low', ?, ?) "
            "ON CONFLICT(device_id) DO UPDATE SET last_seen=excluded.last_seen",
            (device_id, ts, ts))


def upsert_device(d: dict):
    raw = f"{d.get('device_type')}|{d.get('vendor')}|{d.get('model')}|{d.get('ip_address')}|{d.get('protocol')}"
    fp = hashlib.sha256(raw.encode()).hexdigest()
    ts = now_iso()
    with LOCK, connect() as conn:
        conn.execute(
            "INSERT INTO devices(device_id, device_type, vendor, model, ip_address, protocol, "
            "criticality, fingerprint, asset_id, zone, first_seen, last_seen) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(device_id) DO UPDATE SET device_type=excluded.device_type, vendor=excluded.vendor, "
            "model=excluded.model, ip_address=excluded.ip_address, protocol=excluded.protocol, "
            "criticality=excluded.criticality, fingerprint=excluded.fingerprint, asset_id=excluded.asset_id, "
            "zone=excluded.zone, last_seen=excluded.last_seen",
            (d.get("device_id"), d.get("device_type", "unknown"), d.get("vendor"), d.get("model"),
             d.get("ip_address"), d.get("protocol"), d.get("criticality", "low"), fp,
             d.get("asset_id"), d.get("zone"), ts, ts))


# ---------- events ----------
def get_last_event_hash() -> str:
    with LOCK, connect() as conn:
        row = conn.execute("SELECT evidence_hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
        return row[0] if row else "GENESIS"


def insert_event(event, evidence_hash: str, previous_hash: str) -> int:
    ensure_device(event.device_id)
    with LOCK, connect() as conn:
        cur = conn.execute(
            "INSERT INTO events(timestamp, device_id, event_type, severity, source, message, "
            "data_json, evidence_hash, previous_hash) VALUES (?,?,?,?,?,?,?,?,?)",
            (now_iso(), event.device_id, event.event_type, event.severity, event.source,
             event.message, json.dumps(event.data, sort_keys=True), evidence_hash, previous_hash))
        return int(cur.lastrowid)


def insert_alert(device_id, alert_type, severity, message, evidence_event_id=None):
    ensure_device(device_id)
    with LOCK, connect() as conn:
        conn.execute(
            "INSERT INTO alerts(timestamp, device_id, alert_type, severity, message, evidence_event_id) "
            "VALUES (?,?,?,?,?,?)",
            (now_iso(), device_id, alert_type, severity, message, evidence_event_id))


def list_rows(table: str, limit: int = 100, order: str = "rowid DESC"):
    allowed = {"devices", "events", "alerts", "configs", "firmware", "heartbeats",
               "schema_templates", "schema_drifts", "dedup_groups", "device_trust",
               "incidents", "playbooks", "validations"}
    if table not in allowed:
        raise ValueError("Invalid table")
    with LOCK, connect() as conn:
        rows = conn.execute(f"SELECT * FROM {table} ORDER BY {order} LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]


def count(table: str) -> int:
    with LOCK, connect() as conn:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
