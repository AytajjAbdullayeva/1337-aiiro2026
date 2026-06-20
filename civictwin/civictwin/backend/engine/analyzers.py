"""Health, configuration-drift and firmware-change analyzers."""
from __future__ import annotations
import json
from engine.integrity import hash_json
from engine.store import LOCK, connect, insert_alert, now_iso

HIGH_CPU, HIGH_MEMORY, HIGH_TEMP, LOW_BATTERY = 90, 90, 75, 15


def analyze_health(device_id, h: dict):
    alerts = []
    if h.get("cpu_percent") is not None and h["cpu_percent"] >= HIGH_CPU:
        alerts.append(("high_cpu", "high", f"High CPU usage: {h['cpu_percent']}%"))
    if h.get("memory_percent") is not None and h["memory_percent"] >= HIGH_MEMORY:
        alerts.append(("high_memory", "high", f"High memory usage: {h['memory_percent']}%"))
    if h.get("temperature_c") is not None and h["temperature_c"] >= HIGH_TEMP:
        alerts.append(("high_temperature", "medium", f"High temperature: {h['temperature_c']}C"))
    if h.get("battery_percent") is not None and h["battery_percent"] <= LOW_BATTERY:
        alerts.append(("low_battery", "medium", f"Low battery: {h['battery_percent']}%"))
    for at, sev, msg in alerts:
        insert_alert(device_id, at, sev, msg)
    return alerts


def update_config_and_detect_drift(device_id: str, config: dict):
    new_hash = hash_json(config)
    new_json = json.dumps(config, sort_keys=True)
    drift = None
    with LOCK, connect() as conn:
        old = conn.execute("SELECT config_hash, config_json FROM configs WHERE device_id=?", (device_id,)).fetchone()
        if old and old["config_hash"] != new_hash:
            old_config = json.loads(old["config_json"])
            changed = sorted(set(old_config) ^ set(config) | {k for k in config if old_config.get(k) != config.get(k)})
            drift = {"old_hash": old["config_hash"], "new_hash": new_hash, "changed_keys": changed}
            insert_alert(device_id, "configuration_drift", "high", f"Configuration drift. Changed keys: {changed}")
        conn.execute(
            "INSERT INTO configs(device_id, config_hash, config_json, updated_at) VALUES (?,?,?,?) "
            "ON CONFLICT(device_id) DO UPDATE SET config_hash=excluded.config_hash, "
            "config_json=excluded.config_json, updated_at=excluded.updated_at",
            (device_id, new_hash, new_json, now_iso()))
    return drift


def update_firmware_and_detect_change(device_id, firmware_version, firmware_hash, vendor):
    change = None
    with LOCK, connect() as conn:
        old = conn.execute("SELECT firmware_version, firmware_hash FROM firmware WHERE device_id=?", (device_id,)).fetchone()
        if old and old["firmware_hash"] != firmware_hash:
            change = {"old_version": old["firmware_version"], "new_version": firmware_version,
                      "old_hash": old["firmware_hash"], "new_hash": firmware_hash}
            insert_alert(device_id, "firmware_integrity_change", "critical",
                         "Firmware hash changed. Possible unauthorized update or tampering.")
        conn.execute(
            "INSERT INTO firmware(device_id, firmware_version, firmware_hash, vendor, updated_at) "
            "VALUES (?,?,?,?,?) ON CONFLICT(device_id) DO UPDATE SET firmware_version=excluded.firmware_version, "
            "firmware_hash=excluded.firmware_hash, vendor=excluded.vendor, updated_at=excluded.updated_at",
            (device_id, firmware_version, firmware_hash, vendor, now_iso()))
    return change
