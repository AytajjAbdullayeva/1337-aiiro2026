#!/usr/bin/env python3
"""
CivicTwin Sentinel — zero-dependency server.

Runs the entire platform (API + frontend) with nothing but the Python
standard library:

    python3 run.py

Then open http://127.0.0.1:8000

No pip install required. For the FastAPI/uvicorn variant see backend/main.py.
"""
from __future__ import annotations
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BACKEND = Path(__file__).resolve().parent / "backend"
DATA_DIR = Path(__file__).resolve().parent / "data"
sys.path.insert(0, str(BACKEND))

from engine import store, data_loader, pipeline, incidents, playbooks, topology, threatintel, simulation, reporting  # noqa: E402
from engine.intelligence import verify_telemetry_hash_chain, list_device_trust  # noqa: E402

store.init_db()

CONTENT_TYPES = {".html": "text/html", ".js": "application/javascript",
                 ".css": "text/css", ".json": "application/json", ".svg": "image/svg+xml"}


def collector_stats():
    return {t: store.count(t) for t in
            ["devices", "events", "alerts", "configs", "firmware", "schema_templates",
             "schema_drifts", "dedup_groups", "incidents", "playbooks", "validations"]}


# (method, compiled_regex) -> handler(match, body) returning a JSON-able object
ROUTES = []


def route(method, pattern):
    rx = re.compile("^" + pattern + "$")

    def deco(fn):
        ROUTES.append((method, rx, fn))
        return fn
    return deco


# ---------------- GET ----------------
@route("GET", r"/health")
def _health(m, b):
    return {"status": "running", "platform": "CivicTwin Sentinel", **collector_stats()}


@route("GET", r"/devices")
def _devices(m, b):
    return data_loader.smart_city_devices()


@route("GET", r"/collector/stats")
def _stats(m, b):
    return collector_stats()


@route("GET", r"/collector/events")
def _events(m, b):
    return store.list_rows("events", 100)


@route("GET", r"/collector/alerts")
def _alerts(m, b):
    return store.list_rows("alerts", 100)


@route("GET", r"/collector/devices")
def _cdevices(m, b):
    return store.list_rows("devices", 100)


@route("GET", r"/collector/schema/drifts")
def _drifts(m, b):
    return store.list_rows("schema_drifts", 100)


@route("GET", r"/collector/schema/templates")
def _templates(m, b):
    return store.list_rows("schema_templates", 100)


@route("GET", r"/collector/dedup/groups")
def _dedup(m, b):
    return store.list_rows("dedup_groups", 100)


@route("GET", r"/collector/trust/devices")
def _trust(m, b):
    return {"devices": list_device_trust()}


@route("GET", r"/collector/integrity/verify")
def _integrity(m, b):
    return verify_telemetry_hash_chain()


@route("GET", r"/collector/ai/status")
def _ai(m, b):
    return {"enabled": True, "available": True, "mode": "deterministic_offline_engine",
            "provider": "civictwin_local", "model": "semantic_alias_ai"}


@route("GET", r"/collector/logdb/scenarios")
def _scenarios(m, b):
    return data_loader.load("attack_scenarios.json")


@route("GET", r"/collector/logdb/feature-manifest")
def _manifest(m, b):
    return data_loader.load("feature_manifest.json")


# Decision intelligence
@route("GET", r"/incidents")
def _incidents(m, b):
    return {"incidents": incidents.list_incidents()}


@route("GET", r"/incidents/([^/]+)")
def _incident(m, b):
    inc = incidents.get_incident(m.group(1))
    return inc or {"error": "not found"}


@route("GET", r"/incidents/([^/]+)/report")
def _report(m, b):
    inc = incidents.get_incident(m.group(1))
    if not inc:
        return {"error": "not found"}
    return reporting.generate_reports(inc)


@route("GET", r"/topology/graph")
def _topo(m, b):
    return topology.topology_graph()


@route("GET", r"/topology/blast/([^/]+)")
def _blast(m, b):
    return topology.blast_radius(m.group(1))


@route("GET", r"/topology/citizens/([^/]+)")
def _citizens(m, b):
    return topology.citizen_impact(m.group(1))


@route("GET", r"/threatintel/feed")
def _feed(m, b):
    return data_loader.load("threat_intel.json")


@route("GET", r"/playbooks")
def _playbooks(m, b):
    return {"playbooks": playbooks.list_playbooks()}


@route("GET", r"/validations")
def _validations(m, b):
    return {"validations": playbooks.list_validations()}


@route("GET", r"/simulation/containment/([^/]+)")
def _sim(m, b):
    return simulation.simulate_containment(m.group(1), "isolate")


# ---------------- POST ----------------
@route("POST", r"/collector/ingest/event")
def _ingest(m, b):
    return pipeline.ingest_event(b or {})


@route("POST", r"/collector/logdb/seed-baseline")
def _seed(m, b):
    res = pipeline.seed_baseline()
    return {"ok": True, "baseline_records": len(res)}


@route("POST", r"/collector/logdb/register-devices")
def _regdev(m, b):
    created = pipeline.register_logdb_devices()
    return {"ok": True, "registered": len(created), "devices": created}


@route("POST", r"/collector/logdb/run-scenario/([^/]+)")
def _runsc(m, b):
    return pipeline.run_scenario(m.group(1))


@route("POST", r"/collector/logdb/run-all")
def _runall(m, b):
    return pipeline.run_all()


@route("POST", r"/incidents/evaluate")
def _eval(m, b):
    created = incidents.evaluate_incidents()
    return {"ok": True, "incidents_created": len(created), "incidents": created}


@route("POST", r"/playbooks/generate")
def _genpb(m, b):
    return {"ok": True, "playbooks": playbooks.generate_all_playbooks()}


@route("POST", r"/playbooks/validate")
def _valpb(m, b):
    return {"ok": True, "validations": playbooks.validate_all((b or {}).get("trigger", "manual"))}


@route("POST", r"/demo/full")
def _demo(m, b):
    """One-click: seed, run every scenario, build playbooks, validate."""
    store.reset_db()
    for sc in [s["scenario_id"] for s in data_loader.load("attack_scenarios.json")["scenarios"]]:
        pipeline.run_scenario(sc, include_baseline=True)
    pbs = playbooks.generate_all_playbooks()
    vals = playbooks.validate_all("post-demo")
    return {"ok": True, "incidents": len(incidents.list_incidents()),
            "playbooks": len(pbs), "validations": len(vals)}


@route("POST", r"/reset")
def _reset(m, b):
    store.reset_db()
    return {"ok": True, "reset": True}


def dispatch(method, path, body):
    for mth, rx, fn in ROUTES:
        if mth == method:
            mt = rx.match(path)
            if mt:
                return fn(mt, body)
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):  # quiet
        pass

    def _send_json(self, obj, code=200):
        body = json.dumps(obj, default=str).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path):
        if not path.exists() or not path.is_file():
            self._send_json({"error": "not found"}, 404)
            return
        ct = CONTENT_TYPES.get(path.suffix, "application/octet-stream")
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/" or path == "/index.html":
            return self._send_file(DATA_DIR / "index.html")
        if path.startswith("/static/"):
            return self._send_file(DATA_DIR / path[len("/static/"):])
        if path in ("/app.js", "/style.css"):
            return self._send_file(DATA_DIR / path.lstrip("/"))
        try:
            result = dispatch("GET", path, None)
        except Exception as e:
            return self._send_json({"error": str(e)}, 500)
        if result is None:
            return self._send_json({"error": "not found", "path": path}, 404)
        self._send_json(result)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            body = json.loads(raw) if raw else {}
        except Exception:
            body = {}
        try:
            result = dispatch("POST", path, body)
        except Exception as e:
            import traceback
            traceback.print_exc()
            return self._send_json({"error": str(e)}, 500)
        if result is None:
            return self._send_json({"error": "not found", "path": path}, 404)
        self._send_json(result)


def main(host="127.0.0.1", port=8000):
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"CivicTwin Sentinel running →  http://{host}:{port}")
    print("Zero dependencies. Press Ctrl+C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    p = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    main(port=p)
