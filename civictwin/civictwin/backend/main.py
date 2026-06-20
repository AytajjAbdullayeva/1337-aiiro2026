"""
Optional FastAPI variant of CivicTwin Sentinel.

The zero-dependency server in ../run.py is the canonical, fully self-contained
app and needs no installation. This FastAPI version is provided for teams who
want OpenAPI docs (/docs), uvicorn, or to mount the engine in a larger service.
It imports the *exact same* engine package, so behaviour is identical.

    pip install -r requirements.txt
    uvicorn main:app --reload --port 8000

Then open http://127.0.0.1:8000/docs
"""
from __future__ import annotations
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse

from engine import store, data_loader, pipeline, incidents, playbooks, topology, simulation, reporting
from engine.intelligence import verify_telemetry_hash_chain, list_device_trust

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
store.init_db()

app = FastAPI(title="CivicTwin Sentinel", version="1.0",
              description="AI-driven cyber-physical security platform for smart cities.")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def _stats():
    return {t: store.count(t) for t in
            ["devices", "events", "alerts", "configs", "firmware", "schema_templates",
             "schema_drifts", "dedup_groups", "incidents", "playbooks", "validations"]}


# ---- frontend ----
@app.get("/", include_in_schema=False)
def index():
    return FileResponse(DATA_DIR / "index.html")


@app.get("/app.js", include_in_schema=False)
def appjs():
    return FileResponse(DATA_DIR / "app.js", media_type="application/javascript")


@app.get("/style.css", include_in_schema=False)
def css():
    return FileResponse(DATA_DIR / "style.css", media_type="text/css")


# ---- API (mirrors run.py) ----
@app.get("/health")
def health():
    return {"status": "running", "platform": "CivicTwin Sentinel", **_stats()}


@app.get("/devices")
def devices():
    return data_loader.smart_city_devices()


@app.get("/collector/stats")
def stats():
    return _stats()


@app.get("/collector/events")
def events():
    return store.list_rows("events", 100)


@app.get("/collector/alerts")
def alerts():
    return store.list_rows("alerts", 100)


@app.get("/collector/devices")
def cdevices():
    return store.list_rows("devices", 100)


@app.get("/collector/schema/drifts")
def drifts():
    return store.list_rows("schema_drifts", 100)


@app.get("/collector/schema/templates")
def templates():
    return store.list_rows("schema_templates", 100)


@app.get("/collector/dedup/groups")
def dedup():
    return store.list_rows("dedup_groups", 100)


@app.get("/collector/trust/devices")
def trust():
    return {"devices": list_device_trust()}


@app.get("/collector/integrity/verify")
def integrity():
    return verify_telemetry_hash_chain()


@app.get("/collector/ai/status")
def ai_status():
    return {"enabled": True, "available": True, "mode": "deterministic_offline_engine"}


@app.get("/collector/logdb/scenarios")
def scenarios():
    return data_loader.load("attack_scenarios.json")


@app.get("/collector/logdb/feature-manifest")
def manifest():
    return data_loader.load("feature_manifest.json")


@app.get("/incidents")
def list_incidents():
    return {"incidents": incidents.list_incidents()}


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str):
    return incidents.get_incident(incident_id) or JSONResponse({"error": "not found"}, 404)


@app.get("/incidents/{incident_id}/report")
def report(incident_id: str):
    inc = incidents.get_incident(incident_id)
    return reporting.generate_reports(inc) if inc else JSONResponse({"error": "not found"}, 404)


@app.get("/topology/graph")
def topo():
    return topology.topology_graph()


@app.get("/topology/blast/{asset_id}")
def blast(asset_id: str):
    return topology.blast_radius(asset_id)


@app.get("/topology/citizens/{asset_id}")
def citizens(asset_id: str):
    return topology.citizen_impact(asset_id)


@app.get("/threatintel/feed")
def feed():
    return data_loader.load("threat_intel.json")


@app.get("/playbooks")
def list_pb():
    return {"playbooks": playbooks.list_playbooks()}


@app.get("/validations")
def list_val():
    return {"validations": playbooks.list_validations()}


@app.get("/simulation/containment/{asset_id}")
def sim(asset_id: str):
    return simulation.simulate_containment(asset_id, "isolate")


# ---- POST ----
@app.post("/collector/ingest/event")
def ingest(payload: dict):
    return pipeline.ingest_event(payload)


@app.post("/collector/logdb/seed-baseline")
def seed():
    return {"ok": True, "baseline_records": len(pipeline.seed_baseline())}


@app.post("/collector/logdb/register-devices")
def regdev():
    created = pipeline.register_logdb_devices()
    return {"ok": True, "registered": len(created)}


@app.post("/collector/logdb/run-scenario/{scenario_id}")
def runsc(scenario_id: str):
    return pipeline.run_scenario(scenario_id)


@app.post("/collector/logdb/run-all")
def runall():
    return pipeline.run_all()


@app.post("/incidents/evaluate")
def evaluate():
    created = incidents.evaluate_incidents()
    return {"ok": True, "incidents_created": len(created), "incidents": created}


@app.post("/playbooks/generate")
def genpb():
    return {"ok": True, "playbooks": playbooks.generate_all_playbooks()}


@app.post("/playbooks/validate")
def valpb(payload: dict = None):
    return {"ok": True, "validations": playbooks.validate_all((payload or {}).get("trigger", "manual"))}


@app.post("/demo/full")
def demo():
    store.reset_db()
    for sc in [s["scenario_id"] for s in data_loader.load("attack_scenarios.json")["scenarios"]]:
        pipeline.run_scenario(sc, include_baseline=True)
    pbs = playbooks.generate_all_playbooks()
    vals = playbooks.validate_all("post-demo")
    return {"ok": True, "incidents": len(incidents.list_incidents()),
            "playbooks": len(pbs), "validations": len(vals)}


@app.post("/reset")
def reset():
    store.reset_db()
    return {"ok": True, "reset": True}
