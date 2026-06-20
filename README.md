<<<<<<< HEAD
# CivicTwin Sentinel

**An AI-driven cyber-physical security platform for smart cities.**
Sentinel fuses IoT/OT telemetry, ICS protocol monitoring and threat intelligence into a live digital twin of a city's critical infrastructure. For any event it answers the five operational questions:

> **What happened · Why · What's affected · How many citizens are at risk · What is the safest next action**

It correlates raw signals into incidents, traces the cascading **blast radius** across dependent infrastructure, estimates **citizens at risk**, runs a **multi-agent investigation**, and **simulates the response** under governance rules before any action is recommended.

---

## Quick start (zero dependencies)

The primary application is **pure Python standard library** — no `pip install`, no build step.

```bash
cd civictwin
python3 run.py
```

Open **http://127.0.0.1:8000** and click **▶ Run Full Demo** (the console also auto-seeds on first load).

> Requires Python 3.9+. Internet is only used for map tiles and web fonts; the platform itself runs fully offline.

### Optional: FastAPI variant (OpenAPI docs)

A drop-in FastAPI app that imports the **same engine** is provided for teams that want `/docs` and uvicorn:

```bash
cd civictwin/backend
pip install -r requirements.txt
uvicorn main:app --port 8000
# → http://127.0.0.1:8000/docs
```

---

## What the demo shows

Running the demo replays three coordinated attack scenarios against the Baku digital twin:

| Scenario | Incident | Severity | Citizens at risk |
|---|---|---|---|
| Water SCADA attack | Unauthorized Modbus write + safety-limit breach + telemetry suppression | **CRITICAL** | ~622,300 |
| Hospital IoT compromise | Firmware tampering + gateway isolation | **HIGH** | ~92,300 |
| Traffic manipulation | NTCIP signal-timing change | **MEDIUM** | ~145,000 |

Open any incident to see the full intelligence dossier: AI reasoning narrative, the severity factor breakdown, the animated blast-radius cascade graph, citizen impact, threat-intel matches, the five-agent investigation, the governance-checked response, and four audience-specific reports (SOC / Operators / Executives / Regulators).

---

## Architecture

```
civictwin/
├── run.py                     # Zero-dependency stdlib server (canonical app)
├── backend/
│   ├── main.py                # Optional FastAPI app (same engine)
│   ├── requirements.txt       # Only for the FastAPI variant
│   ├── devices.json           # Smart-city IoT devices (map)
│   ├── engine/                # All business logic — pure stdlib, no deps
│   │   ├── store.py           # SQLite storage (single source of truth)
│   │   ├── models.py          # Lightweight event/device models
│   │   ├── integrity.py       # Tamper-evident hash chain
│   │   ├── schema_ai.py       # AI schema-evolution parser
│   │   ├── intelligence.py    # Schema drift, semantic dedup, device trust
│   │   ├── threatintel.py     # MISP-style IOC correlation
│   │   ├── topology.py        # Blast radius + citizen impact
│   │   ├── severity.py        # Advanced composite severity
│   │   ├── reasoning.py       # Explainable attack narrative
│   │   ├── agents.py          # Agent mesh (triage/intel/forensics/containment/skeptic)
│   │   ├── simulation.py      # Response simulation + governance
│   │   ├── incidents.py       # Smart incident correlation engine
│   │   ├── reporting.py       # Multi-audience reports
│   │   ├── playbooks.py       # Playbook generation + continuous validation
│   │   ├── pipeline.py        # Ingestion + scenario runner
│   │   └── data_loader.py     # JSON "log database" loader
│   └── log_database/          # Devices, events, rules, topology, threat intel (JSON)
└── data/                      # Frontend (index.html, app.js, style.css)
```

The servers are thin transports. **All logic lives in `engine/`**, so the stdlib server and the FastAPI app behave identically.

---

## Feature → engine → endpoint map

| Capability | Module | Key endpoint |
|---|---|---|
| IoT/OT log collector | `pipeline` | `POST /collector/ingest/event` |
| AI schema evolution | `schema_ai`, `intelligence` | `GET /collector/schema/drifts` |
| Telemetry hash chain | `integrity` | `GET /collector/integrity/verify` |
| Device trust engine | `intelligence` | `GET /collector/trust/devices` |
| Firmware change detection | `analyzers` | (alerts) `GET /collector/alerts` |
| Semantic log dedup | `intelligence` | `GET /collector/dedup/groups` |
| Smart incident engine | `incidents` | `GET /incidents`, `POST /incidents/evaluate` |
| Blast radius analysis | `topology` | `GET /topology/blast/{asset}` |
| Citizen impact | `topology` | `GET /topology/citizens/{asset}` |
| Advanced severity | `severity` | (in incident) `GET /incidents/{id}` |
| MISP threat intel | `threatintel` | `GET /threatintel/feed` |
| AI reasoning engine | `reasoning` | (in incident dossier) |
| Agent mesh | `agents` | (in incident dossier) |
| Simulation & governance | `simulation` | `GET /simulation/containment/{asset}` |
| Automated reporting | `reporting` | `GET /incidents/{id}/report` |
| Attack playbook & validation | `playbooks` | `GET /playbooks`, `POST /playbooks/validate` |
| One-click demo | — | `POST /demo/full` |

---

## How it works (the decision pipeline)

1. **Ingest** — raw vendor logs are normalized by the schema-evolution parser onto a canonical event, hash-chained for tamper evidence, then run through schema-drift detection, semantic dedup and device-trust scoring.
2. **Correlate** — the incident engine matches correlated events against `incident_rules.json` per asset.
3. **Enrich** — each incident is scored by the severity engine and enriched with blast radius, citizen impact, threat-intel matches, an explainable reasoning narrative, the agent mesh, and a governance-checked simulation.
4. **Act** — the simulation engine checks whether the recommended containment would itself disrupt critical citizen services, and only auto-approves when it is safe; otherwise it proposes a staged response and flags it for human authorization.
5. **Learn** — confirmed incidents become reusable attack playbooks that are continuously re-validated against the current infrastructure.

All reasoning is **deterministic and offline** — reproducible for a demo and free of external model calls.

---

## Notes

* State is stored in `backend/civictwin.db` (SQLite), created automatically. Delete it for a clean slate, or call `POST /reset`.
* The map uses Leaflet with CARTO dark tiles; markers are vector and render even if tiles are blocked.
* Data is illustrative (Baku smart-city scenario) and intended for demonstration.
=======
# 1337-aiiro2026
>>>>>>> 2341923c9adc581d4fc212c0a616b1304b7f84bd
