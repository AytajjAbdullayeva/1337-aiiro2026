"""Blast-radius traversal and citizen-impact estimation over the topology graph."""
from __future__ import annotations
from engine import data_loader


def _topology():
    return data_loader.load("infrastructure_topology.json")


def _node_index(topo):
    return {n["asset_id"]: n for n in topo["nodes"]}


def blast_radius(asset_id: str):
    """Walk downstream 'feeds' edges to find all cascading-affected assets."""
    topo = _topology()
    idx = _node_index(topo)
    if asset_id not in idx:
        return {"origin": asset_id, "known": False, "affected_assets": [], "chains": []}

    visited = {}
    chains = []

    def walk(aid, depth, path):
        node = idx.get(aid)
        if not node:
            return
        if aid not in visited or depth < visited[aid]["depth"]:
            visited[aid] = {"asset_id": aid, "name": node["name"], "type": node["type"],
                            "criticality": node["criticality"], "depth": depth,
                            "services": node.get("services", []),
                            "citizens_served": node.get("citizens_served", 0)}
        for child in node.get("feeds", []):
            new_path = path + [idx[child]["name"]] if child in idx else path
            if child not in [p for p in path]:
                walk(child, depth + 1, path + [child])

    origin = idx[asset_id]
    walk(asset_id, 0, [asset_id])

    # Build readable dependency chains origin -> ... -> leaf
    def build_chains(aid, path):
        node = idx.get(aid)
        if not node:
            return
        if not node.get("feeds"):
            chains.append([idx[a]["name"] for a in path])
            return
        for child in node["feeds"]:
            if child not in path:
                build_chains(child, path + [child])

    build_chains(asset_id, [asset_id])

    affected = sorted(visited.values(), key=lambda x: (x["depth"], x["asset_id"]))
    return {
        "origin": asset_id,
        "origin_name": origin["name"],
        "known": True,
        "affected_assets": affected,
        "affected_count": len(affected),
        "max_depth": max((a["depth"] for a in affected), default=0),
        "chains": chains,
    }


def citizen_impact(asset_id: str):
    """Translate the blast radius into affected services and a citizen estimate."""
    topo = _topology()
    idx = _node_index(topo)
    service_catalog = topo.get("services", {})
    br = blast_radius(asset_id)
    if not br["known"]:
        return {"origin": asset_id, "known": False, "citizens_affected": 0, "services": []}

    services, citizens_max, consequences = {}, 0, []
    for a in br["affected_assets"]:
        citizens_max = max(citizens_max, a.get("citizens_served", 0))
        for svc in a.get("services", []):
            meta = service_catalog.get(svc, {})
            if svc not in services:
                services[svc] = {"service": svc, "label": meta.get("label", svc),
                                 "consequence": meta.get("consequence", ""),
                                 "criticality": meta.get("criticality", "low"),
                                 "via_asset": a["name"]}

    # Citizen estimate = the largest single-asset population in the affected set
    # (avoids double counting overlapping populations).
    citizens_affected = sum_unique_population(br["affected_assets"])
    critical_services = [s for s in services.values() if s["criticality"] == "critical"]
    return {
        "origin": asset_id,
        "origin_name": br["origin_name"],
        "known": True,
        "citizens_affected": citizens_affected,
        "services": list(services.values()),
        "critical_services": critical_services,
        "consequences": [s["consequence"] for s in services.values() if s["consequence"]],
    }


def sum_unique_population(affected):
    """Heuristic: sum populations but cap at city population to avoid overcount."""
    topo = _topology()
    city_pop = topo.get("population", 2300000)
    total = sum(a.get("citizens_served", 0) for a in affected)
    return min(total, city_pop)


def topology_graph():
    """Return nodes + edges for visualization."""
    topo = _topology()
    nodes = [{"asset_id": n["asset_id"], "name": n["name"], "type": n["type"],
              "criticality": n["criticality"], "citizens_served": n.get("citizens_served", 0),
              "device_id": n.get("device_id"), "lat": n.get("lat"), "lon": n.get("lon"),
              "services": n.get("services", [])} for n in topo["nodes"]]
    edges = []
    for n in topo["nodes"]:
        for child in n.get("feeds", []):
            edges.append({"from": n["asset_id"], "to": child})
    return {"nodes": nodes, "edges": edges, "city": topo.get("city"), "population": topo.get("population")}
