/* ===== CivicTwin Sentinel — console app ===== */
const API = "";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const fmt = n => (n || 0).toLocaleString();

async function get(p) { const r = await fetch(API + p); if (!r.ok) throw new Error(p); return r.json(); }
async function post(p, body) {
  const r = await fetch(API + p, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
  if (!r.ok) throw new Error(p); return r.json();
}
function toast(msg) {
  const t = document.createElement("div"); t.className = "toast"; t.innerHTML = msg;
  document.body.appendChild(t); setTimeout(() => t.remove(), 3200);
}

const state = { incidents: [], topology: null, selected: null, mapInited: false, map: null, markers: [] };

/* ---------- nav ---------- */
const TITLES = { overview: "Overview", incidents: "Incident Operations", map: "City Digital Twin",
  topology: "Blast Radius Analysis", threat: "Threat Intelligence", collector: "Intelligent Log Collector",
  playbooks: "Attack Playbooks & Validation", analytics: "Analytics" };

function show(view) {
  $$(".nav-item").forEach(b => b.classList.toggle("active", b.dataset.view === view));
  $$(".view").forEach(v => v.classList.remove("active"));
  $("#view-" + view).classList.add("active");
  $("#viewTitle").textContent = TITLES[view] || view;
  if (view === "map") initMap();
  if (view === "topology") renderTopology();
  if (view === "analytics") renderAnalytics();
}
$("#nav").addEventListener("click", e => { const b = e.target.closest(".nav-item"); if (b) show(b.dataset.view); });
document.addEventListener("click", e => { const j = e.target.closest("[data-jump]"); if (j) show(j.dataset.jump); });

/* ---------- clock ---------- */
function tick() {
  try {
    const t = new Date().toLocaleTimeString("en-GB", { timeZone: "Asia/Baku", hour12: false });
    $("#clock").textContent = t + " AZT";
  } catch { $("#clock").textContent = new Date().toLocaleTimeString(); }
}
setInterval(tick, 1000); tick();

/* ---------- bootstrapping ---------- */
async function refreshAll() {
  await Promise.all([loadIncidents(), loadOverview(), loadThreat(), loadCollector(), loadPlaybooks()]);
}
async function loadOverview() {
  const h = await get("/health").catch(() => ({}));
  const incs = state.incidents;
  const crit = incs.filter(i => i.severity === "CRITICAL").length;
  const citizens = incs.reduce((m, i) => Math.max(m, i.intelligence?.citizen_impact?.citizens_affected || 0), 0);
  const cards = [
    { k: "Active Incidents", v: incs.length, cls: incs.length ? "crit" : "", meta: crit + " critical", accent: true },
    { k: "Citizens At Risk", v: fmt(citizens), cls: "cyan", meta: "peak single incident" },
    { k: "Telemetry Events", v: fmt(h.events || 0), cls: "amber", meta: "hash-chained" },
    { k: "Devices Monitored", v: fmt(h.devices || 0), cls: "", meta: (h.alerts || 0) + " alerts" },
    { k: "Playbooks", v: fmt(h.playbooks || 0), cls: "trust", meta: (h.validations || 0) + " validations" },
  ];
  $("#ovMetrics").innerHTML = cards.map(c =>
    `<div class="metric ${c.accent ? "accent" : ""}"><div class="k">${c.k}</div><div class="v ${c.cls}">${c.v}</div><div class="meta">${c.meta}</div></div>`).join("");

  $("#ovIncidents").innerHTML = incs.length ? incs.map(incRow).join("") :
    `<div class="empty-hint">No incidents yet. Run the demo to generate the live picture.</div>`;
  updateThreatLevel();
}
function incRow(i) {
  const ci = i.intelligence?.citizen_impact?.citizens_affected || 0;
  const b = i.intelligence?.blast_radius?.affected_count || 1;
  return `<div class="inc-card b-${i.severity}" onclick="openIncident('${i.incident_id}')">
    <h4>${i.title}</h4>
    <div class="row"><span class="chip ${i.severity}">${i.severity}</span>
      <span>${i.asset_name || i.asset_id}</span>·<span class="cit">${fmt(ci)} citizens</span>·<span>${b} assets</span></div></div>`;
}
function updateThreatLevel() {
  const el = $("#threatLevel"); const incs = state.incidents;
  if (incs.some(i => i.severity === "CRITICAL")) { el.textContent = "THREAT · CRITICAL"; el.className = "threat-pill critical"; }
  else if (incs.some(i => i.severity === "HIGH")) { el.textContent = "THREAT · ELEVATED"; el.className = "threat-pill elevated"; }
  else { el.textContent = incs.length ? "THREAT · GUARDED" : "THREAT · NOMINAL"; el.className = "threat-pill"; }
}

/* ---------- incidents ---------- */
async function loadIncidents() {
  const r = await get("/incidents").catch(() => ({ incidents: [] }));
  state.incidents = r.incidents || [];
  const order = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  state.incidents.sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9));
  $("#nav-inc").textContent = state.incidents.length;
  $("#incList").innerHTML = state.incidents.length ? state.incidents.map(incCard).join("") :
    `<div class="empty-hint">No incidents.<br><button class="btn primary" onclick="runDemo()">▶ Run demo</button></div>`;
}
function incCard(i) {
  const ci = i.intelligence?.citizen_impact?.citizens_affected || 0;
  const sc = i.intelligence?.severity?.score ?? "";
  return `<div class="inc-card b-${i.severity} ${state.selected === i.incident_id ? "active" : ""}" onclick="openIncident('${i.incident_id}')">
    <h4>${i.title}</h4>
    <div class="row"><span class="chip ${i.severity}">${i.severity} ${sc}</span></div>
    <div class="row" style="margin-top:6px"><span>${i.asset_name || i.asset_id}</span></div>
    <div class="row" style="margin-top:4px"><span class="cit">${fmt(ci)} citizens at risk</span></div></div>`;
}

async function openIncident(id) {
  state.selected = id;
  show("incidents");
  $$("#incList .inc-card").forEach(c => c.classList.remove("active"));
  await loadIncidents();
  const inc = state.incidents.find(i => i.incident_id === id);
  if (!inc) return;
  const t = inc.intelligence;
  const sev = t.severity, ci = t.citizen_impact, blast = t.blast_radius, ti = t.threat_intel || [], rz = t.reasoning, gov = t.governance;

  $("#incDetail").innerHTML = `
    <div class="det-head">
      <h3>${inc.title}</h3>
      <div class="tags">
        <span class="chip ${inc.severity}">${inc.severity} · ${sev.score}/100</span>
        <span class="tag mitre">${inc.mitre || "MITRE N/A"}</span>
        <span class="tag">${inc.asset_name || inc.asset_id}</span>
        <span class="tag">${inc.incident_id}</span>
      </div>
    </div>
    <div class="det-body">
      <div class="block"><div class="label">⊜ AI Reasoning · what happened & why</div>
        <div class="narrative">${rz.narrative}</div>
        <div class="muted" style="margin-top:8px;font-family:var(--mono);font-size:11px">classification: ${rz.classification} · confidence ${(rz.confidence*100).toFixed(0)}%</div>
      </div>

      <div class="block"><div class="label">▰ Advanced Severity · contributing factors</div>
        <div class="sev-top">
          <div class="sev-score ${inc.severity === 'CRITICAL' ? 'sev-critical' : inc.severity === 'HIGH' ? 'sev-high' : ''}" style="color:${scoreColor(sev.score)}">${sev.score}</div>
          <div class="sev-bars">${factorBars(sev.factors)}</div>
        </div>
      </div>

      <div class="block"><div class="label">⤳ Blast Radius · cascading dependencies</div>
        <div class="blast-wrap"><svg class="blast-svg" id="incBlast" viewBox="0 0 900 420" preserveAspectRatio="xMidYMid meet"></svg></div>
      </div>

      <div class="block"><div class="label">⚇ Citizen Impact</div>
        <div class="citizen-hero"><span class="n">${fmt(ci.citizens_affected)}</span><span class="l">citizens potentially affected</span></div>
        <div class="svc-grid">${(ci.services||[]).map(s=>`<div class="svc ${s.criticality==='critical'?'crit':''}"><div class="sn">${s.criticality==='critical'?'⛔':'•'} ${s.label}</div><div class="sc">${s.consequence||''}</div></div>`).join("")}</div>
      </div>

      ${ti.length ? `<div class="block"><div class="label">☣ Threat Intelligence · ${ti.length} match(es)</div>
        <div class="ti-grid">${ti.map(h=>`<div class="ti-card"><div class="tv">${h.indicator}</div><div class="tt">${h.threat}</div><div class="muted" style="font-size:11px;font-family:var(--mono)">${h.type} · ${h.category} · ${h.confidence}%</div></div>`).join("")}</div></div>` : ""}

      <div class="block"><div class="label">⬡ Agent Mesh · multi-agent investigation</div>
        <div class="agents">${(t.agent_mesh||[]).map(agentCard).join("")}</div>
      </div>

      <div class="block"><div class="label">⚖ Simulation & Governance · safest next action</div>
        ${govBox(gov)}
      </div>

      <div class="block"><div class="label">▤ Automated Reports</div>
        <div class="rtabs" id="rtabs"></div>
        <div class="report-body" id="reportBody"></div>
      </div>
    </div>`;

  drawBlastGraph($("#incBlast"), inc.asset_id);
  loadReports(id);
}
function scoreColor(s){ return s>=80?'var(--crit)':s>=60?'var(--high)':s>=35?'var(--med)':'var(--low)'; }
function factorBars(f) {
  const labels = { technical_risk:"Technical risk", infrastructure_value:"Infra value", population_impact:"Population", dependency_cascade:"Cascade", time_to_failure:"Time-to-failure", threat_intel_boost:"Threat-intel" };
  return Object.entries(f).map(([k,v])=>`<div class="fbar"><span class="fl">${labels[k]||k}</span><div class="track"><div class="fill" style="width:${Math.round(v*100)}%"></div></div><span class="fv">${v.toFixed(2)}</span></div>`).join("");
}
function agentCard(a) {
  const verdict = a.verdict ? `<span class="chip ${a.verdict==='uphold'?'HIGH':'MEDIUM'}" style="margin-left:6px">${a.verdict}</span>` : "";
  return `<div class="agent"><div class="an"><span class="agent-dot"></span>${a.agent}${verdict}</div>
    <div class="ar">${a.role}</div><div class="af">${a.finding}</div>
    <div class="acts">${(a.actions||[]).map(x=>`<div class="act">${x}</div>`).join("")}</div></div>`;
}
function govBox(gov) {
  if (!gov) return "";
  const ok = gov.approved; const r = gov.result || {};
  return `<div class="gov ${ok?'ok':'block'}"><div class="gi">${ok?'✅':'⚠️'}</div>
    <div><div class="gt">${ok?'Auto-approved containment':'Human authorization required'}</div>
    <div class="gd">${gov.governance_note}</div>
    ${r.recommendation?`<div class="gd" style="margin-top:7px"><b style="color:var(--text)">Recommended:</b> ${r.recommendation.replace(/_/g,' ')} — ${r.rationale||''}</div>`:''}
    ${(r.critical_services_at_risk&&r.critical_services_at_risk.length)?`<div class="gd" style="margin-top:6px">Critical services that would be disrupted by isolation: ${r.critical_services_at_risk.join(', ')}</div>`:''}
    </div></div>`;
}
async function loadReports(id) {
  const rep = await get(`/incidents/${id}/report`).catch(()=>null); if (!rep) return;
  const tabs = [["soc","SOC"],["operator","Operators"],["executive","Executives"],["regulator","Regulators"]];
  $("#rtabs").innerHTML = tabs.map((t,i)=>`<div class="rtab ${i===0?'active':''}" onclick="showReport('${t[0]}',this)">${t[1]}</div>`).join("");
  window._reports = rep; renderReport("soc");
}
function showReport(k, el){ $$("#rtabs .rtab").forEach(t=>t.classList.remove("active")); el.classList.add("active"); renderReport(k); }
function renderReport(k) {
  const r = window._reports[k]; if (!r) return;
  let rows = "";
  for (const [key,val] of Object.entries(r)) {
    if (key==="audience"||key==="headline") continue;
    if (Array.isArray(val)) rows += val.map(v=>`<li>${typeof v==='object'?JSON.stringify(v):v}</li>`).join("");
    else rows += `<li><b style="color:var(--muted)">${key.replace(/_/g,' ')}:</b> ${val}</li>`;
  }
  $("#reportBody").innerHTML = `<h5>${r.headline||r.audience}</h5><ul>${rows}</ul>`;
}

/* ---------- blast graph (signature element) ---------- */
async function drawBlastGraph(svg, originId) {
  if (!state.topology) state.topology = await get("/topology/graph").catch(()=>null);
  const blast = await get("/topology/blast/" + originId).catch(()=>null);
  if (!state.topology || !svg) return;
  const affected = new Set((blast?.affected_assets||[]).map(a=>a.asset_id));
  const depthOf = {}; (blast?.affected_assets||[]).forEach(a=>depthOf[a.asset_id]=a.depth);

  // layered layout by BFS depth from origin across the whole graph
  const nodes = state.topology.nodes, edges = state.topology.edges;
  const idx = Object.fromEntries(nodes.map(n=>[n.asset_id,n]));
  const layer = {}; layer[originId]=0;
  let frontier=[originId], d=0;
  while (frontier.length){ const nf=[]; frontier.forEach(id=>{ edges.filter(e=>e.from===id).forEach(e=>{ if(layer[e.to]===undefined){layer[e.to]=layer[id]+1; nf.push(e.to);} }); }); frontier=nf; d++; }
  // include non-reached as far layer
  nodes.forEach(n=>{ if(layer[n.asset_id]===undefined) layer[n.asset_id]=Math.max(0,...Object.values(layer))+1; });

  const layers={}; Object.entries(layer).forEach(([id,l])=>{(layers[l]=layers[l]||[]).push(id);});
  const W=900, H=420, padX=70, colW=(W-2*padX)/Math.max(1,Object.keys(layers).length-1||1);
  const pos={};
  Object.entries(layers).forEach(([l,ids])=>{ const n=ids.length; ids.forEach((id,i)=>{ pos[id]={x:padX+(+l)*colW, y:H/(n+1)*(i+1)}; }); });

  const sevColor = c => c==='critical'?'#ff4d5e':c==='high'?'#ff8a3d':c==='low'?'#4ade80':'#5fb2f0';
  let g = "";
  // edges
  edges.forEach(e=>{ const a=pos[e.from],b=pos[e.to]; if(!a||!b) return;
    const on = (e.from===originId||affected.has(e.from)) && affected.has(e.to);
    g += `<path d="M${a.x+58},${a.y} C${a.x+58+colW/2},${a.y} ${b.x-58-colW/2},${b.y} ${b.x-58},${b.y}" fill="none" stroke="${on?'#ff9e2c':'#243443'}" stroke-width="${on?2.2:1.2}" opacity="${on?0.9:0.4}" ${on?'stroke-dasharray="6 4"':''}>${on?'<animate attributeName="stroke-dashoffset" from="20" to="0" dur="1s" repeatCount="indefinite"/>':''}</path>`;
  });
  // nodes
  nodes.forEach((n,i)=>{ const p=pos[n.asset_id]; if(!p) return;
    const isOrigin=n.asset_id===originId, isAff=affected.has(n.asset_id);
    const fill=isOrigin?'#2a1206':isAff?'#1f1308':'#131d28';
    const stroke=isOrigin?'#ff4d5e':isAff?'#ff9e2c':'#243443';
    g += `<g class="bnode" style="opacity:0"><animate attributeName="opacity" from="0" to="1" dur="0.4s" begin="${i*0.08}s" fill="freeze"/>
      <rect x="${p.x-58}" y="${p.y-22}" width="116" height="44" rx="8" fill="${fill}" stroke="${stroke}" stroke-width="${isOrigin?2.2:1.4}"/>
      ${isOrigin?`<rect x="${p.x-58}" y="${p.y-22}" width="116" height="44" rx="8" fill="none" stroke="#ff4d5e" stroke-width="2"><animate attributeName="opacity" values="1;0.2;1" dur="1.6s" repeatCount="indefinite"/></rect>`:''}
      <circle cx="${p.x-46}" cy="${p.y}" r="4" fill="${sevColor(n.criticality)}"/>
      <text x="${p.x-36}" y="${p.y-3}" fill="#dbe4ee" font-size="11" font-family="Space Grotesk,sans-serif" font-weight="600">${truncate(n.name,15)}</text>
      <text x="${p.x-36}" y="${p.y+11}" fill="#8597a8" font-size="9" font-family="IBM Plex Mono,monospace">${fmt(n.citizens_served)}</text>
    </g>`;
  });
  svg.innerHTML = g;
}
function truncate(s,n){ return s.length>n?s.slice(0,n-1)+'…':s; }

/* ---------- topology view ---------- */
async function renderTopology() {
  if (!state.topology) state.topology = await get("/topology/graph").catch(()=>null);
  if (!state.topology) return;
  const picker = $("#assetPicker");
  if (!picker.dataset.filled) {
    picker.innerHTML = state.topology.nodes.map((n,i)=>`<button class="btn sm ${i===0?'primary':''}" data-asset="${n.asset_id}">${truncate(n.name,22)}</button>`).join("");
    picker.dataset.filled = "1";
    picker.addEventListener("click", e=>{ const b=e.target.closest("[data-asset]"); if(!b) return;
      $$("#assetPicker .btn").forEach(x=>x.classList.remove("primary")); b.classList.add("primary");
      selectAsset(b.dataset.asset); });
  }
  selectAsset(state.topology.nodes[0].asset_id);
}
async function selectAsset(id) {
  drawBlastGraph($("#blastSvg"), id);
  const blast = await get("/topology/blast/"+id).catch(()=>({}));
  const ci = await get("/topology/citizens/"+id).catch(()=>({}));
  $("#blastSummary").innerHTML = `<div class="metrics" style="margin-bottom:0">
    <div class="metric"><div class="k">Origin</div><div class="v" style="font-size:18px">${blast.origin_name||id}</div></div>
    <div class="metric accent"><div class="k">Cascading assets</div><div class="v amber">${blast.affected_count||0}</div><div class="meta">depth ${blast.max_depth||0}</div></div>
    <div class="metric"><div class="k">Citizens downstream</div><div class="v cyan">${fmt(ci.citizens_affected||0)}</div></div>
    <div class="metric"><div class="k">Critical services</div><div class="v ${(ci.critical_services||[]).length?'crit':''}">${(ci.critical_services||[]).length}</div></div>
  </div>`;
}

/* ---------- map ---------- */
async function initMap() {
  if (state.mapInited) return;
  state.mapInited = true;
  const map = L.map("map", { zoomControl: true }).setView([40.3667, 49.8352], 14);
  state.map = map;
  setTimeout(() => map.invalidateSize(), 200);
  L.tileLayer("https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png", { attribution: "© OpenStreetMap © CARTO", maxZoom: 19 }).addTo(map);
  const dev = await get("/devices").catch(()=>[]);
  const devs = Array.isArray(dev) ? dev : (dev.devices||[]);
  devs.forEach(d=>{
    const lat=d.lat??d.latitude, lon=d.lon??d.longitude;
    if (lat==null||lon==null) return;
    L.circleMarker([lat,lon],{radius:5,color:"#2dd4ff",weight:1.5,fillColor:"#2dd4ff",fillOpacity:.5})
      .bindPopup(`<b>${d.name||d.id||d.device_id}</b><br>${d.type||d.device_type||''}<br><code>${d.id||d.device_id||''}</code>`).addTo(map);
  });
  const topo = state.topology || await get("/topology/graph").catch(()=>({nodes:[]}));
  state.topology = topo;
  const incidentAssets = new Set(state.incidents.map(i=>i.asset_id));
  (topo.nodes||[]).forEach(n=>{
    if (n.lat==null||n.lon==null) return;
    const hot = incidentAssets.has(n.asset_id);
    const m = L.circleMarker([n.lat,n.lon],{radius:hot?11:8,color:hot?"#ff4d5e":"#ff9e2c",weight:2,
      fillColor:hot?"#ff4d5e":"#ff9e2c",fillOpacity:hot?.55:.3,className:hot?"pulse-marker":""})
      .bindPopup(`<b>${n.name}</b><br>${n.type} · ${n.criticality}<br>${fmt(n.citizens_served)} citizens served${hot?'<br><b style="color:#ff4d5e">⚠ ACTIVE INCIDENT</b>':''}`).addTo(map);
    if (hot) m.openPopup();
  });
}

/* ---------- threat ---------- */
async function loadThreat() {
  const feed = await get("/threatintel/feed").catch(()=>({indicators:[]}));
  $("#nav-ti").textContent = (feed.indicators||[]).length;
  $("#tiGrid").innerHTML = (feed.indicators||[]).map(h=>`<div class="ti-card">
    <div class="tv">${h.value}</div><div class="tt">${h.threat}</div>
    <div class="muted" style="font-size:11px;font-family:var(--mono)">${h.type} · ${h.category}</div>
    <div class="conf"><i style="width:${h.confidence}%"></i></div>
    <div class="ti-tags">${(h.tags||[]).map(t=>`<span class="ti-tag">${t}</span>`).join("")}</div></div>`).join("");
}

/* ---------- collector ---------- */
async function loadCollector() {
  const [stats, trust, drifts, dedup, evts] = await Promise.all([
    get("/collector/stats").catch(()=>({})), get("/collector/trust/devices").catch(()=>({devices:[]})),
    get("/collector/schema/drifts").catch(()=>[]), get("/collector/dedup/groups").catch(()=>[]),
    get("/collector/events").catch(()=>[])]);
  const m = [["Events",stats.events,"amber"],["Schema drifts",stats.schema_drifts,"cyan"],["Dedup groups",stats.dedup_groups,""],["Alerts",stats.alerts,"high"],["Devices",stats.devices,"trust"]];
  $("#colMetrics").innerHTML = m.map(([k,v,c])=>`<div class="metric"><div class="k">${k}</div><div class="v ${c}">${fmt(v||0)}</div></div>`).join("");

  const td = trust.devices||[];
  $("#trustTbl").innerHTML = `<thead><tr><th>Device</th><th>Score</th><th>Status</th><th>Firmware</th><th>Telemetry</th><th>Config</th><th>Reasons</th></tr></thead><tbody>${
    td.map(d=>`<tr><td><code class="hash">${d.device_id}</code></td><td><b style="color:${scoreColor(d.score)}">${d.score}</b></td>
      <td class="st-${d.status}">${d.status}</td><td>${d.firmware_status}</td><td>${d.telemetry_status}</td><td>${d.config_status}</td>
      <td class="muted">${(d.reasons||[]).slice(0,2).join("; ")}</td></tr>`).join("")||`<tr><td colspan=7 class="muted">No devices — seed baseline.</td></tr>`}</tbody>`;

  $("#driftList").innerHTML = (drifts.length?drifts:[]).map(d=>{
    let ch={}; try{ch=JSON.parse(d.changes_json||"{}");}catch{}
    const ren=(ch.rename_candidates||[]).slice(0,3).map(r=>`<code class="hash">${r.old_field}→${r.new_field}</code>`).join(" ");
    return `<div style="padding:10px 0;border-bottom:1px solid var(--line-soft)"><div style="font-family:var(--mono);font-size:12px;color:var(--cyan)">${d.source} / ${d.event_type}</div>
      <div class="muted" style="font-size:12px;margin-top:4px">renamed fields detected: ${ren||'—'}</div></div>`;
  }).join("")||`<div class="muted">No schema drift yet.</div>`;

  $("#dedupList").innerHTML = (dedup.length?dedup:[]).filter(g=>g.count>1).map(g=>`<div style="padding:10px 0;border-bottom:1px solid var(--line-soft)">
    <div style="font-family:var(--disp);font-weight:600;font-size:13px">${g.event_type} <span class="chip MEDIUM">×${g.count}</span></div>
    <div class="muted" style="font-size:12px;margin-top:3px">${g.summary||''}</div></div>`).join("")||`<div class="muted">No noisy patterns grouped yet.</div>`;

  $("#evtTbl").innerHTML = `<thead><tr><th>Device</th><th>Type</th><th>Sev</th><th>Message</th><th>Evidence hash</th></tr></thead><tbody>${
    (evts||[]).slice(0,18).map(e=>`<tr><td><code class="hash">${e.device_id}</code></td><td>${e.event_type}</td>
      <td><span class="chip ${(e.severity||'info').toUpperCase()}">${e.severity}</span></td>
      <td class="muted">${truncate(e.message||'',54)}</td><td><code class="hash">${(e.evidence_hash||'').slice(0,14)}…</code></td></tr>`).join("")||`<tr><td colspan=5 class="muted">No events.</td></tr>`}</tbody>`;
}

/* ---------- playbooks ---------- */
async function loadPlaybooks() {
  const [pb, val] = await Promise.all([get("/playbooks").catch(()=>({playbooks:[]})), get("/validations").catch(()=>({validations:[]}))]);
  const pbs = pb.playbooks||[], vals = val.validations||[];
  $("#nav-pb").textContent = pbs.length;
  $("#valList").innerHTML = vals.length ? vals.map(v=>`<div class="val-row">
    <span class="val-flag ${v.still_exploitable?'vuln':'safe'}">${v.still_exploitable?'EXPLOITABLE':'PROTECTED'}</span>
    <code class="hash">${v.playbook_id}</code><span class="muted">${v.finding}</span></div>`).join("")
    : `<div class="muted">No validations yet.</div>`;

  $("#pbList").innerHTML = pbs.length ? pbs.map(p=>`<div class="pb-card">
    <div class="pb-head"><div><h4>${p.title}</h4><div class="muted" style="font-size:12px;font-family:var(--mono);margin-top:3px">${p.mitre} · ${p.attack_type}</div></div>
      <div class="eff"><span class="muted" style="font-size:11px">effectiveness</span><span class="ev">${p.effectiveness_score}</span></div></div>
    <div class="pb-grid">
      <div class="col"><div class="label">Attack chain</div><ul>${(p.attack_chain||[]).map(x=>`<li>${x}</li>`).join("")}</ul></div>
      <div class="col"><div class="label">Containment</div><ul>${(p.containment_actions||[]).map(x=>`<li>${x}</li>`).join("")}</ul></div>
      <div class="col"><div class="label">Detection logic</div><div class="muted" style="font-size:12.5px">${p.detection_logic||''}</div>
        ${(p.iocs||[]).length?`<div class="label" style="margin-top:10px">IOCs</div><ul>${p.iocs.map(i=>`<li><code class="hash">${i.indicator}</code></li>`).join("")}</ul>`:''}</div>
      <div class="col"><div class="label">Lessons learned</div><ul>${(p.lessons_learned||[]).map(x=>`<li>${x}</li>`).join("")}</ul></div>
    </div></div>`).join("") : `<div class="empty-hint">No playbooks yet. Run the demo to generate them.</div>`;
}

/* ---------- analytics ---------- */
function bar(label, val, max, color, suffix="") {
  const w = max ? Math.max(3, Math.round(val/max*100)) : 3;
  return `<div class="barline"><span class="bl">${label}</span><div class="bt"><div class="bf" style="width:${w}%;background:${color}"></div></div><span class="fv" style="font-family:var(--mono);font-size:12px">${fmt(val)}${suffix}</span></div>`;
}
function renderAnalytics() {
  const incs = state.incidents;
  const bySev = { CRITICAL:0, HIGH:0, MEDIUM:0, LOW:0 };
  incs.forEach(i=>bySev[i.severity]=(bySev[i.severity]||0)+1);
  const sevColors = { CRITICAL:"#ff4d5e", HIGH:"#ff8a3d", MEDIUM:"#ffce4d", LOW:"#4ade80" };
  const maxSev = Math.max(1,...Object.values(bySev));
  $("#sevBars").innerHTML = Object.entries(bySev).map(([k,v])=>bar(k,v,maxSev,sevColors[k])).join("");

  const cits = incs.map(i=>[i.title, i.intelligence?.citizen_impact?.citizens_affected||0]);
  const maxC = Math.max(1,...cits.map(c=>c[1]));
  $("#citBars").innerHTML = cits.length ? cits.map(c=>bar(truncate(c[0],18),c[1],maxC,"linear-gradient(90deg,#2dd4ff,#ff9e2c)")).join("") : `<div class="muted">Run the demo first.</div>`;

  get("/collector/trust/devices").then(t=>{
    const dist={trusted:0,watch:0,suspicious:0,compromised:0};
    (t.devices||[]).forEach(d=>dist[d.status]=(dist[d.status]||0)+1);
    const cols={trusted:"#34d399",watch:"#ffce4d",suspicious:"#ff8a3d",compromised:"#ff4d5e"};
    const mx=Math.max(1,...Object.values(dist));
    $("#trustBars").innerHTML = Object.entries(dist).map(([k,v])=>bar(k,v,mx,cols[k])).join("");
  });
}

/* ---------- demo orchestration ---------- */
async function runDemo() {
  toast(`<span class="spinner"></span> Running full demo — seeding, correlating incidents, building playbooks…`);
  try {
    await post("/demo/full");
    state.topology = null; state.mapInited = false; state.selected = null;
    if (state.map) { state.map.remove(); state.map = null; }
    await refreshAll();
    show("incidents");
    if (state.incidents[0]) openIncident(state.incidents[0].incident_id);
    toast(`✓ Demo complete — ${state.incidents.length} incidents correlated across the city.`);
  } catch (e) { toast("✕ Demo failed: " + e.message); }
}
$("#runDemo").onclick = runDemo; $("#ovRunDemo").onclick = runDemo; $("#incRunDemo").onclick = runDemo;
$("#evalBtn").onclick = async () => { await post("/incidents/evaluate"); await loadIncidents(); toast("✓ Re-evaluated incidents."); };
$("#validateBtn").onclick = async () => { await post("/playbooks/validate", {trigger:"manual"}); await loadPlaybooks(); toast("✓ Playbooks re-validated."); };
$("#seedBtn").onclick = async () => { await post("/collector/logdb/seed-baseline"); await loadCollector(); toast("✓ Baseline seeded."); };
$("#integrityBtn").onclick = async () => { const r = await get("/collector/integrity/verify"); toast(r.valid?`✓ Hash-chain intact — ${r.checked_events} events verified.`:`⚠ Chain broken: ${r.broken_count} events.`); };

/* ---------- init ---------- */
(async function init(){
  try {
    const h = await get("/health");
    if (!h.incidents) {
      // auto-run demo on first load so the console is never empty
      await post("/demo/full");
    }
  } catch {}
  await refreshAll();
})();
