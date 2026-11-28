"""Zero-dependency Live Command Center Web Dashboard for AegisAIS v4.0."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict

from .engine import AegisImmuneSystem
from .simulator import run_immune_drills


DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>AegisAIS v4.0 — Neuro-Morphic Immune Command Center</title>
<style>
  :root { --bg:#070b16; --card:#10172b; --border:#1f2d4d; --text:#e8effa; --muted:#8aa0c6; --ok:#22c55e; --warn:#f59e0b; --crit:#ef4444; --accent:#38bdf8; --purple:#a855f7; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); padding:24px; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; border-bottom:1px solid var(--border); padding-bottom:14px; }
  h1 { margin:0; font-size:1.45rem; }
  .badge { padding:6px 12px; border-radius:999px; font-weight:700; font-size:0.82rem; background:#141e36; border:1px solid var(--border); }
  .badge.HOMEOSTASIS { color:var(--ok); border-color:var(--ok); }
  .badge.ELEVATED, .badge.INFLAMMATION { color:var(--warn); border-color:var(--warn); }
  .badge.CYTOKINE_STORM { color:var(--crit); border-color:var(--crit); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:12px; margin-bottom:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; padding:15px; }
  .kpi-label { font-size:0.75rem; color:var(--muted); text-transform:uppercase; letter-spacing:0.05em; }
  .kpi-val { font-size:1.45rem; font-weight:700; margin-top:6px; color:var(--accent); word-break:break-all; }
  .panels { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  @media (max-width:900px) { .panels { grid-template-columns:1fr; } }
  button { background:var(--accent); color:#04111f; border:none; border-radius:8px; padding:9px 13px; font-weight:700; cursor:pointer; }
  button.evolve { background:var(--purple); color:#fff; }
  table { width:100%; border-collapse:collapse; font-size:0.85rem; margin-top:8px; }
  th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); }
  th { color:var(--muted); }
  pre { background:#060a14; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; max-height:280px; font-size:0.82rem; color:#cbd5e1; }
</style>
</head>
<body>
  <header>
    <div>
      <h1>AegisAIS v4.0 — Neuro-Morphic Immune Command Center</h1>
      <div style="color:var(--muted);font-size:0.84rem;margin-top:4px;">Merkle Attestation &bull; Polymorphic Honey-Mesh &bull; Causal Topology &bull; CUSUM Stealth &bull; Germinal Center</div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <span id="threatBadge" class="badge HOMEOSTASIS">LOADING...</span>
      <button onclick="triggerScan()">Live Scan</button>
      <button class="evolve" onclick="triggerEvolve()">Evolve Germinal Center</button>
      <button onclick="runDrills()">Run 16 Adversarial Drills</button>
    </div>
  </header>

  <div class="grid" id="kpis"></div>

  <div class="panels">
    <div class="card">
      <h3 style="margin-top:0;">Memory B-Cells (Learned Antigens)</h3>
      <table><thead><tr><th>ID</th><th>Layer</th><th>Severity</th><th>Hits</th></tr></thead><tbody id="antigensBody"></tbody></table>
    </div>
    <div class="card">
      <h3 style="margin-top:0;">Encrypted Quarantine Vault (AEGIS3)</h3>
      <table><thead><tr><th>Vault File</th><th>Original Path</th><th>SHA-256</th></tr></thead><tbody id="quarantineBody"></tbody></table>
    </div>
  </div>

  <div class="card" style="margin-top:16px;">
    <h3 style="margin-top:0;">Tolerated Drift (authorized changes) <span id="authCount" style="color:var(--muted);font-weight:400;font-size:13px;"></span></h3>
    <table><thead><tr><th>Path</th><th>Allowed by</th><th>Change</th></tr></thead><tbody id="authBody"></tbody></table>
  </div>

  <div class="card" style="margin-top:16px;">
    <h3 style="margin-top:0;">Accepted Deletions (authorized removals) <span id="deletedCount" style="color:var(--muted);font-weight:400;font-size:13px;"></span></h3>
    <table><thead><tr><th>Path</th><th>Role</th><th>Snapshot</th><th>Deleted</th></tr></thead><tbody id="deletedBody"></tbody></table>
  </div>

  <div class="card" style="margin-top:16px;">
    <h3 style="margin-top:0;">Live Telemetry, Audit Chain &amp; Drill Output</h3>
    <pre id="eventLog">Loading...</pre>
  </div>

<script>
// File names, roles and quarantine paths are attacker-influenced: a file can be named
// `<img src=x onerror=...>`. Every value interpolated into innerHTML goes through this.
function esc(value) {
  return String(value == null ? '' : value).replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  })[c]);
}

async function refresh() {
  const [st, mem, q, ev] = await Promise.all([
    fetch('/api/status').then(r => r.json()),
    fetch('/api/memory').then(r => r.json()),
    fetch('/api/quarantine').then(r => r.json()),
    fetch('/api/events').then(r => r.json())
  ]);
  const badge = document.getElementById('threatBadge');
  badge.textContent = `${st.threat_level} (Cytokine ${st.cytokine_score})`;
  badge.className = `badge ${st.threat_level}`;

  const kpis = [
    ['Merkle Root', (st.merkle_root || '').slice(0, 14) + '...'],
    ['Posture', st.posture.toUpperCase()],
    ['Protected Files', st.protected_files],
    ['Tolerated Files (drift)', st.tolerated_known ? st.tolerated_files : 'unknown'],
    ['Honey-Mesh Decoys', st.polymorphic_decoys],
    ['V-Detector T-Cells', st.mature_v_detectors],
    ['Memory B-Cells', st.remembered_antigens],
    ['Audit Chain', st.audit_chain_valid ? 'VERIFIED' : 'TAMPERED'],
    ['Quarantine Vault', st.quarantined_items],
  ];
  document.getElementById('kpis').innerHTML = kpis.map(
    ([k,v]) => `<div class="card"><div class="kpi-label">${esc(k)}</div><div class="kpi-val">${esc(v)}</div></div>`
  ).join('');

  document.getElementById('antigensBody').innerHTML = (mem.antigens || []).slice(0, 10).map(
    a => `<tr><td><code>${esc(a.antigen_id)}</code></td><td>${esc(a.antigen_type)}</td><td>${esc(a.severity)}</td><td>${esc(a.encounters)}</td></tr>`
  ).join('') || '<tr><td colspan="4" style="color:var(--muted)">No antigens recorded yet</td></tr>';

  document.getElementById('quarantineBody').innerHTML = (q.items || []).slice(0, 10).map(
    i => `<tr><td><code>${esc(i.vault_file)}</code></td><td>${esc(i.original_path)}</td><td><code>${esc((i.sha256||'').slice(0,12))}</code></td></tr>`
  ).join('') || '<tr><td colspan="3" style="color:var(--muted)">Quarantine vault empty</td></tr>';

  // Every path the status JSON carries, not just the first page: a file the policy allows
  // must be identifiable here, with the role that allowed it.
  const tolerated = st.tolerated_paths || [];
  document.getElementById('authCount').textContent = st.tolerated_known
    ? `— ${st.tolerated_files} file(s)` +
      (st.tolerated_paths_truncated ? `, showing first ${tolerated.length}` : '')
    : '— unknown (no scan recorded yet)';
  document.getElementById('authBody').innerHTML = tolerated.map(
    a => `<tr><td><code>${esc(a.path)}</code></td><td>${esc(a.allowed_by)}</td><td>${esc(a.change)}</td></tr>`
  ).join('') || `<tr><td colspan="3" style="color:var(--muted)">${
    st.tolerated_known ? 'No tolerated drift' : 'Unknown — no scan recorded yet'
  }</td></tr>`;

  // Removals a role authorized: the snapshot is named so `restore-deleted` can undo it.
  const deleted = st.accepted_deletions || [];
  document.getElementById('deletedCount').textContent = st.accepted_deletions_count
    ? `— ${st.accepted_deletions_count} removal(s)` +
      (st.accepted_deletions_truncated ? `, showing first ${deleted.length}` : '')
    : '— none';
  document.getElementById('deletedBody').innerHTML = deleted.map(
    d => `<tr><td><code>${esc(d.path)}</code></td><td>${esc(d.role)}</td>` +
      `<td><code>${esc(d.snapshot_file)}</code>${d.recoverable ? '' : ' <span style="color:var(--warn)">snapshot missing</span>'}</td>` +
      `<td>${esc(d.deleted_at ? new Date(d.deleted_at * 1000).toLocaleString() : '')}</td></tr>`
  ).join('') || `<tr><td colspan="4" style="color:var(--muted)">No accepted deletions</td></tr>`;

  document.getElementById('eventLog').textContent = JSON.stringify(ev.events || [], null, 2);
}

async function triggerScan() {
  const res = await fetch('/api/scan', {method:'POST'}).then(r => r.json());
  document.getElementById('eventLog').textContent = JSON.stringify(res, null, 2);
  refresh();
}
async function triggerEvolve() {
  const res = await fetch('/api/evolve', {method:'POST'}).then(r => r.json());
  document.getElementById('eventLog').textContent = JSON.stringify(res, null, 2);
  refresh();
}
async function runDrills() {
  document.getElementById('eventLog').textContent = 'Running 16 adversarial neuro-morphic drills...';
  const res = await fetch('/api/simulate', {method:'POST'}).then(r => r.json());
  document.getElementById('eventLog').textContent = JSON.stringify(res, null, 2);
}
refresh();
setInterval(refresh, 4000);
</script>
</body>
</html>
"""


def create_dashboard_server(ais: AegisImmuneSystem, host: str = "127.0.0.1", port: int = 8765) -> HTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send_json(self, data: Dict[str, Any], code: int = 200) -> None:
            raw = json.dumps(data).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path in ("/", "/index.html"):
                raw = DASHBOARD_HTML.encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if self.path == "/api/status":
                self._send_json(ais.status())
                return
            if self.path == "/api/memory":
                self._send_json({"antigens": [vars(a) for a in ais.memory.list_antigens(50)]})
                return
            if self.path == "/api/quarantine":
                self._send_json({"items": ais.healer.list_quarantine()})
                return
            if self.path == "/api/events":
                self._send_json({"events": ais.memory.recent_events(30)})
                return
            self._send_json({"error": "not_found"}, code=404)

        def do_POST(self) -> None:
            if self.path == "/api/scan":
                rep = ais.scan_once()
                self._send_json(
                    {
                        "threat_level": rep.threat_level,
                        "cytokine_score": rep.cytokine_score,
                        "merkle_root": rep.merkle_root,
                        "merkle_intact": rep.merkle_intact,
                        "signals": len(rep.innate_signals),
                        "actions": [vars(a) for a in rep.healing_actions],
                    }
                )
                return
            if self.path == "/api/evolve":
                evo = ais.evolve_germinal_center(rounds=3)
                self._send_json(vars(evo))
                return
            if self.path == "/api/simulate":
                drills = run_immune_drills()
                self._send_json({"all_passed": all(d.passed for d in drills), "drills": [vars(d) for d in drills]})
                return
            self._send_json({"error": "not_found"}, code=404)

    return HTTPServer((host, port), Handler)
