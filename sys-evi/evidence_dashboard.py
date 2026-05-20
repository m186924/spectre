#!/usr/bin/env python3
"""
SPECTRE Evidence Review Dashboard Generator
=============================================
Generates a self-contained HTML dashboard from the evidence database.
Run in sys-evi or any VM with access to the spectre.db file.

Usage:
    python3 evidence_dashboard.py --db ~/evidence-vault/cases/.../spectre.db
    python3 evidence_dashboard.py --db ~/spectre/evidence/spectre.db --output report.html
"""

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime


def generate_dashboard(db_path: str, audit_log_path: str = None,
                       output_path: str = "evidence-dashboard.html") -> str:
    """Generate a self-contained HTML evidence review dashboard."""

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    # Gather data
    cases = [dict(r) for r in conn.execute("SELECT * FROM cases ORDER BY created_at DESC").fetchall()]
    evidence = [dict(r) for r in conn.execute(
        "SELECT * FROM evidence ORDER BY capture_time DESC"
    ).fetchall()]
    exports = [dict(r) for r in conn.execute(
        "SELECT * FROM exports ORDER BY export_time DESC"
    ).fetchall()]

    stats = {
        "total_captures": len(evidence),
        "total_cases": len(cases),
        "total_exports": len(exports),
        "exported": sum(1 for e in evidence if e.get("exported")),
        "unexported": sum(1 for e in evidence if not e.get("exported")),
        "tor_captures": sum(1 for e in evidence if e.get("is_tor")),
        "clearnet_captures": sum(1 for e in evidence if not e.get("is_tor")),
        "unique_domains": len(set(
            _extract_domain(e.get("source_url", "")) for e in evidence
            if e.get("source_url")
        )),
    }

    # Capture timeline (captures per hour)
    timeline = {}
    for e in evidence:
        ct = e.get("capture_time", "")[:13]  # YYYY-MM-DDTHH
        timeline[ct] = timeline.get(ct, 0) + 1

    # Domain distribution
    domains = {}
    for e in evidence:
        d = _extract_domain(e.get("source_url", ""))
        if d:
            domains[d] = domains.get(d, 0) + 1
    top_domains = sorted(domains.items(), key=lambda x: -x[1])[:20]

    # Audit log entries (if available)
    audit_entries = []
    if audit_log_path and os.path.exists(audit_log_path):
        with open(audit_log_path, 'r') as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        audit_entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass

    conn.close()

    # Generate HTML
    html = _build_html(cases, evidence, exports, stats, timeline,
                       top_domains, audit_entries)

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html)

    return output_path


def _extract_domain(url: str) -> str:
    try:
        from urllib.parse import urlparse
        parsed = urlparse(url)
        return parsed.netloc or ""
    except Exception:
        return ""


def _build_html(cases, evidence, exports, stats, timeline,
                top_domains, audit_entries) -> str:
    """Build the self-contained HTML dashboard."""

    evidence_json = json.dumps(evidence[:500], default=str)  # Cap at 500 for performance
    cases_json = json.dumps(cases, default=str)
    timeline_json = json.dumps(timeline)
    domains_json = json.dumps(top_domains)
    audit_json = json.dumps(audit_entries[-200:], default=str)  # Last 200 entries
    gen_time = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SPECTRE Evidence Dashboard</title>
<style>
  @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;600;700&family=Inter:wght@300;400;500;600;700&display=swap');

  :root {{
    --bg-primary: #080b12;
    --bg-secondary: #0d1117;
    --bg-card: #111827;
    --bg-elevated: #1a2233;
    --border: #1e293b;
    --border-accent: #2d3f5e;
    --text-primary: #e2e8f0;
    --text-secondary: #94a3b8;
    --text-muted: #64748b;
    --accent: #10b981;
    --accent-dim: #059669;
    --warn: #f59e0b;
    --danger: #ef4444;
    --info: #3b82f6;
    --tor: #7c3aed;
  }}

  * {{ margin: 0; padding: 0; box-sizing: border-box; }}

  body {{
    background: var(--bg-primary);
    color: var(--text-primary);
    font-family: 'Inter', sans-serif;
    font-size: 13px;
    line-height: 1.5;
    min-height: 100vh;
  }}

  .dashboard {{
    max-width: 1600px;
    margin: 0 auto;
    padding: 20px;
  }}

  /* Header */
  .header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 16px 24px;
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: 12px;
    margin-bottom: 20px;
  }}

  .header-title {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 22px;
    font-weight: 700;
    letter-spacing: 3px;
    color: var(--accent);
  }}

  .header-sub {{
    font-size: 11px;
    color: var(--text-muted);
    letter-spacing: 0.5px;
  }}

  .header-meta {{
    text-align: right;
    font-size: 11px;
    color: var(--text-muted);
    font-family: 'JetBrains Mono', monospace;
  }}

  /* KPI Row */
  .kpi-row {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }}

  .kpi {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 16px;
    text-align: center;
  }}

  .kpi-value {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 28px;
    font-weight: 700;
    color: var(--accent);
  }}

  .kpi-value.warn {{ color: var(--warn); }}
  .kpi-value.info {{ color: var(--info); }}
  .kpi-value.tor {{ color: var(--tor); }}

  .kpi-label {{
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 1px;
    color: var(--text-muted);
    margin-top: 4px;
  }}

  /* Tabs */
  .tabs {{
    display: flex;
    gap: 4px;
    margin-bottom: 16px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 0;
  }}

  .tab {{
    padding: 10px 20px;
    cursor: pointer;
    font-size: 12px;
    font-weight: 500;
    color: var(--text-muted);
    border-bottom: 2px solid transparent;
    transition: all 0.2s;
  }}

  .tab:hover {{ color: var(--text-primary); }}
  .tab.active {{
    color: var(--accent);
    border-bottom-color: var(--accent);
  }}

  .tab-content {{ display: none; }}
  .tab-content.active {{ display: block; }}

  /* Search */
  .search-bar {{
    display: flex;
    gap: 10px;
    margin-bottom: 16px;
  }}

  .search-input {{
    flex: 1;
    background: var(--bg-secondary);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 14px;
    color: var(--text-primary);
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    outline: none;
  }}

  .search-input:focus {{ border-color: var(--accent); }}

  .filter-btn {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 8px 16px;
    color: var(--text-secondary);
    cursor: pointer;
    font-size: 12px;
  }}

  .filter-btn:hover {{ background: var(--bg-elevated); }}
  .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}

  /* Evidence Table */
  .evidence-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 12px;
  }}

  .evidence-table th {{
    text-align: left;
    padding: 10px 12px;
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 1px;
    color: var(--text-muted);
    border-bottom: 1px solid var(--border);
    position: sticky;
    top: 0;
    background: var(--bg-primary);
  }}

  .evidence-table td {{
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    max-width: 300px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }}

  .evidence-table tr:hover {{ background: var(--bg-elevated); }}

  .evidence-table .url {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    color: var(--info);
  }}

  .evidence-table .hash {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 10px;
    color: var(--text-muted);
  }}

  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 10px;
    font-weight: 600;
    text-transform: uppercase;
  }}

  .badge-tor {{ background: rgba(124, 58, 237, 0.2); color: var(--tor); }}
  .badge-clearnet {{ background: rgba(59, 130, 246, 0.2); color: var(--info); }}
  .badge-exported {{ background: rgba(16, 185, 129, 0.2); color: var(--accent); }}
  .badge-pending {{ background: rgba(245, 158, 11, 0.2); color: var(--warn); }}
  .badge-passive {{ background: rgba(100, 116, 139, 0.2); color: var(--text-muted); }}
  .badge-manual {{ background: rgba(59, 130, 246, 0.2); color: var(--info); }}

  /* Audit Log */
  .audit-entry {{
    padding: 8px 12px;
    border-bottom: 1px solid var(--border);
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    display: flex;
    gap: 12px;
    align-items: baseline;
  }}

  .audit-entry:hover {{ background: var(--bg-elevated); }}

  .audit-time {{ color: var(--text-muted); min-width: 200px; }}
  .audit-type {{ color: var(--accent); min-width: 180px; font-weight: 600; }}
  .audit-detail {{ color: var(--text-secondary); flex: 1; }}
  .audit-chain {{
    color: var(--text-muted);
    font-size: 9px;
    opacity: 0.6;
  }}

  /* Detail Modal */
  .modal-overlay {{
    display: none;
    position: fixed;
    inset: 0;
    background: rgba(0,0,0,0.7);
    z-index: 1000;
    justify-content: center;
    align-items: center;
  }}

  .modal-overlay.active {{ display: flex; }}

  .modal {{
    background: var(--bg-card);
    border: 1px solid var(--border-accent);
    border-radius: 12px;
    width: 700px;
    max-height: 80vh;
    overflow-y: auto;
    padding: 24px;
  }}

  .modal-title {{
    font-size: 16px;
    font-weight: 600;
    margin-bottom: 16px;
    display: flex;
    justify-content: space-between;
    align-items: center;
  }}

  .modal-close {{
    cursor: pointer;
    color: var(--text-muted);
    font-size: 20px;
    background: none;
    border: none;
  }}

  .detail-grid {{
    display: grid;
    grid-template-columns: 140px 1fr;
    gap: 8px 16px;
  }}

  .detail-label {{
    font-size: 10px;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
    padding-top: 2px;
  }}

  .detail-value {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    word-break: break-all;
  }}

  .detail-value.url {{ color: var(--info); }}
  .detail-value.hash {{ color: var(--accent); font-size: 11px; }}

  /* Scrollable container */
  .scroll-container {{
    max-height: 500px;
    overflow-y: auto;
    border: 1px solid var(--border);
    border-radius: 8px;
  }}

  .scroll-container::-webkit-scrollbar {{ width: 6px; }}
  .scroll-container::-webkit-scrollbar-track {{ background: var(--bg-secondary); }}
  .scroll-container::-webkit-scrollbar-thumb {{ background: var(--border-accent); border-radius: 3px; }}

  .pagination {{
    display: flex;
    justify-content: center;
    gap: 8px;
    margin-top: 12px;
  }}

  .page-btn {{
    padding: 6px 12px;
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 6px;
    color: var(--text-secondary);
    cursor: pointer;
    font-size: 12px;
  }}

  .page-btn:hover {{ border-color: var(--accent); }}
  .page-btn.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
  .page-btn:disabled {{ opacity: 0.3; cursor: not-allowed; }}

  .domain-bar {{
    display: flex;
    align-items: center;
    gap: 10px;
    padding: 6px 0;
    border-bottom: 1px solid var(--border);
  }}

  .domain-name {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    min-width: 200px;
    color: var(--info);
  }}

  .domain-bar-fill {{
    height: 16px;
    background: linear-gradient(90deg, var(--accent), var(--accent-dim));
    border-radius: 3px;
    transition: width 0.3s;
  }}

  .domain-count {{
    font-family: 'JetBrains Mono', monospace;
    font-size: 11px;
    color: var(--text-muted);
    min-width: 40px;
    text-align: right;
  }}

  .empty-state {{
    text-align: center;
    padding: 60px 20px;
    color: var(--text-muted);
  }}

  .empty-state .icon {{ font-size: 48px; margin-bottom: 16px; }}
</style>
</head>
<body>
<div class="dashboard">
  <!-- Header -->
  <div class="header">
    <div>
      <div class="header-title">SPECTRE</div>
      <div class="header-sub">Evidence Review Dashboard · Secure Platform for Evidence Capture, Tracking, and Reporting in Enclaves</div>
    </div>
    <div class="header-meta">
      Generated: {gen_time}<br>
      Total Evidence: {stats['total_captures']}<br>
      Cases: {stats['total_cases']}
    </div>
  </div>

  <!-- KPIs -->
  <div class="kpi-row">
    <div class="kpi">
      <div class="kpi-value">{stats['total_captures']}</div>
      <div class="kpi-label">Total Captures</div>
    </div>
    <div class="kpi">
      <div class="kpi-value info">{stats['total_cases']}</div>
      <div class="kpi-label">Cases</div>
    </div>
    <div class="kpi">
      <div class="kpi-value">{stats['exported']}</div>
      <div class="kpi-label">Exported</div>
    </div>
    <div class="kpi">
      <div class="kpi-value warn">{stats['unexported']}</div>
      <div class="kpi-label">Pending Export</div>
    </div>
    <div class="kpi">
      <div class="kpi-value tor">{stats['tor_captures']}</div>
      <div class="kpi-label">Tor Captures</div>
    </div>
    <div class="kpi">
      <div class="kpi-value info">{stats['clearnet_captures']}</div>
      <div class="kpi-label">Clearnet</div>
    </div>
    <div class="kpi">
      <div class="kpi-value">{stats['unique_domains']}</div>
      <div class="kpi-label">Unique Domains</div>
    </div>
    <div class="kpi">
      <div class="kpi-value">{stats['total_exports']}</div>
      <div class="kpi-label">Export Packages</div>
    </div>
  </div>

  <!-- Tabs -->
  <div class="tabs">
    <div class="tab active" onclick="switchTab('evidence')">Evidence</div>
    <div class="tab" onclick="switchTab('domains')">Domains</div>
    <div class="tab" onclick="switchTab('audit')">Audit Log</div>
    <div class="tab" onclick="switchTab('cases')">Cases</div>
  </div>

  <!-- Evidence Tab -->
  <div id="tab-evidence" class="tab-content active">
    <div class="search-bar">
      <input class="search-input" id="searchInput"
             placeholder="Search URL, title, hash, notes..."
             oninput="filterEvidence()">
      <button class="filter-btn" id="filterAll" onclick="setFilter('all')">All</button>
      <button class="filter-btn" id="filterTor" onclick="setFilter('tor')">Tor</button>
      <button class="filter-btn" id="filterClearnet" onclick="setFilter('clearnet')">Clearnet</button>
      <button class="filter-btn" id="filterPending" onclick="setFilter('pending')">Pending</button>
    </div>
    <div class="scroll-container">
      <table class="evidence-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>URL</th>
            <th>Title</th>
            <th>Network</th>
            <th>Method</th>
            <th>Status</th>
            <th>SHA-256</th>
          </tr>
        </thead>
        <tbody id="evidenceBody"></tbody>
      </table>
    </div>
    <div class="pagination" id="pagination"></div>
  </div>

  <!-- Domains Tab -->
  <div id="tab-domains" class="tab-content">
    <div id="domainsView" style="padding: 16px 0;"></div>
  </div>

  <!-- Audit Tab -->
  <div id="tab-audit" class="tab-content">
    <div class="scroll-container" id="auditView" style="max-height: 600px;"></div>
  </div>

  <!-- Cases Tab -->
  <div id="tab-cases" class="tab-content">
    <div id="casesView" style="padding: 16px 0;"></div>
  </div>
</div>

<!-- Detail Modal -->
<div class="modal-overlay" id="detailModal" onclick="closeModal(event)">
  <div class="modal" onclick="event.stopPropagation()">
    <div class="modal-title">
      <span>Evidence Detail</span>
      <button class="modal-close" onclick="closeModal()">&times;</button>
    </div>
    <div id="modalContent"></div>
  </div>
</div>

<script>
const ALL_EVIDENCE = {evidence_json};
const ALL_CASES = {cases_json};
const TIMELINE = {timeline_json};
const TOP_DOMAINS = {domains_json};
const AUDIT_LOG = {audit_json};

let currentFilter = 'all';
let currentPage = 0;
const PAGE_SIZE = 50;
let filteredEvidence = [...ALL_EVIDENCE];

function switchTab(name) {{
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.tab-content').forEach(t => t.classList.remove('active'));
  event.target.classList.add('active');
  document.getElementById('tab-' + name).classList.add('active');
}}

function setFilter(f) {{
  currentFilter = f;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('filter' + f.charAt(0).toUpperCase() + f.slice(1)).classList.add('active');
  currentPage = 0;
  filterEvidence();
}}

function filterEvidence() {{
  const q = document.getElementById('searchInput').value.toLowerCase();
  filteredEvidence = ALL_EVIDENCE.filter(e => {{
    if (currentFilter === 'tor' && !e.is_tor) return false;
    if (currentFilter === 'clearnet' && e.is_tor) return false;
    if (currentFilter === 'pending' && e.exported) return false;
    if (q) {{
      const haystack = [e.source_url, e.page_title, e.sha256, e.notes, e.evidence_id]
        .join(' ').toLowerCase();
      if (!haystack.includes(q)) return false;
    }}
    return true;
  }});
  currentPage = 0;
  renderEvidence();
}}

function renderEvidence() {{
  const tbody = document.getElementById('evidenceBody');
  const start = currentPage * PAGE_SIZE;
  const page = filteredEvidence.slice(start, start + PAGE_SIZE);

  if (page.length === 0) {{
    tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;padding:40px;color:var(--text-muted)">No evidence matching filters</td></tr>';
    document.getElementById('pagination').innerHTML = '';
    return;
  }}

  tbody.innerHTML = page.map(e => `
    <tr style="cursor:pointer" onclick='showDetail(${{JSON.stringify(JSON.stringify(e))}})'>
      <td style="font-family:JetBrains Mono;font-size:11px;color:var(--text-muted);white-space:nowrap">
        ${{(e.capture_time || '').replace('T', ' ').substring(0, 19)}}
      </td>
      <td class="url" title="${{escHtml(e.source_url || '')}}">${{escHtml(truncate(e.source_url || '', 60))}}</td>
      <td title="${{escHtml(e.page_title || '')}}">${{escHtml(truncate(e.page_title || '', 40))}}</td>
      <td><span class="badge ${{e.is_tor ? 'badge-tor' : 'badge-clearnet'}}">${{e.is_tor ? 'TOR' : 'CLEAR'}}</span></td>
      <td><span class="badge ${{e.capture_method?.includes('passive') ? 'badge-passive' : 'badge-manual'}}">
        ${{e.capture_method?.includes('passive') ? 'AUTO' : 'MANUAL'}}</span></td>
      <td><span class="badge ${{e.exported ? 'badge-exported' : 'badge-pending'}}">
        ${{e.exported ? 'EXPORTED' : 'PENDING'}}</span></td>
      <td class="hash">${{(e.sha256 || '').substring(0, 16)}}...</td>
    </tr>
  `).join('');

  renderPagination();
}}

function renderPagination() {{
  const totalPages = Math.ceil(filteredEvidence.length / PAGE_SIZE);
  if (totalPages <= 1) {{
    document.getElementById('pagination').innerHTML = '';
    return;
  }}

  let html = '';
  html += `<button class="page-btn" ${{currentPage === 0 ? 'disabled' : ''}}
    onclick="currentPage=0;renderEvidence()">«</button>`;
  html += `<button class="page-btn" ${{currentPage === 0 ? 'disabled' : ''}}
    onclick="currentPage--;renderEvidence()">‹</button>`;

  const start = Math.max(0, currentPage - 3);
  const end = Math.min(totalPages, start + 7);
  for (let i = start; i < end; i++) {{
    html += `<button class="page-btn ${{i === currentPage ? 'active' : ''}}"
      onclick="currentPage=${{i}};renderEvidence()">${{i + 1}}</button>`;
  }}

  html += `<button class="page-btn" ${{currentPage >= totalPages - 1 ? 'disabled' : ''}}
    onclick="currentPage++;renderEvidence()">›</button>`;
  html += `<button class="page-btn" ${{currentPage >= totalPages - 1 ? 'disabled' : ''}}
    onclick="currentPage=${{totalPages-1}};renderEvidence()">»</button>`;
  html += `<span style="color:var(--text-muted);font-size:11px;padding:8px">
    ${{filteredEvidence.length}} items</span>`;

  document.getElementById('pagination').innerHTML = html;
}}

function showDetail(jsonStr) {{
  const e = JSON.parse(jsonStr);
  const meta = tryParse(e.metadata_json);

  document.getElementById('modalContent').innerHTML = `
    <div class="detail-grid">
      <div class="detail-label">Evidence ID</div>
      <div class="detail-value">${{e.evidence_id}}</div>

      <div class="detail-label">Case ID</div>
      <div class="detail-value">${{e.case_id}}</div>

      <div class="detail-label">Capture Time</div>
      <div class="detail-value">${{e.capture_time}}</div>

      <div class="detail-label">URL</div>
      <div class="detail-value url">${{escHtml(e.source_url || '')}}</div>

      <div class="detail-label">Page Title</div>
      <div class="detail-value">${{escHtml(e.page_title || '')}}</div>

      <div class="detail-label">Capture Method</div>
      <div class="detail-value">${{e.capture_method}}</div>

      <div class="detail-label">VM</div>
      <div class="detail-value">${{e.vm_name}}</div>

      <div class="detail-label">Browser</div>
      <div class="detail-value">${{e.browser}}</div>

      <div class="detail-label">Network</div>
      <div class="detail-value">${{e.is_tor ? '🧅 Tor Network' : '🌐 Clearnet'}}</div>

      <div class="detail-label">SHA-256</div>
      <div class="detail-value hash">${{e.sha256}}</div>

      <div class="detail-label">SHA-512</div>
      <div class="detail-value hash">${{e.sha512}}</div>

      <div class="detail-label">File Size</div>
      <div class="detail-value">${{formatBytes(e.file_size)}}</div>

      <div class="detail-label">WARC File</div>
      <div class="detail-value">${{e.warc_path || 'N/A'}}</div>

      <div class="detail-label">Screenshot</div>
      <div class="detail-value">${{e.screenshot_path || 'N/A'}}</div>

      <div class="detail-label">Export Status</div>
      <div class="detail-value">${{e.exported ?
        '<span class="badge badge-exported">EXPORTED</span> ' + (e.export_time || '') :
        '<span class="badge badge-pending">PENDING</span>'}}</div>

      ${{meta ? `
        <div class="detail-label">Content-Type</div>
        <div class="detail-value">${{meta.content_type || 'N/A'}}</div>
        <div class="detail-label">HTTP Status</div>
        <div class="detail-value">${{meta.response_code || 'N/A'}}</div>
        <div class="detail-label">User-Agent</div>
        <div class="detail-value" style="font-size:10px">${{escHtml(meta.user_agent || 'N/A')}}</div>
        <div class="detail-label">Referrer</div>
        <div class="detail-value url">${{escHtml(meta.referrer || 'N/A')}}</div>
      ` : ''}}
    </div>
  `;
  document.getElementById('detailModal').classList.add('active');
}}

function closeModal(e) {{
  if (!e || e.target.classList.contains('modal-overlay'))
    document.getElementById('detailModal').classList.remove('active');
}}

function renderDomains() {{
  const maxCount = TOP_DOMAINS.length ? TOP_DOMAINS[0][1] : 1;
  document.getElementById('domainsView').innerHTML = TOP_DOMAINS.map(([domain, count]) => `
    <div class="domain-bar">
      <div class="domain-name">${{escHtml(domain)}}</div>
      <div style="flex:1">
        <div class="domain-bar-fill" style="width:${{(count / maxCount * 100).toFixed(1)}}%"></div>
      </div>
      <div class="domain-count">${{count}}</div>
    </div>
  `).join('') || '<div class="empty-state"><div class="icon">🌐</div>No domain data</div>';
}}

function renderAudit() {{
  document.getElementById('auditView').innerHTML = AUDIT_LOG.map(e => `
    <div class="audit-entry">
      <span class="audit-time">${{e.timestamp || ''}}</span>
      <span class="audit-type">${{e.event_type || ''}}</span>
      <span class="audit-detail">${{escHtml(summarizeAudit(e))}}</span>
      <span class="audit-chain" title="${{e.entry_hash || ''}}">#${{e.entry_num}}</span>
    </div>
  `).join('') || '<div class="empty-state"><div class="icon">🔗</div>No audit entries</div>';
}}

function renderCases() {{
  document.getElementById('casesView').innerHTML = ALL_CASES.map(c => `
    <div style="background:var(--bg-card);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:12px">
      <div style="display:flex;justify-content:space-between;align-items:center">
        <div>
          <div style="font-family:JetBrains Mono;font-size:14px;font-weight:600;color:var(--accent)">${{escHtml(c.case_id)}}</div>
          <div style="font-size:15px;font-weight:500;margin-top:4px">${{escHtml(c.case_name || 'Unnamed')}}</div>
        </div>
        <div style="text-align:right">
          <span class="badge" style="background:rgba(16,185,129,0.2);color:var(--accent)">${{c.status}}</span>
          <div style="font-size:11px;color:var(--text-muted);margin-top:4px">${{c.classification}}</div>
        </div>
      </div>
      <div style="font-size:11px;color:var(--text-muted);margin-top:8px">
        Created: ${{c.created_at}} · Operator: ${{escHtml(c.operator)}}
      </div>
    </div>
  `).join('') || '<div class="empty-state"><div class="icon">📁</div>No cases</div>';
}}

function summarizeAudit(e) {{
  const d = e.details || {{}};
  switch(e.event_type) {{
    case 'EVIDENCE_CAPTURED': return (d.url || '').substring(0, 80);
    case 'EVIDENCE_EXPORT': return `${{d.evidence_count || 0}} items → ${{d.target_vm || '?'}}`;
    case 'EXPORT_CONFIRMED': return `Delivered to ${{d.target_vm || '?'}} (${{(d.package_sha256||'').substring(0,12)}}...)`;
    case 'CASE_CREATED': return `${{d.case_id}} — ${{d.case_name || ''}}`;
    case 'DAEMON_START': return `v${{d.version || '?'}}`;
    case 'DAEMON_STOP': return d.reason || '';
    default: return JSON.stringify(d).substring(0, 100);
  }}
}}

function truncate(s, n) {{ return s.length > n ? s.substring(0, n) + '...' : s; }}
function escHtml(s) {{ const d = document.createElement('div'); d.textContent = s; return d.innerHTML; }}
function formatBytes(b) {{ if (!b) return '0 B'; const u = ['B','KB','MB','GB']; let i = 0; while (b >= 1024 && i < 3) {{ b /= 1024; i++; }} return b.toFixed(1) + ' ' + u[i]; }}
function tryParse(s) {{ try {{ return JSON.parse(s); }} catch {{ return null; }} }}

// Initialize
document.addEventListener('keydown', e => {{ if (e.key === 'Escape') closeModal(); }});
setFilter('all');
renderDomains();
renderAudit();
renderCases();
</script>
</body>
</html>"""


# ---------------------------------------------------------------------------
# Forensic Report Generator
# ---------------------------------------------------------------------------

def generate_forensic_report(db_path: str, audit_log_path: str,
                             case_id: str, output_path: str):
    """
    Generate a formal forensic evidence report suitable for court submission.
    Outputs a self-contained HTML document with print-optimized CSS.
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row

    case = dict(conn.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone() or {})
    evidence = [dict(r) for r in conn.execute(
        "SELECT * FROM evidence WHERE case_id = ? ORDER BY capture_time", (case_id,)
    ).fetchall()]

    # Chain verification
    chain_valid = True
    chain_msg = "Not verified"
    if audit_log_path and os.path.exists(audit_log_path):
        prev_hash = "GENESIS"
        count = 0
        with open(audit_log_path, 'r') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    if entry.get("previous_hash") != prev_hash:
                        chain_valid = False
                        chain_msg = f"Break at entry {entry.get('entry_num', '?')}"
                        break
                    stored = entry.pop("entry_hash")
                    import hashlib
                    computed = hashlib.sha256(
                        json.dumps(entry, sort_keys=True, separators=(',', ':')).encode()
                    ).hexdigest()
                    entry["entry_hash"] = stored
                    if stored != computed:
                        chain_valid = False
                        chain_msg = f"Hash mismatch at entry {entry.get('entry_num', '?')}"
                        break
                    prev_hash = stored
                    count += 1
                except Exception as e:
                    chain_valid = False
                    chain_msg = f"Parse error: {e}"
                    break
        if chain_valid:
            chain_msg = f"Verified — {count} entries, chain intact"

    conn.close()
    gen_time = datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ")

    report_html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SPECTRE Forensic Evidence Report — {case.get('case_id', 'Unknown')}</title>
<style>
  @media print {{
    body {{ font-size: 11pt; }}
    .no-print {{ display: none; }}
    .page-break {{ page-break-before: always; }}
  }}

  body {{
    font-family: 'Times New Roman', Georgia, serif;
    max-width: 8.5in;
    margin: 0 auto;
    padding: 1in;
    color: #1a1a1a;
    line-height: 1.6;
  }}

  h1 {{ font-size: 18pt; text-align: center; margin-bottom: 6pt; }}
  h2 {{ font-size: 14pt; border-bottom: 1px solid #333; padding-bottom: 4pt; margin-top: 24pt; }}
  h3 {{ font-size: 12pt; margin-top: 16pt; }}

  .header-block {{
    text-align: center;
    border: 2px solid #333;
    padding: 16px;
    margin-bottom: 24px;
  }}

  .header-block .classification {{
    font-size: 14pt;
    font-weight: bold;
    text-transform: uppercase;
    letter-spacing: 2px;
  }}

  table {{ border-collapse: collapse; width: 100%; margin: 12px 0; font-size: 10pt; }}
  th, td {{ border: 1px solid #666; padding: 6px 10px; text-align: left; }}
  th {{ background: #f0f0f0; font-weight: bold; }}
  .mono {{ font-family: 'Courier New', monospace; font-size: 9pt; }}
  .center {{ text-align: center; }}
  .pass {{ color: #059669; font-weight: bold; }}
  .fail {{ color: #dc2626; font-weight: bold; }}

  .signature-block {{
    margin-top: 48px;
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 48px;
  }}

  .sig-line {{
    border-top: 1px solid #333;
    padding-top: 4px;
    margin-top: 48px;
    font-size: 10pt;
  }}
</style>
</head>
<body>
<div class="header-block">
  <div class="classification">{case.get('classification', 'UNCLASSIFIED')}</div>
  <h1>Digital Evidence Report</h1>
  <div>SPECTRE — Secure Platform for Evidence Capture, Tracking, and Reporting in Enclaves</div>
  <div style="margin-top:8px">
    <strong>Case:</strong> {case.get('case_id', 'N/A')} — {case.get('case_name', 'N/A')}<br>
    <strong>Operator:</strong> {case.get('operator', 'N/A')}<br>
    <strong>Generated:</strong> {gen_time}
  </div>
</div>

<h2>1. Executive Summary</h2>
<p>This report documents digital evidence collected using SPECTRE v{VERSION} during
investigation <strong>{case.get('case_id', 'N/A')}</strong>
("{case.get('case_name', 'N/A')}"). A total of <strong>{len(evidence)}</strong>
evidence items were captured between
{evidence[0]['capture_time'][:10] if evidence else 'N/A'} and
{evidence[-1]['capture_time'][:10] if evidence else 'N/A'}.
All evidence was captured using dual SHA-256/SHA-512 hashing at point of capture,
with a hash-chained audit log maintaining chain of custody.</p>

<h2>2. Tool Information</h2>
<table>
  <tr><th>Tool</th><td>SPECTRE — Secure Platform for Evidence Capture, Tracking, and Reporting in Enclaves</td></tr>
  <tr><th>Version</th><td>{VERSION}</td></tr>
  <tr><th>Capture Format</th><td>WARC (ISO 28500:2017), PNG screenshots, DOM snapshots, MHTML</td></tr>
  <tr><th>Hash Algorithms</th><td>SHA-256 (FIPS 180-4) + SHA-512 (FIPS 180-4)</td></tr>
  <tr><th>Platform</th><td>QubesOS (compartmentalized VMs)</td></tr>
  <tr><th>Audit Method</th><td>Hash-chained append-only JSON Lines log</td></tr>
</table>

<h2>3. Chain of Custody Verification</h2>
<p>Audit log chain integrity: <span class="{'pass' if chain_valid else 'fail'}">{chain_msg}</span></p>

<h2>4. Evidence Inventory</h2>
<table>
  <thead>
    <tr>
      <th>#</th><th>Evidence ID</th><th>Capture Time (UTC)</th>
      <th>Source URL</th><th>Network</th><th>SHA-256</th>
    </tr>
  </thead>
  <tbody>
"""

    for i, e in enumerate(evidence, 1):
        url_display = (e.get('source_url', '') or '')[:60]
        if len(e.get('source_url', '') or '') > 60:
            url_display += '...'
        report_html += f"""    <tr>
      <td class="center">{i}</td>
      <td class="mono">{(e.get('evidence_id', '') or '')[:12]}...</td>
      <td class="mono">{e.get('capture_time', '')}</td>
      <td class="mono" style="font-size:8pt;max-width:200px;overflow:hidden;text-overflow:ellipsis">{url_display}</td>
      <td class="center">{'TOR' if e.get('is_tor') else 'CLR'}</td>
      <td class="mono">{(e.get('sha256', '') or '')[:24]}...</td>
    </tr>
"""

    report_html += f"""  </tbody>
</table>

<div class="page-break"></div>

<h2>5. Verification Instructions</h2>
<p>Each evidence export package includes a self-contained verification script
(<code>verify.sh</code>) that can be executed on any Unix/Linux system without
installing SPECTRE. The script computes SHA-256 and SHA-512 hashes of all
evidence files and compares them against the manifest.</p>

<h3>To verify an evidence package:</h3>
<ol>
  <li>Extract the package: <code class="mono">tar -xzf spectre-export-XXXXX.tar.gz</code></li>
  <li>Enter the directory: <code class="mono">cd &lt;export-id&gt;/</code></li>
  <li>Run verification: <code class="mono">bash verify.sh</code></li>
  <li>All files should report PASS with matching SHA-256 and SHA-512 hashes.</li>
</ol>

<h2>6. Methodology Statement</h2>
<p>Evidence was collected using SPECTRE's browser extension, which operates as a
passive observer within Mozilla Firefox or Tor Browser. Upon each page navigation,
the extension captures: (1) the complete HTTP response body, (2) all HTTP request
and response headers, (3) a full-page screenshot at the moment of capture, and
(4) a serialized DOM snapshot of the page state. Each capture is immediately hashed
using both SHA-256 and SHA-512, and recorded in a hash-chained audit log that
prevents retroactive tampering. Evidence is stored locally in WARC format
(ISO 28500:2017) and periodically exported to an isolated, network-disconnected
storage VM (sys-evi) via QubesOS qrexec inter-VM communication.</p>

<h2>7. Attestation</h2>

<div class="signature-block">
  <div>
    <div class="sig-line">Operator Name: {case.get('operator', '_____________________')}</div>
    <div class="sig-line">Signature</div>
    <div class="sig-line">Date</div>
  </div>
  <div>
    <div class="sig-line">Reviewing Authority</div>
    <div class="sig-line">Signature</div>
    <div class="sig-line">Date</div>
  </div>
</div>

<div style="text-align:center;margin-top:48px;font-size:10pt;color:#666">
  <div class="classification" style="letter-spacing:2px">{case.get('classification', 'UNCLASSIFIED')}</div>
  <div>Generated by SPECTRE v{VERSION} · {gen_time}</div>
</div>
</body>
</html>"""

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(report_html)
    return output_path


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

VERSION = "1.0.0"

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SPECTRE Evidence Dashboard & Report Generator")
    parser.add_argument("--db", required=True, help="Path to spectre.db")
    parser.add_argument("--audit", default=None, help="Path to audit.jsonl")
    parser.add_argument("--output", default="evidence-dashboard.html", help="Output file")
    parser.add_argument("--report", action="store_true", help="Generate formal forensic report instead")
    parser.add_argument("--case", default=None, help="Case ID (required for --report)")

    args = parser.parse_args()

    if args.report:
        if not args.case:
            print("ERROR: --case required for forensic report")
            sys.exit(1)
        path = generate_forensic_report(args.db, args.audit, args.case, args.output)
        print(f"Forensic report generated: {path}")
    else:
        path = generate_dashboard(args.db, args.audit, args.output)
        print(f"Dashboard generated: {path}")
