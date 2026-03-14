"""
RedTeam Framework - Web Dashboard
Full Flask dashboard with real-time job monitoring, tool registry,
findings viewer, and workflow launcher.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict

try:
    from flask import Flask, render_template_string, jsonify, request, redirect, url_for
    _HAS_FLASK = True
except ImportError:
    _HAS_FLASK = False

from framework.core.config import config
from framework.core.logger import get_logger
from framework.db.database import db
from framework.modules.loader import module_loader
from framework.registry.tool_registry import tool_registry
from framework.workflows.engine import BUILTIN_WORKFLOWS

log = get_logger("rtf.dashboard")

# ── HTML template ──────────────────────────────────────────────────────────
_TEMPLATE = r"""
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>RedTeam Framework — Dashboard</title>
<script src="https://cdn.tailwindcss.com"></script>
<script src="https://unpkg.com/htmx.org@1.9.10"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>
  .badge-critical { background:#dc2626; }
  .badge-high     { background:#ea580c; }
  .badge-medium   { background:#d97706; }
  .badge-low      { background:#65a30d; }
  .badge-info     { background:#2563eb; }
</style>
</head>
<body class="bg-gray-950 text-gray-200 font-mono min-h-screen">

<!-- Nav -->
<nav class="bg-gray-900 border-b border-red-800 px-6 py-3 flex items-center justify-between">
  <div class="flex items-center gap-3">
    <span class="text-red-500 text-2xl font-bold">⚔</span>
    <span class="text-red-400 font-bold text-lg tracking-widest">REDTEAM FRAMEWORK</span>
  </div>
  <div class="flex gap-6 text-sm">
    <a href="#dashboard" class="hover:text-red-400 transition">Dashboard</a>
    <a href="#modules"   class="hover:text-red-400 transition">Modules</a>
    <a href="#tools"     class="hover:text-red-400 transition">Tools</a>
    <a href="#findings"  class="hover:text-red-400 transition">Findings</a>
    <a href="#workflows" class="hover:text-red-400 transition">Workflows</a>
    <a href="#jobs"      class="hover:text-red-400 transition">Jobs</a>
  </div>
  <div id="api-status" class="text-xs text-green-400">
    API: <span id="api-url">http://{{ api_host }}:{{ api_port }}</span>
  </div>
</nav>

<div class="container mx-auto px-6 py-8 max-w-7xl">

<!-- ── Stats cards ───────────────────────────────────────────────── -->
<section id="dashboard" class="mb-10">
  <h2 class="text-xl font-bold text-red-400 mb-4 border-b border-red-900 pb-2">
    System Overview
  </h2>
  <div class="grid grid-cols-2 md:grid-cols-4 gap-4">
    {% for card in stats_cards %}
    <div class="bg-gray-900 rounded-lg border border-gray-700 p-4 hover:border-red-700 transition">
      <div class="text-3xl font-bold text-red-400">{{ card.value }}</div>
      <div class="text-xs text-gray-400 mt-1">{{ card.label }}</div>
    </div>
    {% endfor %}
  </div>
</section>

<!-- ── Tool status chart ─────────────────────────────────────────── -->
<section class="mb-10 grid grid-cols-1 md:grid-cols-2 gap-6">
  <div class="bg-gray-900 rounded-lg border border-gray-700 p-5">
    <h3 class="font-bold text-red-400 mb-3">Tools by Category</h3>
    <canvas id="toolsChart" height="200"></canvas>
  </div>
  <div class="bg-gray-900 rounded-lg border border-gray-700 p-5">
    <h3 class="font-bold text-red-400 mb-3">Installation Status</h3>
    <canvas id="installChart" height="200"></canvas>
  </div>
</section>

<!-- ── Modules ───────────────────────────────────────────────────── -->
<section id="modules" class="mb-10">
  <h2 class="text-xl font-bold text-red-400 mb-4 border-b border-red-900 pb-2">
    Loaded Modules ({{ modules|length }})
  </h2>
  <div class="mb-3">
    <input type="text" id="module-search" placeholder="Search modules…"
      class="bg-gray-800 border border-gray-600 rounded px-3 py-1 text-sm w-72 focus:outline-none focus:border-red-500"
      onkeyup="filterTable('modules-table', this.value)">
  </div>
  <div class="overflow-x-auto">
    <table id="modules-table" class="w-full text-sm">
      <thead>
        <tr class="border-b border-gray-700 text-gray-400">
          <th class="text-left py-2 px-3">Path</th>
          <th class="text-left py-2 px-3">Category</th>
          <th class="text-left py-2 px-3">Description</th>
          <th class="text-left py-2 px-3">Author</th>
          <th class="py-2 px-3">Action</th>
        </tr>
      </thead>
      <tbody>
        {% for m in modules %}
        <tr class="border-b border-gray-800 hover:bg-gray-800 transition">
          <td class="py-2 px-3 text-red-300 font-bold">{{ m.path }}</td>
          <td class="py-2 px-3">
            <span class="text-xs bg-gray-700 px-2 py-0.5 rounded">{{ m.category }}</span>
          </td>
          <td class="py-2 px-3 text-gray-400 text-xs max-w-xs truncate">{{ m.description }}</td>
          <td class="py-2 px-3 text-gray-500 text-xs">{{ m.author }}</td>
          <td class="py-2 px-3 text-center">
            <button onclick="showModuleModal('{{ m.path }}')"
              class="bg-red-900 hover:bg-red-700 text-xs px-2 py-0.5 rounded transition">
              Run
            </button>
          </td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</section>

<!-- ── Tools ─────────────────────────────────────────────────────── -->
<section id="tools" class="mb-10">
  <h2 class="text-xl font-bold text-red-400 mb-4 border-b border-red-900 pb-2">
    Tool Registry ({{ tools|length }})
  </h2>
  <div class="mb-3 flex gap-3">
    <input type="text" id="tool-search" placeholder="Search tools…"
      class="bg-gray-800 border border-gray-600 rounded px-3 py-1 text-sm w-72 focus:outline-none focus:border-red-500"
      onkeyup="filterTable('tools-table', this.value)">
    <select onchange="filterByCategory(this.value)"
      class="bg-gray-800 border border-gray-600 rounded px-3 py-1 text-sm focus:outline-none focus:border-red-500">
      <option value="">All categories</option>
      {% for cat in tool_categories %}
      <option value="{{ cat }}">{{ cat }}</option>
      {% endfor %}
    </select>
  </div>
  <div class="overflow-x-auto">
    <table id="tools-table" class="w-full text-sm">
      <thead>
        <tr class="border-b border-gray-700 text-gray-400">
          <th class="text-left py-2 px-3">Tool</th>
          <th class="text-left py-2 px-3">Category</th>
          <th class="text-left py-2 px-3">Install Method</th>
          <th class="text-left py-2 px-3">Status</th>
          <th class="text-left py-2 px-3">Description</th>
        </tr>
      </thead>
      <tbody>
        {% for t in tools %}
        <tr class="border-b border-gray-800 hover:bg-gray-800 transition" data-category="{{ t.category }}">
          <td class="py-2 px-3 font-bold text-gray-200">{{ t.name }}</td>
          <td class="py-2 px-3">
            <span class="text-xs bg-gray-700 px-2 py-0.5 rounded">{{ t.category }}</span>
          </td>
          <td class="py-2 px-3 text-gray-400 text-xs">{{ t.install_type }}</td>
          <td class="py-2 px-3">
            {% if t.installed %}
            <span class="text-green-400 text-xs font-bold">✓ INSTALLED</span>
            {% else %}
            <span class="text-red-500 text-xs">✗ MISSING</span>
            {% endif %}
          </td>
          <td class="py-2 px-3 text-gray-500 text-xs max-w-xs truncate">{{ t.description }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
</section>

<!-- ── Findings ───────────────────────────────────────────────────── -->
<section id="findings" class="mb-10">
  <h2 class="text-xl font-bold text-red-400 mb-4 border-b border-red-900 pb-2">
    Findings ({{ findings|length }})
  </h2>
  <div class="overflow-x-auto">
    <table class="w-full text-sm">
      <thead>
        <tr class="border-b border-gray-700 text-gray-400">
          <th class="text-left py-2 px-3">Severity</th>
          <th class="text-left py-2 px-3">Title</th>
          <th class="text-left py-2 px-3">Target</th>
          <th class="text-left py-2 px-3">Category</th>
          <th class="text-left py-2 px-3">Date</th>
        </tr>
      </thead>
      <tbody>
        {% for f in findings %}
        <tr class="border-b border-gray-800 hover:bg-gray-800 transition">
          <td class="py-2 px-3">
            <span class="badge-{{ f.severity }} text-white text-xs px-2 py-0.5 rounded font-bold">
              {{ f.severity|upper }}
            </span>
          </td>
          <td class="py-2 px-3 text-gray-200 max-w-sm truncate">{{ f.title }}</td>
          <td class="py-2 px-3 text-red-300 text-xs font-mono">{{ f.target }}</td>
          <td class="py-2 px-3 text-gray-400 text-xs">{{ f.category }}</td>
          <td class="py-2 px-3 text-gray-500 text-xs">{{ f.created_at }}</td>
        </tr>
        {% endfor %}
        {% if not findings %}
        <tr><td colspan="5" class="py-6 text-center text-gray-600">No findings yet. Run some modules!</td></tr>
        {% endif %}
      </tbody>
    </table>
  </div>
</section>

<!-- ── Workflows ──────────────────────────────────────────────────── -->
<section id="workflows" class="mb-10">
  <h2 class="text-xl font-bold text-red-400 mb-4 border-b border-red-900 pb-2">
    Workflows
  </h2>
  <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
    {% for wf_name, wf_class in workflows.items() %}
    <div class="bg-gray-900 border border-gray-700 rounded-lg p-5 hover:border-red-700 transition">
      <div class="font-bold text-red-300 text-lg mb-1">{{ wf_name }}</div>
      <div class="text-gray-400 text-sm mb-4">{{ wf_class().description }}</div>
      <button onclick="showWorkflowModal('{{ wf_name }}')"
        class="bg-red-800 hover:bg-red-600 text-white text-sm px-4 py-1 rounded transition w-full">
        Launch Workflow
      </button>
    </div>
    {% endfor %}
  </div>
</section>

<!-- ── Jobs ───────────────────────────────────────────────────────── -->
<section id="jobs" class="mb-10">
  <h2 class="text-xl font-bold text-red-400 mb-4 border-b border-red-900 pb-2">
    Recent Jobs
  </h2>
  <div id="jobs-list">
    {% include 'jobs_partial.html' ignore missing %}
    {% for j in jobs %}
    <div class="bg-gray-900 border border-gray-700 rounded mb-2 p-3 flex items-center justify-between hover:border-red-700 transition">
      <div>
        <span class="font-bold text-gray-200">{{ j.name }}</span>
        <span class="ml-2 text-xs text-gray-500 font-mono">{{ j.id[:8] }}…</span>
      </div>
      <div class="flex items-center gap-4">
        <span class="text-xs text-gray-400">{{ j.created_at }}</span>
        <span class="text-xs font-bold
          {% if j.status == 'completed' %}text-green-400
          {% elif j.status == 'failed' %}text-red-400
          {% elif j.status == 'running' %}text-yellow-400 animate-pulse
          {% else %}text-gray-400{% endif %}">
          {{ j.status|upper }}
        </span>
      </div>
    </div>
    {% endfor %}
    {% if not jobs %}
    <p class="text-gray-600 text-center py-6">No jobs recorded yet.</p>
    {% endif %}
  </div>
</section>

</div><!-- /container -->

<!-- ── Module run modal ───────────────────────────────────────────── -->
<div id="run-modal" class="hidden fixed inset-0 bg-black/80 flex items-center justify-center z-50">
  <div class="bg-gray-900 border border-red-700 rounded-lg p-6 w-full max-w-lg">
    <div class="flex justify-between mb-4">
      <h3 class="text-red-400 font-bold text-lg" id="modal-title">Run Module</h3>
      <button onclick="closeModal()" class="text-gray-400 hover:text-white">&times;</button>
    </div>
    <div class="mb-4">
      <label class="text-xs text-gray-400 mb-1 block">Options (JSON)</label>
      <textarea id="modal-options" rows="6"
        class="w-full bg-gray-800 border border-gray-600 rounded p-2 text-sm font-mono focus:outline-none focus:border-red-500"
        placeholder='{ "target": "example.com" }'></textarea>
    </div>
    <button onclick="submitModuleRun()"
      class="bg-red-700 hover:bg-red-600 text-white w-full py-2 rounded font-bold transition">
      Execute
    </button>
    <div id="modal-result" class="mt-3 text-sm text-green-400 hidden"></div>
  </div>
</div>

<!-- ── Workflow modal ─────────────────────────────────────────────── -->
<div id="wf-modal" class="hidden fixed inset-0 bg-black/80 flex items-center justify-center z-50">
  <div class="bg-gray-900 border border-red-700 rounded-lg p-6 w-full max-w-lg">
    <div class="flex justify-between mb-4">
      <h3 class="text-red-400 font-bold text-lg" id="wf-modal-title">Launch Workflow</h3>
      <button onclick="closeWFModal()" class="text-gray-400 hover:text-white">&times;</button>
    </div>
    <div class="mb-4">
      <label class="text-xs text-gray-400 mb-1 block">Options (JSON)</label>
      <textarea id="wf-options" rows="6"
        class="w-full bg-gray-800 border border-gray-600 rounded p-2 text-sm font-mono focus:outline-none focus:border-red-500"
        placeholder='{ "target": "example.com" }'></textarea>
    </div>
    <button onclick="submitWorkflow()"
      class="bg-red-700 hover:bg-red-600 text-white w-full py-2 rounded font-bold transition">
      Run Workflow
    </button>
    <div id="wf-result" class="mt-3 text-sm text-green-400 hidden"></div>
  </div>
</div>

<script>
const API = 'http://{{ api_host }}:{{ api_port }}';
let currentModule = null;
let currentWorkflow = null;

// Table search
function filterTable(tableId, query) {
  const rows = document.querySelectorAll(`#${tableId} tbody tr`);
  query = query.toLowerCase();
  rows.forEach(r => {
    r.style.display = r.textContent.toLowerCase().includes(query) ? '' : 'none';
  });
}

function filterByCategory(cat) {
  const rows = document.querySelectorAll('#tools-table tbody tr');
  rows.forEach(r => {
    r.style.display = (!cat || r.dataset.category === cat) ? '' : 'none';
  });
}

// Module modal
function showModuleModal(path) {
  currentModule = path;
  document.getElementById('modal-title').textContent = `Run: ${path}`;
  document.getElementById('modal-result').classList.add('hidden');
  document.getElementById('run-modal').classList.remove('hidden');
}
function closeModal() { document.getElementById('run-modal').classList.add('hidden'); }

async function submitModuleRun() {
  let opts = {};
  try { opts = JSON.parse(document.getElementById('modal-options').value || '{}'); }
  catch(e) { alert('Invalid JSON options'); return; }
  const [cat, name] = currentModule.split('/');
  const res = await fetch(`${API}/modules/${cat}/${name}/run`, {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({options: opts})
  });
  const data = await res.json();
  const el = document.getElementById('modal-result');
  el.textContent = `Job submitted: ${data.job_id}`;
  el.classList.remove('hidden');
}

// Workflow modal
function showWorkflowModal(name) {
  currentWorkflow = name;
  document.getElementById('wf-modal-title').textContent = `Workflow: ${name}`;
  document.getElementById('wf-result').classList.add('hidden');
  document.getElementById('wf-modal').classList.remove('hidden');
}
function closeWFModal() { document.getElementById('wf-modal').classList.add('hidden'); }

async function submitWorkflow() {
  let opts = {};
  try { opts = JSON.parse(document.getElementById('wf-options').value || '{}'); }
  catch(e) { alert('Invalid JSON options'); return; }
  const res = await fetch(`${API}/workflows/${currentWorkflow}/run`, {
    method: 'POST', headers: {'Content-Type':'application/json'},
    body: JSON.stringify({options: opts})
  });
  const data = await res.json();
  const el = document.getElementById('wf-result');
  el.textContent = `Workflow started: ${data.job_id}`;
  el.classList.remove('hidden');
}

// Charts
const toolData = {{ tool_chart_data|tojson }};
new Chart(document.getElementById('toolsChart'), {
  type: 'bar',
  data: {
    labels: toolData.labels,
    datasets: [{
      label: 'Total', data: toolData.total,
      backgroundColor: '#374151',
    },{
      label: 'Installed', data: toolData.installed,
      backgroundColor: '#dc2626',
    }]
  },
  options: {
    responsive: true, plugins: {legend:{labels:{color:'#9ca3af'}}},
    scales: {
      x: {ticks:{color:'#9ca3af'}, grid:{color:'#1f2937'}},
      y: {ticks:{color:'#9ca3af'}, grid:{color:'#1f2937'}},
    }
  }
});

const instData = {{ install_chart_data|tojson }};
new Chart(document.getElementById('installChart'), {
  type: 'doughnut',
  data: {
    labels: ['Installed', 'Missing'],
    datasets: [{
      data: [instData.installed, instData.missing],
      backgroundColor: ['#16a34a', '#dc2626'],
      borderColor: '#111827',
    }]
  },
  options: {
    responsive: true,
    plugins: {legend:{labels:{color:'#9ca3af'}}}
  }
});

// Auto-refresh jobs every 10s
setInterval(async () => {
  try {
    const res = await fetch(`${API}/jobs?limit=20`);
    if (res.ok) {
      // In a real app this would re-render; here we just note it's live
    }
  } catch {}
}, 10000);
</script>
</body>
</html>
"""


def create_dashboard() -> "Flask":
    if not _HAS_FLASK:
        raise ImportError("flask is required: pip install flask")

    app = Flask(__name__)
    db.init(config.get("db_path"))
    tool_registry.refresh()
    module_loader.load_all()

    @app.route("/")
    def index():
        modules = module_loader.list_modules()
        tools = [t.to_dict() for t in tool_registry.list_all()]
        findings = db.list_findings(limit=200)
        jobs = db.list_jobs(limit=30)
        tool_summary = tool_registry.summary()

        # Stats cards
        stats_cards = [
            {"label": "Modules Loaded", "value": len(modules)},
            {"label": "Tools Registered", "value": len(tools)},
            {"label": "Tools Installed", "value": sum(1 for t in tools if t["installed"])},
            {"label": "Total Findings", "value": len(findings)},
        ]

        # Chart data
        by_cat = tool_summary.get("by_category", {})
        tool_chart_data = {
            "labels": list(by_cat.keys()),
            "total": [v["total"] for v in by_cat.values()],
            "installed": [v["installed"] for v in by_cat.values()],
        }
        install_chart_data = {
            "installed": tool_summary.get("installed", 0),
            "missing": tool_summary.get("missing", 0),
        }

        return render_template_string(
            _TEMPLATE,
            modules=modules,
            tools=tools,
            findings=findings,
            jobs=jobs,
            workflows=BUILTIN_WORKFLOWS,
            stats_cards=stats_cards,
            tool_categories=tool_registry.categories(),
            tool_chart_data=tool_chart_data,
            install_chart_data=install_chart_data,
            api_host=config.get("api_host", "localhost"),
            api_port=config.get("api_port", 8000),
        )

    @app.route("/api/jobs")
    def api_jobs():
        return jsonify(db.list_jobs(limit=50))

    @app.route("/api/findings")
    def api_findings():
        return jsonify(db.list_findings(limit=200))

    @app.route("/api/tools")
    def api_tools():
        return jsonify([t.to_dict() for t in tool_registry.list_all()])

    return app


def run_dashboard(host: str = None, port: int = None) -> None:
    _host = host or config.get("dashboard_host", "0.0.0.0")
    _port = port or int(config.get("dashboard_port", 5000))
    log.info(f"Starting dashboard on http://{_host}:{_port}")
    app = create_dashboard()
    app.run(host=_host, port=_port, debug=False)
