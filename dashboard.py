from flask import Flask, render_template_string, request, redirect, url_for, flash
import subprocess
import json
import os
from datetime import datetime
import uuid
import re

app = Flask(__name__)
app.secret_key = "change-this-in-production"

HISTORY_FILE = "scan_history.json"

# Patterns we consider strong indicators
PROVIDER_PATTERNS = {
    "AWS Access Key ID",
    "Google API Key",
    "Stripe Secret Key",
    "Twilio SID",
    "GitHub Personal Access Token",
    "OpenAI API Key",
    "Telegram Bot Token",
    "PEM Private Key",
    "URL query param (key)",
}

def load_history():
    if not os.path.exists(HISTORY_FILE):
        return []
    try:
        with open(HISTORY_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return []

def save_history(entries):
    with open(HISTORY_FILE, "w", encoding="utf-8") as f:
        json.dump(entries, f, indent=2)

# Filtering helpers
def looks_like_hostname(s: str) -> bool:
    s = s.strip().lower()
    return bool(re.fullmatch(r"[a-z0-9\-\.]+\.[a-z]{2,}", s))

def looks_like_identifier_chain(s: str) -> bool:
    return bool(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)+", s))

def looks_like_package_with_version(s: str) -> bool:
    return bool(re.fullmatch(r"[a-z0-9\-_\.@]+-[0-9]+\.[0-9]+(\.[0-9]+)?", s.lower()))

# ------------------ FILTER REAL HIGH CONFIDENCE FINDINGS ------------------
def is_high_confidence(finding):
    cand = (finding.get("candidate") or "").strip()
    pattern = finding.get("pattern") or ""
    if not cand:
        return False

    # Ignore machine-generated hex hashes inside dashboard only
    if pattern == "High Hex Token":
        return False

    # Always accept strong real key patterns
    if pattern in PROVIDER_PATTERNS:
        if looks_like_hostname(cand):
            return False
        return True

    # Generic filtering
    if len(cand) < 16:
        return False
    if looks_like_hostname(cand):
        return False
    if looks_like_identifier_chain(cand):
        return False
    if looks_like_package_with_version(cand):
        return False

    # Real key likely if mix of letters + digits or long hex
    has_letter = any(c.isalpha() for c in cand)
    has_digit = any(c.isdigit() for c in cand)
    is_long_hex = bool(re.fullmatch(r"[0-9A-Fa-f]{24,}", cand))

    return (has_letter and has_digit) or is_long_hex

def classify_severity(finding):
    cand = (finding.get("candidate") or "").strip()
    pattern = finding.get("pattern") or ""
    ent = finding.get("entropy", 0)
    length = len(cand)

    if pattern in PROVIDER_PATTERNS or length >= 28 or ent >= 3.8:
        return "high"
    if length >= 20 or ent >= 3.2:
        return "medium"
    return "low"

# ------------------ SCANNING ------------------
def run_scan(repo: str):
    out_file = f"scan_{uuid.uuid4().hex}.json"
    cmd = ["python", "scan_repo_raw.py", "--repo", repo, "--out", out_file]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    logs = (proc.stdout or "") + "\n" + (proc.stderr or "")

    if not os.path.exists(out_file):
        raise RuntimeError("Scan did not produce output file. Check logs:\n" + logs)

    with open(out_file, "r", encoding="utf-8") as f:
        report = json.load(f)

    raw_findings = report.get("findings", [])
    filtered = []
    severity_counts = {"high": 0, "medium": 0, "low": 0}

    for fnd in raw_findings:
        if is_high_confidence(fnd):
            sev = classify_severity(fnd)
            fnd["severity"] = sev
            severity_counts[sev] += 1
            filtered.append(fnd)

    entry = {
        "id": uuid.uuid4().hex,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "repo": report.get("repo", repo),
        "raw_findings_count": len(raw_findings),
        "high_conf_findings_count": len(filtered),
        "severity_counts": severity_counts,
        "findings": filtered,
        "logs": logs,
    }

    history = load_history()
    history.append(entry)
    save_history(history)

    return entry

# ------------------- HTML TEMPLATE -------------------

DASHBOARD_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>API Key Leakage Dashboard</title>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <!-- Tailwind via CDN -->
  <script src="https://cdn.tailwindcss.com"></script>
  <!-- Chart.js -->
  <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
  <style>
    body {
      background-image:
        radial-gradient(circle at top, rgba(34,197,94,0.18), transparent 60%),
        radial-gradient(circle at bottom, rgba(56,189,248,0.12), transparent 60%);
      background-color: #020617;
    }
  </style>
</head>
<body class="text-slate-100">
  <div class="min-h-screen flex flex-col bg-slate-950/60">
    <!-- Top bar -->
    <header class="border-b border-emerald-500/20 bg-black/70 backdrop-blur sticky top-0 z-20">
      <div class="max-w-6xl mx-auto px-4 py-3 flex items-center justify-between">
        <div class="flex items-center gap-3">
          <span class="inline-flex h-9 w-9 items-center justify-center rounded-xl bg-emerald-500/20 text-emerald-400 text-xl shadow-[0_0_20px_rgba(16,185,129,0.6)]">
            Ⓢ
          </span>
          <div>
            <h1 class="text-lg font-semibold tracking-wide glow">SecretSight: API Key Leakage Detector</h1>
          </div>
        </div>
        <div class="text-[11px] text-emerald-200/80 font-mono">
          {{ now }}
        </div>
      </div>
    </header>

    <main class="flex-1 max-w-6xl mx-auto w-full px-4 py-4 space-y-4">
      <!-- Flash messages -->
      {% with messages = get_flashed_messages() %}
        {% if messages %}
          <div class="space-y-1">
            {% for msg in messages %}
              <div class="rounded-md border border-amber-400/50 bg-amber-500/10 px-3 py-2 text-sm text-amber-100 shadow-[0_0_12px_rgba(251,191,36,0.35)]">
                {{ msg }}
              </div>
            {% endfor %}
          </div>
        {% endif %}
      {% endwith %}

      <!-- Hero scan row -->
      <section class="grid md:grid-cols-[2.2fr,1.3fr] gap-4">
        <!-- Scan form -->
        <div class="rounded-2xl border border-emerald-500/30 bg-black/70 p-4 shadow-[0_0_25px_rgba(16,185,129,0.35)]">
          <h2 class="text-sm font-semibold text-emerald-300 mb-3 flex items-center gap-2">
            <span class="text-emerald-400"></span> Launch scan
          </h2>
          <form method="post" action="{{ url_for('scan') }}" class="space-y-3">
            <div>
              <label class="block text-[11px] font-medium text-emerald-200/80 mb-1">
                GitHub repository <span class="text-slate-400">(username/repo)</span>
              </label>
              <input
                name="repo"
                required
                placeholder=""
                class="w-full rounded-lg border border-emerald-500/40 bg-black/60 px-3 py-2 text-sm text-emerald-100 outline-none focus:border-emerald-400 focus:ring-1 focus:ring-emerald-400 font-mono"
              />
            </div>
            <button
              type="submit"
              class="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-black hover:bg-emerald-400 transition shadow-[0_0_18px_rgba(16,185,129,0.7)]"
            >
              <span>Scan repo</span>
              <span class="text-xs font-mono"></span>
            </button>
          </form>
        </div>

        <!-- Status card -->
        <div class="rounded-2xl border border-slate-700 bg-black/80 p-4">
          <h2 class="text-sm font-semibold text-slate-200 mb-3 flex items-center gap-2">
            <span>Status</span>
            {% if latest %}
              <span class="text-[10px] text-slate-400 font-mono">latest run</span>
            {% endif %}
          </h2>
          {% if latest %}
            {% set exposed = latest.high_conf_findings_count > 0 %}
            <div class="rounded-xl p-3 mb-3 border relative overflow-hidden
                {% if exposed %}
                  border-red-500/40 bg-gradient-to-br from-red-600/20 via-black to-red-900/30
                {% else %}
                  border-emerald-500/40 bg-gradient-to-br from-emerald-600/20 via-black to-emerald-900/30
                {% endif %}">
              <div class="absolute inset-0 pointer-events-none opacity-20"
                   style="background-image:radial-gradient(circle at 0 0,rgba(45,212,191,0.4),transparent 55%),radial-gradient(circle at 100% 100%,rgba(248,113,113,0.4),transparent 60%);"></div>
              <div class="relative flex items-center justify-between">
                <div>
                  <p class="text-[11px] text-slate-300 mb-1 font-mono">
                    {{ latest.repo }}
                  </p>
                  {% if exposed %}
                    <p class="text-sm font-semibold text-red-300 flex items-center gap-1">
                      EXPOSURE DETECTED
                    </p>
                  {% else %}
                    <p class="text-sm font-semibold text-emerald-300 flex items-center gap-1">
                      CLEAN (no secrets)
                    </p>
                  {% endif %}
                  <p class="text-[11px] text-slate-300 mt-1">
                    Raw findings: <span class="font-semibold">{{ latest.raw_findings_count }}</span> ·
                    High-confidence: <span class="font-semibold">{{ latest.high_conf_findings_count }}</span>
                  </p>
                </div>
                <div class="text-right text-[11px] text-slate-300">
                  <div class="font-mono">{{ latest.timestamp }}</div>
                  <div class="mt-2 flex flex-col gap-0.5">
                    <span class="text-red-300">H: {{ latest.severity_counts.high }}</span>
                    <span class="text-amber-300">M: {{ latest.severity_counts.medium }}</span>
                    <span class="text-slate-200">L: {{ latest.severity_counts.low }}</span>
                  </div>
                </div>
              </div>
            </div>
            <p class="text-[11px] text-slate-400">
              High-confidence secrets are shown in the table below. Less certain matches and
              git internals are filtered out to reduce noise.
            </p>
          {% else %}
            <p class="text-xs text-slate-400">
              No scans yet. Launch a scan to see status, charts, and history.
            </p>
          {% endif %}
        </div>
      </section>

      <!-- Charts -->
      <section class="grid md:grid-cols-[1.4fr,1fr] gap-4">
        <div class="rounded-2xl border border-slate-800 bg-black/75 p-4">
          <h2 class="text-sm font-semibold text-slate-200 mb-3">Secrets by severity</h2>
          <canvas id="severityChart" class="w-full h-56"></canvas>
        </div>
        <div class="rounded-2xl border border-slate-800 bg-black/75 p-4">
          <h2 class="text-sm font-semibold text-slate-200 mb-3">High-confidence secrets over time</h2>
          <canvas id="historyChart" class="w-full h-56"></canvas>
        </div>
      </section>

      <!-- Findings table (preview) -->
      <section class="rounded-2xl border border-slate-800 bg-black/80 p-4">
        <div class="flex items-center justify-between mb-3">
          <h2 class="text-sm font-semibold text-slate-200">Latest findings (high-confidence preview)</h2>
          {% if latest and latest_preview %}
            <span class="text-[11px] text-slate-400">
              Showing {{ latest_preview|length }} of {{ latest.high_conf_findings_count }} high-confidence matches
            </span>
          {% endif %}
        </div>
        {% if latest and latest_preview %}
          <div class="overflow-x-auto rounded-lg border border-slate-800/80">
            <table class="min-w-full text-xs">
              <thead class="bg-slate-900 text-slate-300">
                <tr>
                  <th class="px-3 py-2 text-left">Pattern</th>
                  <th class="px-3 py-2 text-left">Candidate</th>
                  <th class="px-3 py-2 text-left">File</th>
                  <th class="px-3 py-2 text-left">Line</th>
                  <th class="px-3 py-2 text-left">Severity</th>
                </tr>
              </thead>
              <tbody>
                {% for f in latest_preview %}
                  <tr class="border-t border-slate-800/70 hover:bg-slate-900/80">
                    <td class="px-3 py-2 font-mono text-[11px] text-emerald-300">{{ f.pattern }}</td>
                    <td class="px-3 py-2 font-mono text-[11px] text-slate-100">
                      {{ f.candidate[:52] }}{% if f.candidate|length > 52 %}…{% endif %}
                    </td>
                    <td class="px-3 py-2 font-mono text-[11px] text-slate-300">
                      {{ f.path.rsplit("/", 1)[-1] }}
                    </td>
                    <td class="px-3 py-2 text-slate-200">{{ f.line }}</td>
                    <td class="px-3 py-2">
                      {% set sev = f.severity or 'low' %}
                      {% if sev == 'high' %}
                        <span class="inline-flex rounded-full bg-red-500/15 px-2 py-0.5 text-[10px] text-red-300 border border-red-500/40">HIGH</span>
                      {% elif sev == 'medium' %}
                        <span class="inline-flex rounded-full bg-amber-500/15 px-2 py-0.5 text-[10px] text-amber-300 border border-amber-500/40">MEDIUM</span>
                      {% else %}
                        <span class="inline-flex rounded-full bg-slate-600/15 px-2 py-0.5 text-[10px] text-slate-200 border border-slate-500/40">LOW</span>
                      {% endif %}
                    </td>
                  </tr>
                {% endfor %}
              </tbody>
            </table>
          </div>
        {% else %}
          <p class="text-xs text-slate-500">No high-confidence secrets in the latest scan.</p>
        {% endif %}
      </section>

      <!-- Collapsible logs -->
      <section class="rounded-2xl border border-slate-800 bg-black/80 p-4">
        <details>
          <summary class="cursor-pointer text-sm font-semibold text-slate-200 flex items-center justify-between">
            <span>Scan logs (latest)</span>
            <span class="text-[11px] text-slate-400">click to expand</span>
          </summary>
          <div class="mt-3">
            {% if latest %}
              <pre class="text-[11px] bg-slate-950/80 border border-slate-800 rounded-lg p-3 max-h-56 overflow-auto text-slate-300 whitespace-pre-wrap font-mono">{{ latest.logs or 'No logs captured.' }}</pre>
            {% else %}
              <p class="text-xs text-slate-500 mt-2">No scans yet. Logs will appear here.</p>
            {% endif %}
          </div>
        </details>
      </section>

      <!-- Collapsible history -->
      <section class="rounded-2xl border border-slate-800 bg-black/80 p-4 mb-4">
        <details open>
          <summary class="cursor-pointer flex items-center justify-between">
            <span class="text-sm font-semibold text-slate-200">Scan history</span>
            <span class="text-[11px] text-slate-500">{{ history|length }} total runs</span>
          </summary>
          <div class="mt-3">
            {% if history %}
              <div class="overflow-x-auto rounded-lg border border-slate-800/80">
                <table class="min-w-full text-xs">
                  <thead class="bg-slate-900 text-slate-300">
                    <tr>
                      <th class="px-3 py-2 text-left">Timestamp</th>
                      <th class="px-3 py-2 text-left">Repo</th>
                      <th class="px-3 py-2 text-left">Raw</th>
                      <th class="px-3 py-2 text-left">High-Conf</th>
                    </tr>
                  </thead>
                  <tbody>
                    {% for h in history|reverse %}
                      <tr class="border-t border-slate-800/70 hover:bg-slate-900/80">
                        <td class="px-3 py-2 text-slate-200">{{ h.timestamp }}</td>
                        <td class="px-3 py-2 font-mono text-[11px] text-slate-300 truncate max-w-[220px]">{{ h.repo }}</td>
                        <td class="px-3 py-2 text-slate-200">{{ h.raw_findings_count }}</td>
                        <td class="px-3 py-2 text-slate-200">{{ h.high_conf_findings_count }}</td>
                      </tr>
                    {% endfor %}
                  </tbody>
                </table>
              </div>
            {% else %}
              <p class="text-xs text-slate-500">No scan history yet.</p>
            {% endif %}
          </div>
        </details>
      </section>
    </main>
  </div>

  <script>
    const sevData = {{ severity_chart_data | tojson }};
    const histData = {{ history_chart_data | tojson }};

    // Severity pie
    const sevCtx = document.getElementById('severityChart');
    if (sevCtx && sevData.labels.length > 0) {
      new Chart(sevCtx, {
        type: 'doughnut',
        data: {
          labels: sevData.labels,
          datasets: [{
            data: sevData.values,
            backgroundColor: ['#ef4444', '#facc15', '#22c55e'],
            borderWidth: 0
          }]
        },
        options: {
          plugins: { 
            legend: { 
              labels: { color: '#e5e7eb', font: { size: 11 } } 
            } 
          }
        }
      });
    }
    

    // History bar
    const histCtx = document.getElementById('historyChart');
    if (histCtx && histData.labels.length > 0) {
      new Chart(histCtx, {
        type: 'bar',
        data: {
          labels: histData.labels,
          datasets: [{
            label: 'High-confidence secrets',
            data: histData.values,
            backgroundColor: '#22c55e'
          }]
        },
        options: {
          scales: {
            x: { ticks: { color: '#9ca3af', font: { size: 10 } } },
            y: { ticks: { color: '#9ca3af', font: { size: 10 } } }
          },
          plugins: {
            legend: { labels: { color: '#e5e7eb', font: { size: 11 } } }
          }
        }
      });
    }
  </script>
</body>
</html>
"""

# ------------------- ROUTES -------------------

@app.route("/", methods=["GET"])
def index():
    history = load_history()
    latest = history[-1] if history else None

    # Severity chart data
    if latest:
        sc = latest.get("severity_counts", {})
        severity_chart_data = {
            "labels": ["High", "Medium", "Low"],
            "values": [sc.get("high", 0), sc.get("medium", 0), sc.get("low", 0)],
        }
        preview = latest.get("findings", [])[:10]
    else:
        severity_chart_data = {"labels": [], "values": []}
        preview = []

    # History chart data (last 10 scans)
    labels = []
    values = []
    for h in history[-10:]:
        labels.append(h.get("timestamp", "")[-8:])
        values.append(h.get("high_conf_findings_count", 0))
    history_chart_data = {"labels": labels, "values": values}

    from datetime import datetime as dt
    now_str = dt.now().strftime("%Y-%m-%d %H:%M:%S")

    return render_template_string(
        DASHBOARD_HTML,
        latest=latest,
        latest_preview=preview,
        history=history,
        severity_chart_data=severity_chart_data,
        history_chart_data=history_chart_data,
        now=now_str,
    )

@app.route("/scan", methods=["POST"])
def scan():
    repo = request.form.get("repo", "").strip()
    if not repo:
        flash("Please enter a repository in the format username/repo")
        return redirect(url_for("index"))
    try:
        run_scan(repo)
        flash(f"Scan completed for {repo}")
    except Exception as e:
        flash(f"Scan failed: {e}")
    return redirect(url_for("index"))

if __name__ == "__main__":
    app.run(debug=True)
