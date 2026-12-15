from datetime import datetime, timedelta, timezone
from functools import wraps
import os

from flask import Flask, Response, jsonify, redirect, render_template_string, request, session, url_for
from sqlalchemy import func, select
from werkzeug.security import check_password_hash, generate_password_hash

from app.alerts import check_and_emit_alerts
from app.config import load_settings
from app.db import get_db, init_db
from app.feeds import add_policy_domain, fetch_and_sync_url, sync_feed_from_lines
from app.models import AdminUser, AlertEvent, PolicyDomain, QueryLog, ThreatFeedDomain

DASHBOARD_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>DNS Sinkhole — Network Monitor</title>
  <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
  <style>
    :root {
      --bg: #0b101b;
      --surface: #121a2a;
      --surface-soft: #182236;
      --line: #24324d;
      --ink: #eef2f7;
      --sub: #9aa8bd;
      --sky: #38bdf8;
      --ok: #22c55e;
      --bad: #ef4444;
      --warn: #eab308;
    }
    * { box-sizing: border-box; font-family: "Times New Roman", Times, serif; }
    body {
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.45;
      font-size: 16px;
    }
    .page { max-width: 1240px; margin: 0 auto; padding: 28px 24px 60px; }

    header {
      display: flex; justify-content: space-between; align-items: flex-end; gap: 16px;
      padding-bottom: 18px; border-bottom: 1px solid var(--line); margin-bottom: 24px;
      flex-wrap: wrap;
    }
    header h1 { margin: 0; font-size: 26px; font-weight: 700; }
    header p { margin: 4px 0 0; color: var(--sub); font-size: 15px; }
    .header-actions { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; font-size: 15px; }
    .status-dot {
      display: inline-flex; align-items: center; gap: 7px; color: var(--sub);
    }
    .status-dot i {
      width: 8px; height: 8px; border-radius: 50%; background: var(--ok); display: inline-block;
    }

    .summary-strip {
      display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 24px;
    }
    @media (max-width: 900px) { .summary-strip { grid-template-columns: repeat(2, 1fr); } }
    .stat {
      background: var(--surface); border: 1px solid var(--line); border-radius: 10px;
      padding: 14px 16px;
    }
    .stat span { display: block; font-size: 14px; color: var(--sub); }
    .stat strong { display: block; font-size: 28px; margin-top: 4px; }
    .stat.bad strong { color: #f87171; }
    .stat.warn strong { color: #facc15; }
    .stat.ok strong { color: #4ade80; }
    .stat.sky strong { color: #7dd3fc; }

    .charts-row {
      display: grid; grid-template-columns: 1.5fr 1fr; gap: 18px; margin-bottom: 24px;
    }
    @media (max-width: 900px) { .charts-row { grid-template-columns: 1fr; } }

    .panel {
      background: var(--surface); border: 1px solid var(--line); border-radius: 10px;
      padding: 18px 20px; margin-bottom: 22px;
    }
    .panel-head {
      display: flex; justify-content: space-between; align-items: center; gap: 12px;
      margin-bottom: 14px; flex-wrap: wrap;
    }
    .panel-head h2 { margin: 0; font-size: 19px; font-weight: 700; }

    .controls-bar { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    input, select, textarea, button {
      background: var(--surface-soft); color: var(--ink); border: 1px solid #334669;
      border-radius: 7px; padding: 7px 11px; font-size: 15px; font-family: "Times New Roman", Times, serif;
    }
    input::placeholder, textarea::placeholder { color: #7888a3; }
    button {
      background: #1d4ed8; border-color: #2563eb; color: #fff; cursor: pointer; font-weight: 600;
    }
    button:hover { background: #1e40af; }
    button.secondary { background: transparent; border-color: #36496e; color: var(--sub); font-weight: 400; }
    button.secondary:hover { color: var(--ink); border-color: #4f6899; }
    button.danger { background: #7f1d1d; border-color: #991b1b; }
    button.danger:hover { background: #991b1b; }
    button.soft-ok { background: #14532d; border-color: #166534; }
    button.soft-ok:hover { background: #166534; }

    .table-box { overflow-x: auto; max-height: 340px; overflow-y: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 15px; }
    th {
      position: sticky; top: 0; background: var(--surface-soft); color: var(--sub);
      text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--line); font-weight: 600;
    }
    td { padding: 8px 10px; border-bottom: 1px solid #1b263b; }
    tr:hover td { background: rgba(255, 255, 255, 0.02); }

    .tag {
      display: inline-block; padding: 1px 8px; border-radius: 5px; font-size: 13px; font-weight: 600;
    }
    .tag-blocked { background: rgba(239, 68, 68, 0.16); color: #fca5a5; }
    .tag-flagged { background: rgba(234, 179, 8, 0.16); color: #fde047; }
    .tag-allowed { background: rgba(34, 197, 94, 0.16); color: #86efac; }

    .two-col { display: grid; grid-template-columns: 1fr 1fr; gap: 18px; }
    @media (max-width: 900px) { .two-col { grid-template-columns: 1fr; } }
    .muted { color: var(--sub); }
    a { color: #7dd3fc; text-decoration: none; }
    a:hover { text-decoration: underline; }
  </style>
</head>
<body>
<div class="page">
  <header>
    <div>
      <h1>Campus DNS Sinkhole &amp; Traffic Monitor</h1>
      <p>Live DNS interception, threat-feed blocking, and DGA domain inspection</p>
    </div>
    <div class="header-actions">
      <span class="status-dot"><i id="liveDot"></i><span id="liveLabel">Auto-updating every 5s</span></span>
      <button type="button" class="secondary" id="toggleLive">Pause</button>
      <button type="button" class="secondary" id="refreshBtn">Update now</button>
      <span class="muted">Signed in as <strong>{{ admin_user }}</strong></span>
      <a href="{{ url_for('logout') }}">Sign out</a>
    </div>
  </header>

  <section class="summary-strip">
    <div class="stat sky"><span>Queries seen</span><strong id="kpiTotal">{{ total_queries }}</strong></div>
    <div class="stat bad"><span>Sinkholed</span><strong id="kpiBlocked">{{ blocked_count }}</strong></div>
    <div class="stat warn"><span>DGA suspects</span><strong id="kpiFlagged">{{ flagged_count }}</strong></div>
    <div class="stat ok"><span>Feed domains</span><strong id="kpiFeed">{{ feed_count }}</strong></div>
    <div class="stat warn"><span>Active alerts</span><strong id="kpiAlerts">{{ unacked_alerts }}</strong></div>
  </section>

  <section class="charts-row">
    <div class="panel">
      <div class="panel-head"><h2>Lookup Latency (Recent Queries)</h2><span class="muted">ms</span></div>
      <canvas id="latencyChart" height="115"></canvas>
    </div>
    <div class="panel">
      <div class="panel-head"><h2>How Traffic Was Handled</h2><span class="muted">share</span></div>
      <canvas id="decisionChart" height="115"></canvas>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head">
      <h2>Recent DNS Lookups</h2>
      <div class="controls-bar">
        <input type="text" id="filterDomain" placeholder="Search domain or client...">
        <select id="filterDecision">
          <option value="all">Everything</option>
          <option value="blocked">Sinkholed only</option>
          <option value="flagged">DGA suspects</option>
          <option value="allowed">Allowed</option>
        </select>
      </div>
    </div>
    <div class="table-box">
      <table>
        <thead>
          <tr><th>When</th><th>Client</th><th>Domain</th><th>Type</th><th>Outcome</th><th>Reason</th><th>DGA Score</th><th>Time</th></tr>
        </thead>
        <tbody id="logsBody">
          {% for q in logs %}
          {% set sc = q.heuristic_score or 0.0 %}
          <tr data-domain="{{ q.queried_domain|lower }}" data-client="{{ q.client_identifier|lower }}" data-decision="{{ q.decision }}">
            <td class="muted">{{ q.timestamp }}</td>
            <td>{{ q.client_identifier }}</td>
            <td><strong>{{ q.queried_domain }}</strong></td>
            <td>{{ q.query_type }}</td>
            <td><span class="tag tag-{{ q.decision }}">{{ q.decision }}</span></td>
            <td>{{ q.reason }}</td>
            <td>{{ "%.2f"|format(sc) }}</td>
            <td>{{ "%.1f ms"|format(q.latency_ms) if q.latency_ms is not none else "-" }}</td>
          </tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </section>

  <section class="two-col">
    <div class="panel">
      <div class="panel-head"><h2>Allow &amp; Block Rules</h2></div>
      <form class="controls-bar" method="post" action="{{ url_for('add_policy') }}" style="margin-bottom:12px;">
        <input type="text" name="domain" placeholder="Domain to allow or block" required style="flex:1;min-width:150px;">
        <select name="list_type">
          <option value="block">block</option>
          <option value="allow">allow</option>
        </select>
        <input type="text" name="reason" placeholder="Note (optional)" style="width:130px;">
        <button type="submit">Save</button>
      </form>
      <div class="table-box" style="max-height:210px;">
        <table>
          <thead><tr><th>Domain</th><th>Rule</th><th>Note</th><th>State</th><th></th></tr></thead>
          <tbody>
            {% for p in policies %}
            <tr>
              <td>{{ p.domain }}</td>
              <td><span class="tag {{ 'tag-blocked' if p.list_type == 'block' else 'tag-allowed' }}">{{ p.list_type }}</span></td>
              <td class="muted">{{ p.reason or "-" }}</td>
              <td>{{ "On" if p.is_active else "Off" }}</td>
              <td style="white-space:nowrap;">
                <form method="post" action="{{ url_for('toggle_policy', policy_id=p.id) }}" style="display:inline;">
                  <button type="submit" class="secondary">{{ "Turn off" if p.is_active else "Turn on" }}</button>
                </form>
                <form method="post" action="{{ url_for('delete_policy', policy_id=p.id) }}" style="display:inline;">
                  <button type="submit" class="danger">Remove</button>
                </form>
              </td>
            </tr>
            {% else %}
            <tr><td colspan="5" class="muted">No custom rules added yet.</td></tr>
            {% endfor %}
          </tbody>
        </table>
      </div>
    </div>

    <div class="panel">
      <div class="panel-head"><h2>Threat Feed List</h2></div>
      <form class="controls-bar" method="post" action="{{ url_for('sync_url_route') }}" style="margin-bottom:12px;">
        <input type="url" name="url" placeholder="https://example.com/blocklist.txt" required style="flex:1;min-width:170px;">
        <input type="text" name="source" placeholder="Name" value="feed" style="width:100px;">
        <button type="submit" class="soft-ok">Fetch</button>
      </form>
      <form method="post" action="{{ url_for('sync_lines') }}">
        <textarea name="lines" rows="3" placeholder="Paste suspicious domains, one per line..." style="width:100%;margin-bottom:8px;"></textarea>
        <div class="controls-bar">
          <input type="text" name="source" placeholder="Label" value="manual" style="width:130px;">
          <button type="submit">Add to feed</button>
        </div>
      </form>
    </div>
  </section>

  <section class="panel">
    <div class="panel-head"><h2>Alerts</h2></div>
    <div class="table-box" style="max-height:190px;">
      <table>
        <thead><tr><th>#</th><th>Time (UTC)</th><th>Client</th><th>Queries</th><th>Example Domain</th><th>Status</th><th></th></tr></thead>
        <tbody>
          {% for a in alerts %}
          <tr>
            <td>{{ a.id }}</td>
            <td class="muted">{{ a.triggered_at }}</td>
            <td>{{ a.client_identifier }}</td>
            <td>{{ a.trigger_count }} in {{ a.window_seconds }}s</td>
            <td>{{ a.sample_domain or "-" }}</td>
            <td><span class="tag {{ 'tag-allowed' if a.acknowledged else 'tag-flagged' }}">{{ "Resolved" if a.acknowledged else "Needs attention" }}</span></td>
            <td>
              {% if not a.acknowledged %}
              <form method="post" action="{{ url_for('ack_alert', alert_id=a.id) }}" style="display:inline;">
                <button type="submit" class="soft-ok">Mark resolved</button>
              </form>
              {% else %}<span class="muted">Done</span>{% endif %}
            </td>
          </tr>
          {% else %}
          <tr><td colspan="7" class="muted">No alerts right now.</td></tr>
          {% endfor %}
        </tbody>
      </table>
    </div>
  </section>
</div>

<script>
  const initialStats = {
    total: {{ total_queries }},
    blocked: {{ blocked_count }},
    flagged: {{ flagged_count }},
    allowed: {{ allowed_count }}
  };

  const decisionChart = new Chart(document.getElementById("decisionChart"), {
    type: "doughnut",
    data: {
      labels: ["Sinkholed", "DGA Suspects", "Allowed"],
      datasets: [{
        data: [initialStats.blocked, initialStats.flagged, initialStats.allowed],
        backgroundColor: ["#ef4444", "#eab308", "#22c55e"],
        borderColor: "#121a2a",
        borderWidth: 2
      }]
    },
    options: {
      plugins: { legend: { labels: { color: "#cbd5e1", font: { family: "'Times New Roman', Times, serif", size: 14 } } } }
    }
  });

  const initialLogs = [
    {% for q in logs[:20]|reverse %}
    { domain: {{ q.queried_domain|tojson }}, latency: {{ q.latency_ms if q.latency_ms is not none else 0 }} }{{ "," if not loop.last }}
    {% endfor %}
  ];

  const latencyChart = new Chart(document.getElementById("latencyChart"), {
    type: "bar",
    data: {
      labels: initialLogs.map(x => x.domain.slice(0, 18)),
      datasets: [{
        label: "Latency (ms)",
        data: initialLogs.map(x => Number(x.latency || 0).toFixed(1)),
        backgroundColor: "#38bdf8",
        borderRadius: 3
      }]
    },
    options: {
      scales: {
        x: { ticks: { color: "#9aa8bd", font: { family: "'Times New Roman', Times, serif" } }, grid: { color: "#1e2a40" } },
        y: { ticks: { color: "#9aa8bd", font: { family: "'Times New Roman', Times, serif" } }, grid: { color: "#1e2a40" } }
      },
      plugins: { legend: { labels: { color: "#cbd5e1", font: { family: "'Times New Roman', Times, serif" } } } }
    }
  });

  function applyLogFilters() {
    const qText = (document.getElementById("filterDomain").value || "").trim().toLowerCase();
    const dec = document.getElementById("filterDecision").value;
    document.querySelectorAll("#logsBody tr").forEach(tr => {
      const d = tr.dataset.domain || "";
      const c = tr.dataset.client || "";
      const rDec = tr.dataset.decision || "";
      const okText = !qText || d.includes(qText) || c.includes(qText);
      const okDec = dec === "all" || rDec === dec;
      tr.style.display = (okText && okDec) ? "" : "none";
    });
  }

  document.getElementById("filterDomain").addEventListener("input", applyLogFilters);
  document.getElementById("filterDecision").addEventListener("change", applyLogFilters);

  async function refreshTelemetry() {
    try {
      const res = await fetch("{{ url_for('api_telemetry') }}", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();

      document.getElementById("kpiTotal").textContent = data.total_queries;
      document.getElementById("kpiBlocked").textContent = data.blocked_count;
      document.getElementById("kpiFlagged").textContent = data.flagged_count;
      document.getElementById("kpiFeed").textContent = data.feed_count;
      document.getElementById("kpiAlerts").textContent = data.unacked_alerts;

      decisionChart.data.datasets[0].data = [data.blocked_count, data.flagged_count, data.allowed_count];
      decisionChart.update();

      const recentRev = [...data.logs].slice(0, 20).reverse();
      latencyChart.data.labels = recentRev.map(x => (x.queried_domain || "").slice(0, 18));
      latencyChart.data.datasets[0].data = recentRev.map(x => Number(x.latency_ms || 0).toFixed(1));
      latencyChart.update();

      document.getElementById("logsBody").innerHTML = data.logs.map(q => {
        const sc = Number(q.heuristic_score || 0);
        const lat = (q.latency_ms !== null && q.latency_ms !== undefined) ? `${Number(q.latency_ms).toFixed(1)} ms` : "-";
        return `<tr data-domain="${(q.queried_domain || "").toLowerCase()}" data-client="${(q.client_identifier || "").toLowerCase()}" data-decision="${q.decision}">
          <td class="muted">${q.timestamp}</td>
          <td>${q.client_identifier}</td>
          <td><strong>${q.queried_domain}</strong></td>
          <td>${q.query_type}</td>
          <td><span class="tag tag-${q.decision}">${q.decision}</span></td>
          <td>${q.reason || "-"}</td>
          <td>${sc.toFixed(2)}</td>
          <td>${lat}</td>
        </tr>`;
      }).join("");
      applyLogFilters();
    } catch (_) {}
  }

  let live = true;
  let pollId = setInterval(refreshTelemetry, 5000);
  document.getElementById("refreshBtn").addEventListener("click", refreshTelemetry);
  document.getElementById("toggleLive").addEventListener("click", (e) => {
    live = !live;
    if (live) {
      pollId = setInterval(refreshTelemetry, 5000);
      e.target.textContent = "Pause";
      document.getElementById("liveLabel").textContent = "Auto-updating every 5s";
      document.getElementById("liveDot").style.background = "#22c55e";
    } else {
      clearInterval(pollId);
      e.target.textContent = "Resume";
      document.getElementById("liveLabel").textContent = "Paused";
      document.getElementById("liveDot").style.background = "#9aa8bd";
    }
  });
</script>
</body>
</html>
"""

LOGIN_HTML = """
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Sign In — DNS Sinkhole</title>
  <style>
    * { box-sizing: border-box; font-family: "Times New Roman", Times, serif; }
    body {
      margin: 0; background: #0b101b; color: #eef2f7;
      display: grid; place-items: center; min-height: 100vh; font-size: 16px;
    }
    .card {
      width: 100%; max-width: 370px; background: #121a2a; border: 1px solid #24324d;
      border-radius: 10px; padding: 28px;
    }
    h2 { margin: 0 0 6px; font-size: 24px; }
    p { margin: 0 0 20px; color: #9aa8bd; font-size: 15px; }
    input {
      width: 100%; padding: 10px 12px; margin-bottom: 12px; border-radius: 7px;
      border: 1px solid #334669; background: #182236; color: #eef2f7; font-size: 15px;
    }
    button {
      width: 100%; padding: 10px; border-radius: 7px; border: 1px solid #2563eb;
      background: #1d4ed8; color: #fff; font-size: 16px; font-weight: 600; cursor: pointer;
    }
    button:hover { background: #1e40af; }
    .err {
      color: #fca5a5; background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35);
      padding: 8px 10px; border-radius: 7px; margin-bottom: 12px; font-size: 14px;
    }
  </style>
</head>
<body>
  <div class="card">
    <h2>Sign in</h2>
    <p>DNS Sinkhole &amp; Traffic Monitor</p>
    {% if error %}<div class="err">{{ error }}</div>{% endif %}
    <form method="post">
      <input type="text" name="username" placeholder="Username" required autofocus>
      <input type="password" name="password" placeholder="Password" required>
      <button type="submit">Continue</button>
    </form>
  </div>
</body>
</html>
"""


def _ensure_default_admin() -> None:
    username = os.getenv("ADMIN_USERNAME", "admin").strip()
    password = os.getenv("ADMIN_PASSWORD", "ChangeMe123!").strip()
    with get_db() as db:
        existing = db.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
        if not existing:
            db.add(
                AdminUser(
                    username=username,
                    password_hash=generate_password_hash(password),
                    role="admin",
                    is_active=True,
                )
            )


def _collect_telemetry(limit_logs: int = 60) -> dict:
    with get_db() as db:
        total_queries = db.execute(select(func.count(QueryLog.id))).scalar() or 0
        blocked_count = (
            db.execute(select(func.count(QueryLog.id)).where(QueryLog.decision == "blocked")).scalar() or 0
        )
        flagged_count = (
            db.execute(select(func.count(QueryLog.id)).where(QueryLog.decision == "flagged")).scalar() or 0
        )
        allowed_count = (
            db.execute(select(func.count(QueryLog.id)).where(QueryLog.decision == "allowed")).scalar() or 0
        )
        feed_count = (
            db.execute(select(func.count(ThreatFeedDomain.id)).where(ThreatFeedDomain.is_active.is_(True))).scalar()
            or 0
        )
        unacked_alerts = (
            db.execute(select(func.count(AlertEvent.id)).where(AlertEvent.acknowledged.is_(False))).scalar() or 0
        )
        alerts = db.execute(select(AlertEvent).order_by(AlertEvent.triggered_at.desc()).limit(20)).scalars().all()
        policies = db.execute(select(PolicyDomain).order_by(PolicyDomain.id.desc()).limit(30)).scalars().all()
        logs = db.execute(select(QueryLog).order_by(QueryLog.timestamp.desc()).limit(limit_logs)).scalars().all()

    serialized_logs = [
        {
            "id": q.id,
            "timestamp": q.timestamp.strftime("%Y-%m-%d %H:%M:%S") if q.timestamp else "",
            "client_identifier": q.client_identifier,
            "queried_domain": q.queried_domain,
            "query_type": q.query_type,
            "decision": q.decision,
            "reason": q.reason,
            "heuristic_score": q.heuristic_score,
            "latency_ms": q.latency_ms,
        }
        for q in logs
    ]

    return {
        "total_queries": total_queries,
        "blocked_count": blocked_count,
        "flagged_count": flagged_count,
        "allowed_count": allowed_count,
        "feed_count": feed_count,
        "unacked_alerts": unacked_alerts,
        "alerts": alerts,
        "policies": policies,
        "logs": logs,
        "serialized_logs": serialized_logs,
    }


def create_app() -> Flask:
    cfg = load_settings()
    init_db()
    _ensure_default_admin()

    app = Flask(__name__)
    app.secret_key = cfg.secret_key
    app.permanent_session_lifetime = timedelta(minutes=cfg.session_timeout_minutes)

    def login_required(view_fn):
        @wraps(view_fn)
        def wrapped(*args, **kwargs):
            if not session.get("admin_user"):
                return redirect(url_for("login"))
            return view_fn(*args, **kwargs)

        return wrapped

    @app.route("/health")
    def health() -> Response:
        return Response("ok", status=200, mimetype="text/plain")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = None
        if request.method == "POST":
            username = (request.form.get("username") or "").strip()
            password = request.form.get("password") or ""
            now = datetime.now(timezone.utc)
            with get_db() as db:
                user = db.execute(select(AdminUser).where(AdminUser.username == username)).scalar_one_or_none()
                if user and user.is_active and check_password_hash(user.password_hash, password):
                    user.failed_logins = 0
                    user.last_login_at = now
                    session.permanent = True
                    session["admin_user"] = user.username
                    return redirect(url_for("dashboard"))
                if user:
                    user.failed_logins = (user.failed_logins or 0) + 1
            error = "Invalid credentials"
        return render_template_string(LOGIN_HTML, error=error)

    @app.route("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/")
    @login_required
    def dashboard():
        check_and_emit_alerts()
        data = _collect_telemetry(limit_logs=60)
        return render_template_string(
            DASHBOARD_HTML,
            admin_user=session["admin_user"],
            total_queries=data["total_queries"],
            blocked_count=data["blocked_count"],
            flagged_count=data["flagged_count"],
            allowed_count=data["allowed_count"],
            feed_count=data["feed_count"],
            unacked_alerts=data["unacked_alerts"],
            alerts=data["alerts"],
            policies=data["policies"],
            logs=data["logs"],
        )

    @app.route("/api/telemetry")
    @login_required
    def api_telemetry():
        check_and_emit_alerts()
        data = _collect_telemetry(limit_logs=60)
        return jsonify(
            {
                "total_queries": data["total_queries"],
                "blocked_count": data["blocked_count"],
                "flagged_count": data["flagged_count"],
                "allowed_count": data["allowed_count"],
                "feed_count": data["feed_count"],
                "unacked_alerts": data["unacked_alerts"],
                "logs": data["serialized_logs"],
            }
        )

    @app.route("/policy/add", methods=["POST"])
    @login_required
    def add_policy():
        domain = (request.form.get("domain") or "").strip()
        list_type = (request.form.get("list_type") or "block").strip()
        reason = (request.form.get("reason") or "").strip() or None
        if domain:
            add_policy_domain(domain=domain, list_type=list_type, reason=reason)
        return redirect(url_for("dashboard"))

    @app.route("/policy/<int:policy_id>/toggle", methods=["POST"])
    @login_required
    def toggle_policy(policy_id: int):
        with get_db() as db:
            p = db.execute(select(PolicyDomain).where(PolicyDomain.id == policy_id)).scalar_one_or_none()
            if p:
                p.is_active = not bool(p.is_active)
        return redirect(url_for("dashboard"))

    @app.route("/policy/<int:policy_id>/delete", methods=["POST"])
    @login_required
    def delete_policy(policy_id: int):
        with get_db() as db:
            p = db.execute(select(PolicyDomain).where(PolicyDomain.id == policy_id)).scalar_one_or_none()
            if p:
                db.delete(p)
        return redirect(url_for("dashboard"))

    @app.route("/alerts/<int:alert_id>/ack", methods=["POST"])
    @login_required
    def ack_alert(alert_id: int):
        with get_db() as db:
            ev = db.execute(select(AlertEvent).where(AlertEvent.id == alert_id)).scalar_one_or_none()
            if ev:
                ev.acknowledged = True
        return redirect(url_for("dashboard"))

    @app.route("/feeds/sync-lines", methods=["POST"])
    @login_required
    def sync_lines():
        raw_lines = (request.form.get("lines") or "").splitlines()
        source = (request.form.get("source") or "manual").strip() or "manual"
        sync_feed_from_lines(raw_lines, feed_source=source)
        return redirect(url_for("dashboard"))

    @app.route("/feeds/sync-url", methods=["POST"])
    @login_required
    def sync_url_route():
        url = (request.form.get("url") or "").strip()
        source = (request.form.get("source") or "live_feed").strip() or "live_feed"
        if url:
            try:
                fetch_and_sync_url(url=url, feed_source=source)
            except Exception:
                pass
        return redirect(url_for("dashboard"))

    return app