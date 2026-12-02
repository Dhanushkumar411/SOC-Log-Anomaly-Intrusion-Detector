const state = {
  scenarios: {},
  rules: [],
  disabledRules: new Set(),
  report: null,
  activeTab: "incidents",
};

const els = {
  scenarioButtons: document.getElementById("scenarioButtons"),
  logTextarea: document.getElementById("logTextarea"),
  fileInput: document.getElementById("fileInput"),
  fileNameLabel: document.getElementById("fileNameLabel"),
  clearLogsBtn: document.getElementById("clearLogsBtn"),
  formatSelect: document.getElementById("formatSelect"),
  zscoreInput: document.getElementById("zscoreInput"),
  entropyInput: document.getElementById("entropyInput"),
  bucketInput: document.getElementById("bucketInput"),
  allowlistInput: document.getElementById("allowlistInput"),
  analyzeBtn: document.getElementById("analyzeBtn"),
  exportJsonBtn: document.getElementById("exportJsonBtn"),
  exportCsvBtn: document.getElementById("exportCsvBtn"),
  ruleCountBadge: document.getElementById("ruleCountBadge"),
  kpiEvents: document.getElementById("kpiEvents"),
  kpiParseRate: document.getElementById("kpiParseRate"),
  kpiIncidents: document.getElementById("kpiIncidents"),
  kpiAlerts: document.getElementById("kpiAlerts"),
  kpiAnomalies: document.getElementById("kpiAnomalies"),
  kpiPeakRisk: document.getElementById("kpiPeakRisk"),
  timelineChart: document.getElementById("timelineChart"),
  tacticsAndLeaderboard: document.getElementById("tacticsAndLeaderboard"),
  searchFilter: document.getElementById("searchFilter"),
  severityFilter: document.getElementById("severityFilter"),
  tabContent: document.getElementById("tabContent"),
  cntIncidents: document.getElementById("cntIncidents"),
  cntAlerts: document.getElementById("cntAlerts"),
  cntAnomalies: document.getElementById("cntAnomalies"),
  cntRules: document.getElementById("cntRules"),
  cntEvents: document.getElementById("cntEvents"),
};

function esc(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

async function init() {
  try {
    const [scenRes, rulesRes] = await Promise.all([
      fetch("/api/scenarios"),
      fetch("/api/rules"),
    ]);
    const scenData = await scenRes.json();
    const rulesData = await rulesRes.json();
    state.scenarios = scenData.scenarios || {};
    state.rules = rulesData.rules || [];
    els.ruleCountBadge.textContent = `${state.rules.length} MITRE Rules Loaded`;
    els.cntRules.textContent = String(state.rules.length);

    renderScenarioButtons();
    // Auto-load and run the default Mixed Enterprise SOC Incident scenario
    const firstKey = Object.keys(state.scenarios)[0];
    if (firstKey) {
      selectScenario(firstKey);
      await runAnalysis();
    }
  } catch (err) {
    els.ruleCountBadge.textContent = "API Error";
    els.tabContent.innerHTML = `<p class="empty-state">Failed to initialize: ${esc(err.message)}</p>`;
  }
}

function renderScenarioButtons() {
  els.scenarioButtons.innerHTML = "";
  Object.entries(state.scenarios).forEach(([key, sc]) => {
    const btn = document.createElement("button");
    btn.className = "scenario-btn";
    btn.dataset.key = key;
    btn.textContent = sc.name.split("(")[0].trim();
    btn.title = sc.description;
    btn.addEventListener("click", () => {
      selectScenario(key);
      runAnalysis();
    });
    els.scenarioButtons.appendChild(btn);
  });
}

function selectScenario(key) {
  const sc = state.scenarios[key];
  if (!sc) return;
  els.logTextarea.value = sc.logs;
  els.formatSelect.value = sc.format || "auto";
  els.fileNameLabel.textContent = `Loaded scenario: ${sc.name}`;
  document.querySelectorAll(".scenario-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.key === key);
  });
}

async function runAnalysis() {
  const logs = els.logTextarea.value.trim();
  if (!logs) {
    alert("Please paste logs, upload a file, or select a scenario first.");
    return;
  }

  els.analyzeBtn.disabled = true;
  els.analyzeBtn.textContent = "Analyzing…";

  try {
    const allowlist = els.allowlistInput.value
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    const res = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        logs,
        log_format: els.formatSelect.value,
        zscore_threshold: Number(els.zscoreInput.value || 2.5),
        entropy_threshold: Number(els.entropyInput.value || 4.2),
        bucket_minutes: Number(els.bucketInput.value || 1),
        allowlist_ips: allowlist,
        disabled_rules: Array.from(state.disabledRules),
      }),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || "Analysis failed");
    }
    state.report = data;
    els.exportJsonBtn.disabled = false;
    els.exportCsvBtn.disabled = false;
    renderReport();
  } catch (err) {
    alert(`Detection error: ${err.message}`);
  } finally {
    els.analyzeBtn.disabled = false;
    els.analyzeBtn.textContent = "Run Detection";
  }
}

function renderReport() {
  const r = state.report;
  if (!r) return;
  const s = r.summary;

  els.kpiEvents.textContent = s.analyzed_events;
  els.kpiParseRate.textContent = `${s.parse_success_rate}% parsed · ${s.suppressed_events} allowlisted`;
  els.kpiIncidents.textContent = s.incident_count;
  els.kpiAlerts.textContent = s.alert_count;
  els.kpiAnomalies.textContent = s.anomaly_count;
  els.kpiPeakRisk.textContent = `${s.peak_risk_score}/100`;

  els.cntIncidents.textContent = r.incidents.length;
  els.cntAlerts.textContent = r.alerts.length;
  els.cntAnomalies.textContent = r.anomalies.length;
  els.cntRules.textContent = r.rules.length;
  els.cntEvents.textContent = r.events.length;

  renderTimelineChart(r.timeline || []);
  renderTacticsAndLeaderboard(s.tactic_breakdown || {}, r.entity_leaderboard || [], r.iocs || {});
  renderActiveTab();
}

function renderTimelineChart(timeline) {
  if (!timeline.length) {
    els.timelineChart.innerHTML = `<p class="empty-state">No timestamped events found for timeline.</p>`;
    return;
  }

  const w = 640;
  const h = 200;
  const padL = 36;
  const padB = 34;
  const padT = 16;
  const padR = 12;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;
  const maxCount = Math.max(...timeline.map((t) => t.count), 1);
  const barGap = 4;
  const barW = Math.max(8, Math.min(44, plotW / timeline.length - barGap));

  const bars = timeline
    .map((pt, idx) => {
      const barH = Math.max(4, (pt.count / maxCount) * plotH);
      const x = padL + idx * (barW + barGap);
      const y = padT + plotH - barH;
      const color = pt.is_anomaly ? "#ef4444" : "#38bdf8";
      const label = pt.bucket.slice(11, 16);
      return `
        <g>
          <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${barH.toFixed(1)}" rx="3" fill="${color}">
            <title>${esc(pt.bucket)}: ${pt.count} events (Z=${pt.zscore})</title>
          </rect>
          <text x="${(x + barW / 2).toFixed(1)}" y="${(y - 4).toFixed(1)}" text-anchor="middle" fill="#cbd5e1" font-size="10">${pt.count}</text>
          ${
            timeline.length <= 14 || idx % 2 === 0
              ? `<text x="${(x + barW / 2).toFixed(1)}" y="${h - 10}" text-anchor="middle" fill="#94a3b8" font-size="9">${esc(label)}</text>`
              : ""
          }
        </g>
      `;
    })
    .join("");

  els.timelineChart.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" width="100%" height="210" role="img" aria-label="Event Timeline">
      <line x1="${padL}" y1="${padT + plotH}" x2="${w - padR}" y2="${padT + plotH}" stroke="#263248" />
      <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + plotH}" stroke="#263248" />
      <text x="6" y="${padT + 8}" fill="#94a3b8" font-size="10">${maxCount}</text>
      <text x="14" y="${padT + plotH}" fill="#94a3b8" font-size="10">0</text>
      ${bars}
    </svg>
  `;
}

function renderTacticsAndLeaderboard(tactics, leaderboard, iocs) {
  const tacticEntries = Object.entries(tactics).sort((a, b) => b[1] - a[1]);
  const maxTac = Math.max(...tacticEntries.map((x) => x[1]), 1);

  const tacticHtml = tacticEntries.length
    ? tacticEntries
        .map(
          ([name, count]) => `
        <div class="bar-row">
          <div class="bar-meta"><span>${esc(name)}</span><span>${count}</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${(count / maxTac) * 100}%"></div></div>
        </div>`
        )
        .join("")
    : `<p class="muted">No MITRE tactics triggered.</p>`;

  const leaderHtml = leaderboard.length
    ? leaderboard
        .slice(0, 5)
        .map(
          (row) => `
        <div class="bar-row">
          <div class="bar-meta">
            <span class="mono">${esc(row.entity)}</span>
            <span class="pill pill-${esc(row.severity)}">${row.risk_score}/100</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${row.risk_score}%"></div></div>
        </div>`
        )
        .join("")
    : `<p class="muted">No risky entities detected.</p>`;

  const ipChips = (iocs.ips || []).slice(0, 8).map((ip) => `<span class="ioc-chip">${esc(ip)}</span>`).join("");

  els.tacticsAndLeaderboard.innerHTML = `
    <div>
      <p class="mini-title">MITRE ATT&amp;CK Tactics</p>
      ${tacticHtml}
      ${ipChips ? `<p class="mini-title" style="margin-top:12px;">Extracted IOC IPs</p><div>${ipChips}</div>` : ""}
    </div>
    <div>
      <p class="mini-title">Top Risk Entities</p>
      ${leaderHtml}
    </div>
  `;
}

function matchesFilter(text, sev) {
  const q = els.searchFilter.value.trim().toLowerCase();
  const sevFilter = els.severityFilter.value;
  if (sevFilter !== "ALL" && sev && sev !== sevFilter) return false;
  if (q && !text.toLowerCase().includes(q)) return false;
  return true;
}

function renderActiveTab() {
  if (!state.report) return;
  const r = state.report;
  const tab = state.activeTab;

  if (tab === "incidents") {
    const items = r.incidents.filter((i) =>
      matchesFilter(`${i.incident_id} ${i.entity} ${i.narrative} ${i.mitre_ids.join(" ")} ${i.tactics.join(" ")}`, i.severity)
    );
    els.tabContent.innerHTML = items.length
      ? items
          .map(
            (i) => `
        <div class="finding-card sev-${esc(i.severity)}">
          <div class="finding-head">
            <div class="finding-title">${esc(i.incident_id)} · Entity: <span class="mono">${esc(i.entity)}</span></div>
            <div class="badges">
              <span class="pill pill-${esc(i.severity)}">${esc(i.severity)} · Risk ${i.risk_score}/100</span>
              ${i.mitre_ids.map((m) => `<span class="pill pill-info">${esc(m)}</span>`).join("")}
            </div>
          </div>
          <div class="finding-meta">
            Alerts: ${i.alert_count} · Anomalies: ${i.anomaly_count} · Tactics: ${esc(i.tactics.join(", ") || "Behavioral")} · Window: ${esc(i.first_seen || "N/A")} → ${esc(i.last_seen || "N/A")}
          </div>
          <div>${esc(i.narrative)}</div>
        </div>`
          )
          .join("")
      : `<p class="empty-state">No incidents match current filters.</p>`;
  } else if (tab === "alerts") {
    const items = r.alerts.filter((a) =>
      matchesFilter(`${a.rule_id} ${a.title} ${a.entity} ${a.mitre_id} ${a.tactic} ${a.summary} ${a.evidence.join(" ")}`, a.severity)
    );
    els.tabContent.innerHTML = items.length
      ? items
          .map(
            (a) => `
        <div class="finding-card sev-${esc(a.severity)}">
          <div class="finding-head">
            <div class="finding-title">[${esc(a.rule_id)}] ${esc(a.title)}</div>
            <div class="badges">
              <span class="pill pill-${esc(a.severity)}">${esc(a.severity)}</span>
              <span class="pill pill-info">${esc(a.tactic)} · ${esc(a.mitre_id)}</span>
            </div>
          </div>
          <div class="finding-meta">
            Entity: <strong>${esc(a.entity)}</strong> · Hits: ${a.count} · Source: ${esc(a.source_type)} · Lines: ${esc(a.sample_lines.join(", "))}
          </div>
          <div>${esc(a.summary)}</div>
          <div class="remediation"><strong>SOC Remediation:</strong> ${esc(a.remediation)}</div>
          <div class="evidence-box">${esc(a.evidence.join("\n"))}</div>
        </div>`
          )
          .join("")
      : `<p class="empty-state">No rule alerts match current filters.</p>`;
  } else if (tab === "anomalies") {
    const items = r.anomalies.filter((an) =>
      matchesFilter(`${an.anomaly_id} ${an.detector} ${an.title} ${an.entity} ${an.description} ${an.evidence.join(" ")}`, an.severity)
    );
    els.tabContent.innerHTML = items.length
      ? items
          .map(
            (an) => `
        <div class="finding-card sev-${esc(an.severity)}">
          <div class="finding-head">
            <div class="finding-title">[${esc(an.detector)}] ${esc(an.title)}</div>
            <div class="badges">
              <span class="pill pill-${esc(an.severity)}">${esc(an.severity)}</span>
              <span class="pill pill-info">${esc(an.metric_label)}: ${esc(an.metric_value)}</span>
            </div>
          </div>
          <div class="finding-meta">
            Entity: <strong>${esc(an.entity)}</strong> · Baseline: ${esc(an.baseline_value)} · Timestamp: ${esc(an.timestamp || "N/A")}
          </div>
          <div>${esc(an.description)}</div>
          <div class="evidence-box">${esc(an.evidence.join("\n"))}</div>
        </div>`
          )
          .join("")
      : `<p class="empty-state">No statistical anomalies match current filters.</p>`;
  } else if (tab === "rules") {
    const items = r.rules.filter((rule) =>
      matchesFilter(`${rule.id} ${rule.title} ${rule.tactic} ${rule.mitre_id} ${rule.description}`, rule.severity)
    );
    els.tabContent.innerHTML = `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Enabled</th>
              <th>Rule ID</th>
              <th>Title</th>
              <th>Severity</th>
              <th>MITRE</th>
              <th>Source</th>
              <th>Description</th>
            </tr>
          </thead>
          <tbody>
            ${items
              .map((rule) => {
                const enabled = !state.disabledRules.has(rule.id);
                return `
                <tr>
                  <td><input type="checkbox" class="rule-toggle" data-rule="${esc(rule.id)}" ${enabled ? "checked" : ""} /></td>
                  <td class="mono">${esc(rule.id)}</td>
                  <td><strong>${esc(rule.title)}</strong></td>
                  <td><span class="pill pill-${esc(rule.severity)}">${esc(rule.severity)}</span></td>
                  <td class="mono">${esc(rule.tactic)} (${esc(rule.mitre_id)})</td>
                  <td>${esc(rule.logsource)}</td>
                  <td>${esc(rule.description)}</td>
                </tr>`;
              })
              .join("")}
          </tbody>
        </table>
      </div>`;

    document.querySelectorAll(".rule-toggle").forEach((cb) => {
      cb.addEventListener("change", (e) => {
        const rid = e.target.dataset.rule;
        if (e.target.checked) state.disabledRules.delete(rid);
        else state.disabledRules.add(rid);
        runAnalysis();
      });
    });
  } else if (tab === "events") {
    const items = r.events.filter((ev) =>
      matchesFilter(`${ev.source_type} ${ev.src_ip} ${ev.dst_ip} ${ev.user} ${ev.action} ${ev.path} ${ev.message}`, null)
    );
    els.tabContent.innerHTML = items.length
      ? `
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Timestamp</th>
              <th>Source</th>
              <th>Src IP</th>
              <th>User</th>
              <th>Action</th>
              <th>Status / Port</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            ${items
              .map(
                (ev) => `
              <tr>
                <td>${ev.line_number}</td>
                <td class="mono">${esc(ev.timestamp || "-")}</td>
                <td>${esc(ev.source_type)}</td>
                <td class="mono">${esc(ev.src_ip || "-")}</td>
                <td>${esc(ev.user || "-")}</td>
                <td class="mono">${esc(ev.action || "-")}</td>
                <td>${esc(ev.status_code ?? ev.dst_port ?? "-")}</td>
                <td class="mono">${esc(ev.path || ev.message)}</td>
              </tr>`
              )
              .join("")}
          </tbody>
        </table>
      </div>`
      : `<p class="empty-state">No parsed events match current filter.</p>`;
  }
}

function downloadBlob(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// Event bindings
els.analyzeBtn.addEventListener("click", runAnalysis);
els.clearLogsBtn.addEventListener("click", () => {
  els.logTextarea.value = "";
  els.fileNameLabel.textContent = "Cleared log buffer";
});

els.fileInput.addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  const text = await file.text();
  els.logTextarea.value = text;
  els.fileNameLabel.textContent = `Loaded file: ${file.name} (${text.length.toLocaleString()} chars)`;
  els.formatSelect.value = "auto";
  runAnalysis();
});

document.querySelectorAll(".tab-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    state.activeTab = btn.dataset.tab;
    document.querySelectorAll(".tab-btn").forEach((b) => b.classList.toggle("active", b === btn));
    renderActiveTab();
  });
});

els.searchFilter.addEventListener("input", renderActiveTab);
els.severityFilter.addEventListener("change", renderActiveTab);

els.exportJsonBtn.addEventListener("click", () => {
  if (!state.report) return;
  downloadBlob("sentinellog-report.json", JSON.stringify(state.report, null, 2), "application/json");
});

els.exportCsvBtn.addEventListener("click", () => {
  if (!state.report) return;
  const header = ["alert_id", "rule_id", "severity", "tactic", "mitre_id", "entity", "count", "summary"];
  const rows = state.report.alerts.map((a) =>
    header.map((k) => `"${String(a[k] ?? "").replaceAll('"', '""')}"`).join(",")
  );
  downloadBlob("sentinellog-alerts.csv", [header.join(","), ...rows].join("\n"), "text/csv");
});

init();
