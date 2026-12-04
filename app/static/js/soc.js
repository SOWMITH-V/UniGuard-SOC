(() => {
  const VIEW_TITLES = {
    overview: "Overview Dashboard",
    traffic: "Traffic Analysis",
    flows: "Flow Explorer",
    threats: "Threat Intelligence",
    alerts: "Security Alerts",
    ml: "AI/ML Analytics",
    blockchain: "Blockchain Audit",
    reports: "Reports",
    settings: "System Settings",
  };

  const state = {
    activeView: "overview",
    flowPage: 1,
    flowPerPage: 20,
    flowTotal: 0,
    charts: {},
    currentAlertId: null,
    flowsCache: [],
    alertsCache: [],
  };

  const $ = (id) => document.getElementById(id);

  function showToast(message, type = "info") {
    const box = $("toastBox");
    box.textContent = message;
    box.className = `toast show ${type}`;
    clearTimeout(box._timer);
    box._timer = setTimeout(() => {
      box.className = "toast";
    }, 3600);
  }

  function escapeHtml(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function severityBadge(sev) {
    const s = String(sev || "Medium").toLowerCase();
    const cls = ["critical", "high", "medium", "low"].includes(s)
      ? `badge-${s}`
      : "badge-neutral";
    return `<span class="badge ${cls}">${escapeHtml(sev || "Medium")}</span>`;
  }

  function statusBadge(status) {
    const s = String(status || "").toLowerCase();
    if (["completed", "verified", "registered", "resolved"].includes(s)) {
      return `<span class="badge badge-ok">${escapeHtml(status)}</span>`;
    }
    if (["failed", "mismatch", "error", "open"].includes(s)) {
      return `<span class="badge badge-critical">${escapeHtml(status)}</span>`;
    }
    if (["processing", "investigating", "local_simulated"].includes(s)) {
      return `<span class="badge badge-medium">${escapeHtml(status)}</span>`;
    }
    return `<span class="badge badge-neutral">${escapeHtml(status)}</span>`;
  }

  function protoName(proto) {
    const map = { 6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6" };
    return map[proto] || `Proto ${proto}`;
  }

  async function apiFetch(url, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = new Headers(options.headers || {});
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
      const meta = document.querySelector('meta[name="csrf-token"]');
      if (meta && meta.content) {
        headers.set("X-CSRF-Token", meta.content);
      }
    }
    const resp = await fetch(url, { ...options, headers });
    if (resp.status === 401) {
      window.location.href = "/login";
      throw new Error("Session expired. Redirecting to login.");
    }
    const contentType = resp.headers.get("content-type") || "";
    const data = contentType.includes("application/json")
      ? await resp.json()
      : null;
    if (!resp.ok) {
      throw new Error((data && data.error) || `Request failed (${resp.status})`);
    }
    return data;
  }

  function switchView(viewName) {
    if (!VIEW_TITLES[viewName]) return;
    state.activeView = viewName;
    $("pageTitle").textContent = VIEW_TITLES[viewName];

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `view-${viewName}`);
    });

    refreshViewData(viewName);
  }

  async function refreshHealth() {
    try {
      const h = await apiFetch("/api/health");
      $("healthDot").className = h.status === "healthy" ? "dot" : "dot warn";
      $("healthText").textContent = h.model_ready
        ? "System Operational"
        : "Model Not Trained";
      $("bcModeBadge").textContent = `Mode: ${h.blockchain_mode}`;
      $("settingsHealthDetails").innerHTML = `
        <div class="detail-grid">
          <div class="detail-item"><div class="detail-label">Platform Status</div><div class="detail-val">${escapeHtml(h.status)}</div></div>
          <div class="detail-item"><div class="detail-label">Database</div><div class="detail-val">${escapeHtml(h.database)}</div></div>
          <div class="detail-item"><div class="detail-label">ML Model Ready</div><div class="detail-val">${h.model_ready ? "Yes" : "No (Click Train Baseline in AI/ML)"}</div></div>
          <div class="detail-item"><div class="detail-label">Blockchain Mode</div><div class="detail-val">${escapeHtml(h.blockchain_mode)}</div></div>
          <div class="detail-item" style="grid-column:1/-1;"><div class="detail-label">Blockchain RPC Note</div><div class="detail-val">${escapeHtml(h.blockchain_note || "Connected")}</div></div>
        </div>
      `;
    } catch (err) {
      $("healthDot").className = "dot err";
      $("healthText").textContent = "Backend Error";
    }
  }

  function renderChart(canvasId, type, labels, datasets, extraOptions = {}) {
    if (typeof Chart === "undefined") return;
    const canvas = $(canvasId);
    if (!canvas) return;
    if (state.charts[canvasId]) {
      state.charts[canvasId].destroy();
    }
    state.charts[canvasId] = new Chart(canvas.getContext("2d"), {
      type,
      data: { labels, datasets },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
          legend: { labels: { color: "#94a3b8", font: { size: 11 } } },
        },
        scales:
          type === "doughnut"
            ? {}
            : {
                x: { ticks: { color: "#94a3b8" }, grid: { color: "#1f2a3d" } },
                y: { ticks: { color: "#94a3b8" }, grid: { color: "#1f2a3d" }, beginAtZero: true },
              },
        ...extraOptions,
      },
    });
  }

  async function loadDashboard() {
    const data = await apiFetch("/api/dashboard");
    const k = data.kpis;
    $("kpiTotalFlows").textContent = k.total_flows;
    $("kpiSuspiciousFlows").textContent = k.suspicious_flows;
    $("kpiTotalThreats").textContent = k.total_threats;
    $("kpiCriticalAlerts").textContent = k.critical_alerts;
    $("kpiActiveJobs").textContent = k.active_jobs;
    $("openAlertCount").textContent = data.recent_incidents.filter(
      (a) => a.status === "open" || a.status === "investigating"
    ).length;

    // Timeline chart
    const tl = data.traffic_timeline || [];
    renderChart(
      "timelineChart",
      "bar",
      tl.length ? tl.map((j) => j.label) : ["No Captures"],
      [
        {
          label: "Total Flows",
          data: tl.length ? tl.map((j) => j.total_flows) : [0],
          backgroundColor: "rgba(59, 130, 246, 0.55)",
        },
        {
          label: "Suspicious Flows",
          data: tl.length ? tl.map((j) => j.suspicious_flows) : [0],
          backgroundColor: "rgba(220, 38, 38, 0.65)",
        },
      ]
    );

    // Severity chart
    const sevOrder = ["Critical", "High", "Medium", "Low"];
    const sevDist = data.severity_distribution || {};
    renderChart(
      "severityChart",
      "bar",
      sevOrder,
      [
        {
          label: "Alerts",
          data: sevOrder.map((s) => sevDist[s] || 0),
          backgroundColor: ["#dc2626", "#ea580c", "#d97706", "#0284c7"],
        },
      ]
    );

    // Protocol doughnut
    const protoEntries = Object.entries(data.protocol_distribution || {});
    renderChart(
      "protocolChart",
      "doughnut",
      protoEntries.length ? protoEntries.map((e) => e[0]) : ["None"],
      [
        {
          data: protoEntries.length ? protoEntries.map((e) => e[1]) : [1],
          backgroundColor: ["#3b82f6", "#10b981", "#d97706", "#64748b"],
          borderColor: "#111827",
        },
      ]
    );

    // Model summary box
    if (data.model_summary) {
      const m = data.model_summary;
      const metrics = m.metrics || {};
      $("overviewModelBox").className = "";
      $("overviewModelBox").innerHTML = `
        <div class="detail-grid">
          <div class="detail-item"><div class="detail-label">Active Model</div><div class="detail-val">${escapeHtml(m.best_model_name)}</div></div>
          <div class="detail-item"><div class="detail-label">Version</div><div class="detail-val mono">${escapeHtml(m.model_version)}</div></div>
          <div class="detail-item"><div class="detail-label">Accuracy</div><div class="detail-val">${metrics.accuracy ?? "N/A"}</div></div>
          <div class="detail-item"><div class="detail-label">Weighted F1</div><div class="detail-val">${metrics.f1_weighted ?? "N/A"}</div></div>
        </div>
      `;
    } else {
      $("overviewModelBox").className = "empty-state";
      $("overviewModelBox").textContent = "No trained model yet. Run analysis or train baseline in AI/ML Analytics.";
    }

    // Blockchain status box
    const bc = data.blockchain_status;
    $("overviewBlockchainBox").className = "";
    $("overviewBlockchainBox").innerHTML = `
      <div class="detail-grid">
        <div class="detail-item"><div class="detail-label">Registered Events</div><div class="detail-val">${bc.total_records}</div></div>
        <div class="detail-item"><div class="detail-label">Verified</div><div class="detail-val" style="color:var(--status-ok);">${bc.verified_records}</div></div>
        <div class="detail-item"><div class="detail-label">Tamper Mismatches</div><div class="detail-val" style="color:${bc.mismatch_records > 0 ? "#f87171" : "inherit"};">${bc.mismatch_records}</div></div>
      </div>
    `;

    // Recent incidents
    const incBody = $("overviewIncidentsBody");
    if (!data.recent_incidents.length) {
      incBody.innerHTML = '<tr><td colspan="6" class="empty-state">No incidents recorded yet.</td></tr>';
    } else {
      incBody.innerHTML = data.recent_incidents
        .map(
          (a) => `
          <tr>
            <td class="mono">${escapeHtml(a.alert_uid)}</td>
            <td>${severityBadge(a.severity)}</td>
            <td>${escapeHtml(a.threat_category)}</td>
            <td class="mono">${escapeHtml(a.src_ip || "")} → ${escapeHtml(a.dst_ip || "")}${a.dst_port ? ":" + a.dst_port : ""}</td>
            <td>${a.occurrence_count}</td>
            <td>${statusBadge(a.status)}</td>
          </tr>`
        )
        .join("");
    }

    // Activity logs for Settings
    const logBody = $("activityLogBody");
    if (!data.activity_logs.length) {
      logBody.innerHTML = '<tr><td colspan="4" class="empty-state">No activity logs yet.</td></tr>';
    } else {
      logBody.innerHTML = data.activity_logs
        .map(
          (l) => `
          <tr>
            <td>${statusBadge(l.level)}</td>
            <td class="mono">${escapeHtml(l.module)}</td>
            <td>${escapeHtml(l.action)}</td>
            <td style="white-space:normal;">${escapeHtml(l.details)}</td>
          </tr>`
        )
        .join("");
    }
  }

  async function loadJobs() {
    const data = await apiFetch("/api/jobs");
    const jobs = data.jobs || [];
    const tbody = $("jobsTableBody");
    const select = $("reportJobSelect");

    select.innerHTML = '<option value="">Select an analysis job...</option>' +
      jobs.map((j) => `<option value="${j.id}">${escapeHtml(j.job_uid)} — ${escapeHtml(j.filename)} (${j.status})</option>`).join("");

    if (!jobs.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No analysis jobs yet.</td></tr>';
      return;
    }

    tbody.innerHTML = jobs
      .map(
        (j) => `
        <tr>
          <td class="mono">${escapeHtml(j.job_uid)}</td>
          <td>${escapeHtml(j.filename)}</td>
          <td>${statusBadge(j.status)}</td>
          <td>${j.processed_packets} / ${j.total_packets}</td>
          <td>${j.skipped_non_ip} / ${j.skipped_fragments}</td>
          <td>${j.suspicious_flows} / ${j.total_flows}</td>
          <td class="mono">${escapeHtml((j.created_at || "").slice(0, 19).replace("T", " "))}</td>
          <td><button class="btn btn-sm" onclick="window.__socInspectJob(${j.id})">Flows</button></td>
        </tr>`
      )
      .join("");
  }

  window.__socInspectJob = (jobId) => {
    state.flowPage = 1;
    switchView("flows");
    loadFlows(jobId);
  };

  async function loadFlows(jobIdOverride = null) {
    const q = $("flowSearchInput").value.trim();
    const proto = $("flowProtoFilter").value;
    const susp = $("flowSuspFilter").value;
    const [sortBy, sortDir] = $("flowSortSelect").value.split(":");

    const params = new URLSearchParams({
      page: String(state.flowPage),
      per_page: String(state.flowPerPage),
      sort_by: sortBy,
      sort_dir: sortDir,
    });
    if (q) params.set("q", q);
    if (proto) params.set("protocol", proto);
    if (susp) params.set("suspicious", susp);
    if (jobIdOverride) params.set("job_id", String(jobIdOverride));

    const data = await apiFetch(`/api/flows?${params.toString()}`);
    state.flowsCache = data.flows || [];
    state.flowTotal = data.total || 0;

    const totalPages = Math.max(1, Math.ceil(state.flowTotal / state.flowPerPage));
    $("flowPageInfo").textContent = `Page ${state.flowPage} of ${totalPages} (${state.flowTotal} flows)`;
    $("flowPrevBtn").disabled = state.flowPage <= 1;
    $("flowNextBtn").disabled = state.flowPage >= totalPages;

    const tbody = $("flowsTableBody");
    if (!state.flowsCache.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="empty-state">No unidirectional flows match the current filter.</td></tr>';
      return;
    }

    tbody.innerHTML = state.flowsCache
      .map(
        (f, idx) => `
        <tr>
          <td class="mono">${escapeHtml(f.flow_id)}</td>
          <td class="mono">${escapeHtml(f.src_ip)}${f.src_port ? ":" + f.src_port : ""} → ${escapeHtml(f.dst_ip)}${f.dst_port ? ":" + f.dst_port : ""}</td>
          <td>${escapeHtml(protoName(f.protocol))}</td>
          <td>${f.packet_count}</td>
          <td>${f.total_bytes}</td>
          <td>${Number(f.duration || 0).toFixed(3)}</td>
          <td>${f.packet_rate !== null ? Number(f.packet_rate).toFixed(1) : "N/A"}</td>
          <td>${f.is_suspicious ? severityBadge(f.prediction_label) : statusBadge(f.prediction_label)}</td>
          <td><button class="btn btn-sm" onclick="window.__socOpenFlow(${idx})">Inspect</button></td>
        </tr>`
      )
      .join("");
  }

  window.__socOpenFlow = (idx) => {
    const f = state.flowsCache[idx];
    if (!f) return;
    $("flowModalContent").innerHTML = `
      <div class="detail-grid">
        <div class="detail-item"><div class="detail-label">Flow ID</div><div class="detail-val mono">${escapeHtml(f.flow_id)}</div></div>
        <div class="detail-item"><div class="detail-label">IP Version / Proto</div><div class="detail-val">IPv${f.ip_version} · ${escapeHtml(protoName(f.protocol))}</div></div>
        <div class="detail-item"><div class="detail-label">Source</div><div class="detail-val mono">${escapeHtml(f.src_ip)}${f.src_port ? ":" + f.src_port : ""}</div></div>
        <div class="detail-item"><div class="detail-label">Destination</div><div class="detail-val mono">${escapeHtml(f.dst_ip)}${f.dst_port ? ":" + f.dst_port : ""}</div></div>
        <div class="detail-item"><div class="detail-label">Packets / Bytes</div><div class="detail-val">${f.packet_count} pkts / ${f.total_bytes} bytes</div></div>
        <div class="detail-item"><div class="detail-label">Duration / Pkt Rate</div><div class="detail-val">${Number(f.duration || 0).toFixed(4)}s · ${f.packet_rate !== null ? Number(f.packet_rate).toFixed(2) + " pps" : "N/A"}</div></div>
        <div class="detail-item"><div class="detail-label">TCP Flags (SYN/ACK/RST)</div><div class="detail-val">${f.tcp_syn_count} / ${f.tcp_ack_count} / ${f.tcp_rst_count}</div></div>
        <div class="detail-item"><div class="detail-label">ML Prediction &amp; Confidence</div><div class="detail-val">${escapeHtml(f.prediction_label)} (${f.confidence !== null ? (f.confidence * 100).toFixed(1) + "%" : "N/A"})</div></div>
      </div>
      <div class="detail-item">
        <div class="detail-label">Observable Evidence &amp; Model Explanations</div>
        <ul style="margin:6px 0 0;padding-left:18px;">
          ${(f.explanations || []).map((e) => `<li>${escapeHtml(e)}</li>`).join("")}
        </ul>
      </div>
      ${
        f.metadata && (f.metadata.dns_query_count || (f.metadata.tls_versions && f.metadata.tls_versions.length))
          ? `<div class="detail-item" style="margin-top:8px;">
              <div class="detail-label">Observable Protocol Metadata (No Payload Decryption)</div>
              <div class="detail-val mono">
                ${f.metadata.dns_query_count ? `DNS Queries: ${f.metadata.dns_query_count} | Max Entropy: ${f.metadata.dns_max_entropy} | Sample: ${escapeHtml((f.metadata.dns_queries || []).slice(0, 3).join(", "))}<br/>` : ""}
                ${f.metadata.tls_versions && f.metadata.tls_versions.length ? `TLS: ${escapeHtml(f.metadata.tls_versions.join(", "))} | SNI: ${escapeHtml((f.metadata.tls_sni || []).join(", ") || "absent")} | JA3: ${escapeHtml((f.metadata.tls_ja3_hashes || []).join(", "))}` : ""}
              </div>
            </div>`
          : ""
      }
    `;
    $("flowModal").classList.add("open");
  };

  async function loadAlerts() {
    const q = $("alertSearchInput").value.trim();
    const sev = $("alertSeverityFilter").value;
    const status = $("alertStatusFilter").value;
    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (sev) params.set("severity", sev);
    if (status) params.set("status", status);

    const data = await apiFetch(`/api/alerts?${params.toString()}`);
    state.alertsCache = data.alerts || [];

    // Populate Alerts table
    const tbody = $("alertsTableBody");
    if (!state.alertsCache.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No security alerts match the current filters.</td></tr>';
    } else {
      tbody.innerHTML = state.alertsCache
        .map(
          (a, idx) => `
          <tr>
            <td class="mono">${escapeHtml(a.alert_uid)}</td>
            <td>${severityBadge(a.severity)}</td>
            <td>${escapeHtml(a.threat_category)}</td>
            <td style="white-space:normal;max-width:260px;">${escapeHtml(a.title)}</td>
            <td>${a.occurrence_count}</td>
            <td>${statusBadge(a.status)}</td>
            <td class="mono">${escapeHtml((a.last_seen_at || "").slice(0, 19).replace("T", " "))}</td>
            <td><button class="btn btn-sm" onclick="window.__socOpenAlert(${idx})">Review</button></td>
          </tr>`
        )
        .join("");
    }

    // Also populate Threat Intelligence view
    const intelBody = $("threatIntelBody");
    const catCounts = {};
    state.alertsCache.forEach((a) => {
      catCounts[a.threat_category] = (catCounts[a.threat_category] || 0) + a.occurrence_count;
    });
    const catEntries = Object.entries(catCounts);
    $("threatCategorySummary").className = catEntries.length ? "" : "empty-state";
    $("threatCategorySummary").innerHTML = catEntries.length
      ? catEntries.map(([c, cnt]) => `<div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--border-subtle);"><span>${escapeHtml(c)}</span><strong>${cnt}</strong></div>`).join("")
      : "No threats detected yet.";

    intelBody.innerHTML = state.alertsCache.length
      ? state.alertsCache
          .map(
            (a) => `
            <tr>
              <td class="mono">${escapeHtml(a.event_uid || a.alert_uid)}</td>
              <td>${escapeHtml(a.threat_category)}</td>
              <td>${severityBadge(a.severity)}</td>
              <td class="mono">${escapeHtml(a.src_ip || "")} → ${escapeHtml(a.dst_ip || "")}</td>
              <td style="white-space:normal;max-width:340px;">${escapeHtml((a.evidence || []).join("; "))}</td>
              <td class="mono">${escapeHtml((a.last_seen_at || "").slice(0, 19).replace("T", " "))}</td>
            </tr>`
          )
          .join("")
      : '<tr><td colspan="6" class="empty-state">No threat events recorded.</td></tr>';
  }

  window.__socOpenAlert = (idx) => {
    const a = state.alertsCache[idx];
    if (!a) return;
    state.currentAlertId = a.id;
    $("alertModalMeta").innerHTML = `
      <div class="detail-grid">
        <div class="detail-item"><div class="detail-label">Alert UID</div><div class="detail-val mono">${escapeHtml(a.alert_uid)}</div></div>
        <div class="detail-item"><div class="detail-label">Severity / Category</div><div class="detail-val">${severityBadge(a.severity)} ${escapeHtml(a.threat_category)}</div></div>
        <div class="detail-item" style="grid-column:1/-1;"><div class="detail-label">Description &amp; Evidence</div><div class="detail-val">${escapeHtml(a.description)}</div></div>
        <div class="detail-item" style="grid-column:1/-1;"><div class="detail-label">Recommended Investigation Steps</div><ul style="margin:4px 0 0;padding-left:18px;">${(a.recommended_steps || []).map((s) => `<li>${escapeHtml(s)}</li>`).join("")}</ul></div>
      </div>
    `;
    $("alertReviewStatus").value = a.status;
    $("alertAssignedAnalyst").value = a.assigned_analyst || "";
    $("alertReviewNotes").value = a.reviewer_notes || "";
    $("alertResolutionDetails").value = a.resolution_details || "";
    $("alertModal").classList.add("open");
  };

  async function loadModelMetrics() {
    const data = await apiFetch("/api/model/metrics");
    if (!data.available || !data.metrics) {
      $("mlMetaSummary").className = "empty-state";
      $("mlMetaSummary").textContent = "No trained model found. Click 'Train / Refresh Baseline Model' to evaluate.";
      return;
    }
    const m = data.metrics;
    const ds = m.dataset_summary || {};
    const syntheticNotice = m.is_synthetic_only
      ? `<div class="detail-item" style="grid-column:1/-1;border-color:var(--sev-medium);"><div class="detail-label" style="color:#fcd34d;">Evaluation Notice</div><div class="detail-val">Current model is trained on a <strong>synthetic_benchmark</strong> baseline. These scores do not represent real-world detection accuracy; train on labeled PCAPs or aligned public datasets for production evaluation.</div></div>`
      : "";
    $("mlMetaSummary").className = "";
    $("mlMetaSummary").innerHTML = `
      <div class="detail-grid">
        ${syntheticNotice}
        <div class="detail-item"><div class="detail-label">Best Supervised Model</div><div class="detail-val">${escapeHtml(m.best_model_name)} (${escapeHtml(m.model_version)})</div></div>
        <div class="detail-item"><div class="detail-label">Training Dataset &amp; Method</div><div class="detail-val">${escapeHtml(m.training_dataset || "N/A")} · ${escapeHtml(m.evaluation_method || "N/A")}</div></div>
        <div class="detail-item"><div class="detail-label">Feature Contract / File Hash</div><div class="detail-val mono">${escapeHtml(m.feature_contract_version || "N/A")} · ${escapeHtml((m.model_file_hash || "").slice(0, 14))}...</div></div>
        <div class="detail-item"><div class="detail-label">Train / Test Split</div><div class="detail-val">${m.train_rows} train / ${m.test_rows} test rows</div></div>
      </div>
    `;

    const comp = m.comparison_results || {};
    $("mlComparisonBody").innerHTML = Object.entries(comp)
      .map(([name, res]) => {
        const f1 = res.f1_weighted ?? res.f1_anomaly ?? "N/A";
        return `
          <tr>
            <td class="mono">${escapeHtml(name)}</td>
            <td>${escapeHtml(res.model_type)}</td>
            <td>${res.accuracy}</td>
            <td>${f1}</td>
            <td>${res.false_positive_rate ?? "N/A"}</td>
            <td>${res.false_negative_rate ?? "N/A"}</td>
            <td>${res.inference_latency_ms_per_flow}</td>
          </tr>`;
      })
      .join("");

    const bestRes = comp[m.best_model_name];
    if (bestRes && bestRes.confusion_matrix) {
      const classes = bestRes.classes || [];
      const cm = bestRes.confusion_matrix;
      $("confusionMatrixBox").className = "table-wrap";
      $("confusionMatrixBox").innerHTML = `
        <table>
          <thead><tr><th>Actual \\ Pred</th>${classes.map((c) => `<th>${escapeHtml(c)}</th>`).join("")}</tr></thead>
          <tbody>
            ${cm
              .map(
                (row, i) =>
                  `<tr><th>${escapeHtml(classes[i])}</th>${row.map((v) => `<td class="mono">${v}</td>`).join("")}</tr>`
              )
              .join("")}
          </tbody>
        </table>
      `;
    }
  }

  async function loadBlockchainRecords() {
    const data = await apiFetch("/api/blockchain/records");
    const records = data.records || [];
    const tbody = $("blockchainTableBody");
    if (!records.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">No blockchain audit records yet.</td></tr>';
      return;
    }

    tbody.innerHTML = records
      .map(
        (r) => `
        <tr>
          <td class="mono">${escapeHtml(r.event_uid)}</td>
          <td class="mono" title="${escapeHtml(r.event_hash)}">${escapeHtml(r.event_hash.slice(0, 18))}...</td>
          <td>${escapeHtml(r.network_name)}</td>
          <td>${statusBadge(r.registration_status)}</td>
          <td>${statusBadge(r.verification_status)}</td>
          <td class="mono">${escapeHtml((r.tx_hash || "N/A").slice(0, 18))}...</td>
          <td><button class="btn btn-sm" onclick="window.__socVerifyBc(${r.threat_event_id})">Verify</button></td>
        </tr>`
      )
      .join("");
  }

  window.__socVerifyBc = async (threatEventId) => {
    try {
      const res = await apiFetch("/api/blockchain/verify", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ threat_event_id: threatEventId }),
      });
      const v = res.verification;
      showToast(
        v.passed
          ? `Integrity PASSED for ${v.event_uid}`
          : `Integrity MISMATCH for ${v.event_uid}!`,
        v.passed ? "success" : "error"
      );
      await loadBlockchainRecords();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  async function loadReports() {
    const data = await apiFetch("/api/reports");
    const reports = data.reports || [];
    const tbody = $("reportsTableBody");
    if (!reports.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="empty-state">No PDF reports generated yet.</td></tr>';
      return;
    }
    tbody.innerHTML = reports
      .map(
        (r) => `
        <tr>
          <td class="mono">${escapeHtml(r.report_uid)}</td>
          <td>${escapeHtml(r.title)}</td>
          <td>${r.job_id}</td>
          <td class="mono">${escapeHtml((r.created_at || "").slice(0, 19).replace("T", " "))}</td>
          <td><a class="btn btn-sm btn-primary" href="/api/reports/${r.id}" target="_blank">Download PDF</a></td>
        </tr>`
      )
      .join("");
  }

  async function refreshViewData(viewName) {
    try {
      await refreshHealth();
      if (viewName === "overview" || viewName === "settings") {
        await loadDashboard();
        if (viewName === "settings") {
          await loadAdminUsers();
        }
      } else if (viewName === "traffic") {
        await loadJobs();
        await loadStreamStatus();
      } else if (viewName === "flows") {
        await loadFlows();
      } else if (viewName === "alerts" || viewName === "threats") {
        await loadAlerts();
        if (viewName === "threats") {
          await loadCorrelations();
        }
      } else if (viewName === "ml") {
        await loadModelMetrics();
        await loadBenchmarks();
      } else if (viewName === "blockchain") {
        await loadBlockchainRecords();
      } else if (viewName === "reports") {
        await loadJobs();
        await loadReports();
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // Event wiring
  document.addEventListener("DOMContentLoaded", () => {
    $("sidebarToggle").addEventListener("click", () => {
      $("sidebar").classList.toggle("collapsed");
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    document.querySelectorAll("[data-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.jump));
    });

    $("notificationBtn").addEventListener("click", () => switchView("alerts"));
    $("refreshAllBtn").addEventListener("click", () => refreshViewData(state.activeView));
    const logoutBtn = $("logoutBtn");
    if (logoutBtn) {
      logoutBtn.addEventListener("click", async () => {
        try {
          await apiFetch("/api/auth/logout", { method: "POST" });
        } finally {
          window.location.href = "/login";
        }
      });
    }

    $("globalSearch").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        $("flowSearchInput").value = e.target.value;
        state.flowPage = 1;
        switchView("flows");
      }
    });

    $("uploadAnalyzeBtn").addEventListener("click", async () => {
      const input = $("pcapFileInput");
      if (!input.files || !input.files[0]) {
        showToast("Please select a .pcap or .pcapng file first.", "error");
        return;
      }
      const btn = $("uploadAnalyzeBtn");
      const statusMsg = $("uploadStatusMsg");
      btn.disabled = true;
      statusMsg.textContent = "Uploading and running unidirectional analysis...";

      try {
        const formData = new FormData();
        formData.append("file", input.files[0]);
        const res = await apiFetch("/api/analyze", { method: "POST", body: formData });
        const r = res.result;
        statusMsg.textContent = `Completed: ${r.statistics.total_flows} unidirectional flows extracted, ${r.suspicious_flows} suspicious, ${r.events_created} threat events.`;
        showToast("Capture analyzed successfully.", "success");
        input.value = "";
        await loadJobs();
        await loadDashboard();
      } catch (err) {
        statusMsg.textContent = `Error: ${err.message}`;
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    $("flowApplyFilterBtn").addEventListener("click", () => {
      state.flowPage = 1;
      loadFlows();
    });
    $("flowPrevBtn").addEventListener("click", () => {
      if (state.flowPage > 1) {
        state.flowPage -= 1;
        loadFlows();
      }
    });
    $("flowNextBtn").addEventListener("click", () => {
      state.flowPage += 1;
      loadFlows();
    });

    $("alertApplyFilterBtn").addEventListener("click", () => loadAlerts());

    $("trainBaselineBtn").addEventListener("click", async () => {
      const btn = $("trainBaselineBtn");
      btn.disabled = true;
      try {
        await apiFetch("/api/model/train-baseline", { method: "POST" });
        showToast("Baseline ML model trained and evaluated.", "success");
        await loadModelMetrics();
        await refreshHealth();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    $("generateReportBtn").addEventListener("click", async () => {
      const jobId = $("reportJobSelect").value;
      if (!jobId) {
        showToast("Select an analysis job first.", "error");
        return;
      }
      try {
        await apiFetch(`/api/reports/generate/${jobId}`, { method: "POST" });
        showToast("PDF security report generated.", "success");
        await loadReports();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    $("closeFlowModal").addEventListener("click", () => $("flowModal").classList.remove("open"));
    $("closeAlertModal").addEventListener("click", () => $("alertModal").classList.remove("open"));
    $("cancelAlertModal").addEventListener("click", () => $("alertModal").classList.remove("open"));

    $("saveAlertReviewBtn").addEventListener("click", async () => {
      if (!state.currentAlertId) return;
      try {
        await apiFetch(`/api/alerts/${state.currentAlertId}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            status: $("alertReviewStatus").value,
            assigned_analyst: $("alertAssignedAnalyst").value.trim(),
            reviewer_notes: $("alertReviewNotes").value,
            resolution_details: $("alertResolutionDetails").value,
          }),
        });
        $("alertModal").classList.remove("open");
        showToast("Alert review saved.", "success");
        await loadAlerts();
        await loadDashboard();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    // Initial load
    refreshViewData("overview");

    // SSE live updates subscription
    if (typeof EventSource !== "undefined") {
      const es = new EventSource("/api/stream/events");
      es.addEventListener("flow_batch_processed", () => {
        if (state.activeView === "traffic") loadStreamStatus();
        if (state.activeView === "overview") loadDashboard();
      });
      es.addEventListener("stream_completed", () => {
        showToast("Incremental stream completed.", "success");
        if (state.activeView === "traffic") {
          loadStreamStatus();
          loadJobs();
        }
      });
    }
  });

  async function loadStreamStatus() {
    try {
      const data = await apiFetch("/api/stream/status");
      const s = data.stream;
      $("streamStateBadge").textContent = s.running ? `Running (${s.mode})` : "Idle";
      $("streamStatsText").textContent = `Packets: ${s.stats.processed_packets}/${s.stats.total_packets} | Flushed Flows: ${s.stats.flushed_flows} | Suspicious: ${s.stats.suspicious_flows}`;
    } catch {}
  }

  async function loadCorrelations() {
    try {
      const data = await apiFetch("/api/correlations");
      const rows = data.correlations || [];
      const tbody = $("correlationsTableBody");
      if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="6" class="empty-state">No multi-flow correlations yet.</td></tr>';
        return;
      }
      tbody.innerHTML = rows
        .map(
          (c) => `
          <tr>
            <td class="mono">${escapeHtml(c.correlation_uid)}</td>
            <td>${escapeHtml(c.correlation_type)}</td>
            <td>${severityBadge(c.severity)}</td>
            <td class="mono">${escapeHtml(c.src_ip || "")} → ${escapeHtml(c.dst_ip || "")}</td>
            <td>${c.flow_count} / ${c.distinct_ports} / ${c.distinct_hosts}</td>
            <td style="white-space:normal;max-width:340px;">${escapeHtml((c.evidence || []).join("; "))}</td>
          </tr>`
        )
        .join("");
    } catch {}
  }

  async function loadBenchmarks() {
    try {
      const data = await apiFetch("/api/benchmarks");
      const rows = data.benchmarks || [];
      const tbody = $("benchmarksTableBody");
      if (!rows.length) {
        tbody.innerHTML = '<tr><td colspan="8" class="empty-state">No benchmarks executed yet.</td></tr>';
        return;
      }
      tbody.innerHTML = rows
        .map(
          (b) => `
          <tr>
            <td class="mono">${escapeHtml(b.benchmark_uid)}</td>
            <td>${escapeHtml(b.capture_label)}</td>
            <td>${b.packet_count} / ${b.flow_count}</td>
            <td>${b.packets_per_second}</td>
            <td>${b.flows_per_second}</td>
            <td>${b.throughput_mbps}</td>
            <td>${b.peak_memory_mb}</td>
            <td>${b.total_time_seconds}</td>
          </tr>`
        )
        .join("");
    } catch {}
  }

  async function loadAdminUsers() {
    const card = $("adminUsersCard");
    if (!card) return;
    try {
      const data = await apiFetch("/api/admin/users");
      card.style.display = "block";
      const tbody = $("adminUsersBody");
      tbody.innerHTML = (data.users || [])
        .map(
          (u) => `
          <tr>
            <td class="mono">${escapeHtml(u.username)}</td>
            <td>${escapeHtml(u.email)}</td>
            <td>${escapeHtml(u.role)}</td>
            <td>${u.is_active ? statusBadge("verified") : statusBadge("failed")}</td>
            <td>${u.failed_login_attempts}</td>
            <td><button class="btn btn-sm" onclick="window.__socToggleUser(${u.id}, ${!u.is_active})">${u.is_active ? "Deactivate" : "Activate"}</button></td>
          </tr>`
        )
        .join("");
    } catch {
      card.style.display = "none";
    }
  }

  window.__socToggleUser = async (userId, active) => {
    try {
      await apiFetch(`/api/admin/users/${userId}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ is_active: active }),
      });
      showToast("User status updated.", "success");
      await loadAdminUsers();
    } catch (err) {
      showToast(err.message, "error");
    }
  };

  document.addEventListener("click", async (e) => {
    if (e.target && e.target.id === "createUserBtn") {
      try {
        await apiFetch("/api/admin/users", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            username: $("newUsername").value.trim(),
            email: $("newEmail").value.trim(),
            password: $("newPassword").value,
            role: $("newUserRole").value,
          }),
        });
        $("newUsername").value = "";
        $("newEmail").value = "";
        $("newPassword").value = "";
        showToast("User created.", "success");
        await loadAdminUsers();
      } catch (err) {
        showToast(err.message, "error");
      }
    } else if (e.target && e.target.id === "streamStartBtn") {
      try {
        await apiFetch("/api/stream/start", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ mode: $("streamModeSelect").value }),
        });
        showToast("Passive stream started.", "success");
        await loadStreamStatus();
      } catch (err) {
        showToast(err.message, "error");
      }
    } else if (e.target && e.target.id === "streamStopBtn") {
      try {
        await apiFetch("/api/stream/stop", { method: "POST" });
        showToast("Stream stopped and flushed.", "info");
        await loadStreamStatus();
        await loadJobs();
      } catch (err) {
        showToast(err.message, "error");
      }
    } else if (e.target && e.target.id === "runBenchmarkBtn") {
      e.target.disabled = true;
      try {
        await apiFetch("/api/benchmarks/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ size: $("benchmarkSizeSelect").value }),
        });
        showToast("Offline benchmark completed.", "success");
        await loadBenchmarks();
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        e.target.disabled = false;
      }
    }
  });
})();
