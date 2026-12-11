const SECTIONS = ["overview", "hosts", "traffic", "alerts", "events", "captures"];
const SECTION_LABELS = {
  overview: "SECURITY OVERVIEW",
  hosts: "OBSERVED HOSTS",
  traffic: "TRAFFIC ANALYSIS",
  alerts: "SECURITY ALERTS",
  events: "NETWORK EVENTS",
  captures: "CAPTURE SESSIONS",
};
const CHART_COLORS = ["#38c9e8", "#5794ff", "#9b8cff", "#f5b84b", "#35d49a", "#fb7185", "#66809f", "#22d3ee"];

const state = {
  activeSection: "overview",
  scope: "latest",
  autoRefresh: true,
  refreshTimer: null,
  isRefreshing: false,
  summary: null,
  hosts: [],
  traffic: [],
  trafficSummary: null,
  alerts: [],
  events: [],
  eventsTotal: 0,
  captures: [],
  hostsPage: 1,
  eventsOffset: 0,
  expandedAlertIds: new Set(),
  inspectedCaptureId: null,
  knownHostClasses: new Set(),
  knownAlertTypes: new Set([
    "POSSIBLE_PORT_SCAN",
    "DNS_HIGH_QUERY_FREQUENCY",
    "DNS_LONG_QUERY_NAME",
    "HIGH_PACKET_VOLUME",
    "HIGH_BYTE_VOLUME",
    "REPEATED_CONNECTION_ATTEMPTS",
    "UNUSUAL_PROTOCOL_USAGE",
  ]),
  knownEventTypes: new Set(["HOST_OBSERVED", "CONNECTION_OBSERVED"]),
  charts: {
    ovProtocol: null,
    ovProtocolBar: null,
    trTimeline: null,
    trProtocol: null,
  },
};

const $ = (id) => document.getElementById(id);

function formatNumber(value) {
  return Number(value || 0).toLocaleString();
}

function formatBytes(value) {
  const bytes = Number(value || 0);
  if (bytes < 1024) return bytes.toLocaleString() + " B";
  const units = ["KB", "MB", "GB", "TB"];
  let size = bytes / 1024;
  let index = 0;
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024;
    index += 1;
  }
  return size.toFixed(2) + " " + units[index];
}

function formatTime(value) {
  if (!value) return "—";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

function createIpCell(value) {
  const td = document.createElement("td");
  const normalized = value === null || value === undefined ? "" : String(value).trim();
  if (normalized) {
    td.className = "ip-text";
    td.textContent = normalized;
  } else {
    td.className = "ip-na";
    td.textContent = "N/A";
  }
  return td;
}

function formatDuration(seconds) {
  if (seconds === null || seconds === undefined || Number.isNaN(Number(seconds))) return "—";
  const total = Math.max(0, Number(seconds));
  if (total < 60) return total.toFixed(total < 10 ? 2 : 1) + "s";
  const mins = Math.floor(total / 60);
  const secs = Math.floor(total % 60);
  if (mins < 60) return `${mins}m ${secs}s`;
  const hrs = Math.floor(mins / 60);
  return `${hrs}h ${mins % 60}m ${secs}s`;
}

function parseMacList(raw) {
  if (Array.isArray(raw)) return raw.filter(Boolean);
  if (!raw || typeof raw !== "string") return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter(Boolean) : [];
  } catch {
    return [];
  }
}

function parseEvidence(raw) {
  if (!raw) return null;
  if (typeof raw === "object") return raw;
  try {
    return JSON.parse(raw);
  } catch {
    return { raw: String(raw) };
  }
}

function statusClassFor(status) {
  const s = String(status || "").toUpperCase();
  if (s === "RUNNING") return "status-running";
  if (s === "COMPLETED") return "status-completed";
  if (s === "FAILED") return "status-failed";
  if (s === "INTERRUPTED") return "status-interrupted";
  return "status-unknown";
}

function severityClassFor(severity) {
  const s = String(severity || "").toLowerCase();
  if (["critical", "high", "medium", "low"].includes(s)) return "severity-" + s;
  return "severity-unknown";
}

function hostClassBadge(addressType) {
  const label = addressType || "UNCLASSIFIED";
  const upper = label.toUpperCase();
  let cls = "class-unknown";
  if (upper.includes("PRIVATE")) cls = "class-private";
  else if (upper.includes("PUBLIC")) cls = "class-public";
  else if (upper !== "UNCLASSIFIED" && upper !== "UNKNOWN") cls = "class-special";
  const span = document.createElement("span");
  span.className = `class-badge ${cls}`;
  span.textContent = label;
  return span;
}

function buildStatusBadge(status) {
  const badge = document.createElement("span");
  badge.className = `status-badge ${statusClassFor(status)}`;
  const dot = document.createElement("i");
  dot.className = "status-dot";
  const text = document.createElement("span");
  text.textContent = status || "UNKNOWN";
  badge.append(dot, text);
  return badge;
}

function showTableMessage(tableId, columns, message) {
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = columns;
  cell.className = "empty-cell";
  cell.textContent = message;
  row.appendChild(cell);
  $(tableId).replaceChildren(row);
}

async function fetchAPI(endpoint) {
  const response = await fetch(endpoint, { headers: { Accept: "application/json" } });
  let payload;
  try {
    payload = await response.json();
  } catch {
    throw new Error(`Invalid JSON from ${endpoint}`);
  }
  if (!response.ok || !payload.success) {
    throw new Error(payload.error || `API request failed (${response.status})`);
  }
  return payload;
}

function setApiStatus(online, message) {
  $("apiStatus").textContent = message;
  $("apiDot").style.background = online ? "var(--green)" : "var(--red)";
  $("sidebarApiStatus").textContent = online ? "ONLINE" : "OFFLINE";
  $("sidebarApiStatus").style.color = online ? "var(--green)" : "var(--red)";
  $("sidebarApiDot").style.background = online ? "var(--green)" : "var(--red)";
}

function showErrorBanner(message) {
  if (!message) {
    $("errorBanner").hidden = true;
    return;
  }
  $("errorBannerText").textContent = message;
  $("errorBanner").hidden = false;
}

function buildQuery(params) {
  const search = new URLSearchParams();
  Object.entries(params).forEach(([k, v]) => {
    if (v !== undefined && v !== null && v !== "") search.set(k, String(v));
  });
  const qs = search.toString();
  return qs ? `?${qs}` : "";
}

function switchSection(sectionName, updateHash = true) {
  const target = SECTIONS.includes(sectionName) ? sectionName : "overview";
  state.activeSection = target;

  SECTIONS.forEach((name) => {
    const el = $(`section-${name}`);
    if (el) el.hidden = name !== target;
  });

  document.querySelectorAll(".nav-link[data-nav]").forEach((link) => {
    link.classList.toggle("active", link.dataset.nav === target);
  });

  $("breadcrumbCurrent").textContent = SECTION_LABELS[target] || target.toUpperCase();

  if (updateHash && window.location.hash !== `#${target}`) {
    history.replaceState(null, "", `#${target}`);
  }

  // Resize Chart.js canvases after unhiding
  Object.values(state.charts).forEach((chart) => {
    if (chart && typeof chart.resize === "function") {
      chart.resize();
    }
  });
}

function syncScopeSelect() {
  const select = $("sessionScopeSelect");
  const current = state.scope;
  const latest = state.captures[0];

  const options = [];
  const latestOpt = document.createElement("option");
  latestOpt.value = "latest";
  latestOpt.textContent = latest
    ? `Latest Session (#${latest.id} · ${latest.status})`
    : "Latest Capture Session";
  options.push(latestOpt);

  const allOpt = document.createElement("option");
  allOpt.value = "all";
  allOpt.textContent = "All Sessions (Cumulative)";
  options.push(allOpt);

  state.captures.forEach((cap) => {
    const opt = document.createElement("option");
    opt.value = String(cap.id);
    opt.textContent = `Session #${cap.id} · ${cap.status} · ${cap.interface}`;
    options.push(opt);
  });

  select.replaceChildren(...options);
  const validValues = new Set(options.map((o) => o.value));
  select.value = validValues.has(current) ? current : "latest";
  state.scope = select.value;
}

function destroyChart(key) {
  if (state.charts[key]) {
    state.charts[key].destroy();
    state.charts[key] = null;
  }
}

function chartTooltipConfig() {
  return {
    backgroundColor: "#0b1422",
    titleColor: "#e8eef8",
    bodyColor: "#b9c6d7",
    borderColor: "#29394e",
    borderWidth: 1,
  };
}

function renderDoughnutChart(chartKey, canvasId, emptyId, protocols) {
  const emptyEl = $(emptyId);
  emptyEl.hidden = protocols.length > 0;
  destroyChart(chartKey);
  if (!protocols.length || typeof Chart === "undefined") return;

  state.charts[chartKey] = new Chart($(canvasId), {
    type: "doughnut",
    data: {
      labels: protocols.map((p) => p.protocol),
      datasets: [{
        data: protocols.map((p) => p.packet_count),
        backgroundColor: protocols.map((_, i) => CHART_COLORS[i % CHART_COLORS.length]),
        borderColor: "#101a2b",
        borderWidth: 3,
        hoverOffset: 5,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "68%",
      plugins: {
        legend: {
          position: "bottom",
          labels: { color: "#9aabc1", padding: 12, boxWidth: 9, usePointStyle: true, font: { size: 10 } },
        },
        tooltip: chartTooltipConfig(),
      },
    },
  });
}

function renderProtocolBarChart(protocols) {
  const emptyEl = $("ovProtocolBarEmpty");
  emptyEl.hidden = protocols.length > 0;
  destroyChart("ovProtocolBar");
  if (!protocols.length || typeof Chart === "undefined") return;

  state.charts.ovProtocolBar = new Chart($("ovProtocolBarChart"), {
    type: "bar",
    data: {
      labels: protocols.map((p) => p.protocol),
      datasets: [
        {
          label: "Packets",
          data: protocols.map((p) => p.packet_count),
          backgroundColor: "#38c9e8",
          borderRadius: 4,
        },
        {
          label: "Kilobytes (KB)",
          data: protocols.map((p) => Number((p.total_bytes / 1024).toFixed(2))),
          backgroundColor: "#5794ff",
          borderRadius: 4,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { labels: { color: "#9aabc1", boxWidth: 9, usePointStyle: true, font: { size: 10 } } },
        tooltip: chartTooltipConfig(),
      },
      scales: {
        x: { ticks: { color: "#71829a", font: { size: 10 } }, grid: { color: "rgba(125, 148, 177, .08)" } },
        y: { beginAtZero: true, ticks: { color: "#71829a", precision: 0, font: { size: 10 } }, grid: { color: "rgba(125, 148, 177, .08)" } },
      },
    },
  });
}

function renderTrafficTimelineChart(rows) {
  const emptyEl = $("trTimelineEmpty");
  const noteEl = $("trTimelineNote");
  const sorted = [...rows].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));

  emptyEl.hidden = sorted.length > 0;
  destroyChart("trTimeline");

  if (!sorted.length) {
    noteEl.textContent = "";
    return;
  }

  // Group by timestamp for accurate timeline plotting without duplicating timestamps
  const byTs = new Map();
  sorted.forEach((row) => {
    const ts = row.timestamp || "Unknown";
    const entry = byTs.get(ts) || { timestamp: ts, packets: 0, bytes: 0, labels: [] };
    entry.packets += Number(row.packet_count || 0);
    entry.bytes += Number(row.total_bytes || 0);
    entry.labels.push(`${row.protocol}: ${formatNumber(row.packet_count)}`);
    byTs.set(ts, entry);
  });

  const points = Array.from(byTs.values());
  if (points.length === 1) {
    noteEl.textContent = "Database contains 1 traffic summary timestamp for this scope (protocol rows update cumulatively per capture session).";
  } else {
    noteEl.textContent = `Showing ${points.length} recorded traffic summary timestamps from SQLite.`;
  }

  if (typeof Chart === "undefined") return;

  state.charts.trTimeline = new Chart($("trTimelineChart"), {
    type: "line",
    data: {
      labels: points.map((p) => {
        const d = new Date(p.timestamp);
        return Number.isNaN(d.getTime()) ? p.timestamp : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
      }),
      datasets: [{
        label: "Packets",
        data: points.map((p) => p.packets),
        borderColor: "#38c9e8",
        backgroundColor: "rgba(56, 201, 232, 0.12)",
        borderWidth: 2,
        pointRadius: 4,
        pointHoverRadius: 6,
        pointBackgroundColor: "#38c9e8",
        fill: true,
        tension: 0.3,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { labels: { color: "#9aabc1", boxWidth: 9, usePointStyle: true, font: { size: 10 } } },
        tooltip: chartTooltipConfig(),
      },
      scales: {
        x: { ticks: { color: "#71829a", maxTicksLimit: 7, font: { size: 9 } }, grid: { color: "rgba(125, 148, 177, .08)" } },
        y: { beginAtZero: true, ticks: { color: "#71829a", precision: 0, font: { size: 9 } }, grid: { color: "rgba(125, 148, 177, .08)" } },
      },
    },
  });
}

function renderOverview() {
  const s = state.summary || {};
  $("ovTotalPackets").textContent = formatNumber(s.total_packets);
  $("ovTotalBytes").textContent = formatBytes(s.total_bytes);
  $("ovAvgPacketSize").textContent = s.total_packets > 0 ? `${Number(s.average_packet_size || 0).toFixed(1)} B` : "0 B";
  $("ovTotalHosts").textContent = formatNumber(s.total_hosts);
  $("ovTotalAlerts").textContent = formatNumber(s.total_alerts);
  $("ovTotalEvents").textContent = formatNumber(s.total_events);

  if (s.scope === "session" && s.capture_id) {
    $("ovHostsFoot").textContent = `${formatNumber(s.session_observed_hosts)} observed in session #${s.capture_id} (${formatNumber(s.total_hosts)} total)`;
  } else {
    $("ovHostsFoot").textContent = "Unique observed addresses across captures";
  }

  const badge = $("ovCaptureBadge");
  badge.className = `status-badge ${statusClassFor(s.capture_status)}`;
  $("ovCaptureStatus").textContent = s.capture_status || "NO_CAPTURE";

  if (!s.capture_id) {
    $("ovScopeNote").textContent = "No capture sessions recorded in SQLite yet.";
  } else if (s.scope === "all") {
    $("ovScopeNote").textContent = `Showing cumulative totals across all sessions · Latest capture: #${s.capture_id} (${s.capture_status})`;
  } else {
    $("ovScopeNote").textContent = `Scoped to capture session #${s.capture_id} (${s.capture_status})`;
  }

  $("ovSessionId").textContent = s.capture_id ? `#${s.capture_id}` : "—";
  $("ovInterface").textContent = s.interface || "—";
  $("ovStartTime").textContent = formatTime(s.started_at);
  $("ovDuration").textContent = formatDuration(s.duration_seconds);
  $("ovCaptureFile").textContent = s.capture_file || "—";
  $("ovCaptureFile").title = s.current_session?.capture_file || "";

  const navBadge = $("navAlertsBadge");
  const alertCount = Number(s.total_alerts || 0);
  navBadge.textContent = formatNumber(alertCount);
  navBadge.hidden = alertCount === 0;

  const protocols = state.trafficSummary?.by_protocol || [];
  $("ovProtocolCountTag").textContent = `${protocols.length} PROTOCOL${protocols.length === 1 ? "" : "S"}`;
  renderDoughnutChart("ovProtocol", "ovProtocolChart", "ovProtocolEmpty", protocols);
  renderProtocolBarChart(protocols);

  // Recent Alerts preview (up to 6)
  const ovAlertsBody = $("ovAlertsTable");
  ovAlertsBody.replaceChildren();
  const recentAlerts = state.alerts.slice(0, 6);
  if (!recentAlerts.length) {
    showTableMessage("ovAlertsTable", 7, "No security alerts recorded for this scope.");
  } else {
    recentAlerts.forEach((alert) => {
      const tr = document.createElement("tr");
      const idTd = document.createElement("td");
      idTd.textContent = `#${alert.id}`;
      const typeTd = document.createElement("td");
      typeTd.textContent = alert.alert_type || "UNKNOWN";
      const sevTd = document.createElement("td");
      const sevBadge = document.createElement("span");
      sevBadge.className = `severity ${severityClassFor(alert.severity)}`;
      sevBadge.textContent = alert.severity || "UNKNOWN";
      sevTd.appendChild(sevBadge);
      const detTd = document.createElement("td");
      detTd.textContent = alert.detector || "Unspecified";
      const srcTd = createIpCell(alert.source_ip);
      const dstTd = createIpCell(alert.destination_ip);
      const timeTd = document.createElement("td");
      timeTd.textContent = formatTime(alert.timestamp);
      tr.append(idTd, typeTd, sevTd, detTd, srcTd, dstTd, timeTd);
      ovAlertsBody.appendChild(tr);
    });
  }

  // Recent Events preview (up to 6)
  const ovEventsBody = $("ovEventsTable");
  ovEventsBody.replaceChildren();
  const recentEvents = state.events.slice(0, 6);
  if (!recentEvents.length) {
    showTableMessage("ovEventsTable", 5, "No monitoring events recorded for this scope.");
  } else {
    recentEvents.forEach((ev) => {
      const tr = document.createElement("tr");
      const idTd = document.createElement("td");
      idTd.textContent = `#${ev.id}`;
      const typeTd = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = "event-badge";
      badge.textContent = ev.event_type || "EVENT";
      typeTd.appendChild(badge);
      const srcTd = createIpCell(ev.source_ip);
      const dstTd = createIpCell(ev.destination_ip);
      const timeTd = document.createElement("td");
      timeTd.textContent = formatTime(ev.timestamp);
      tr.append(idTd, typeTd, srcTd, dstTd, timeTd);
      ovEventsBody.appendChild(tr);
    });
  }
}

function renderHosts() {
  state.hosts.forEach((h) => {
    state.knownHostClasses.add(h.address_type || "UNCLASSIFIED");
  });

  const classFilter = $("hostClassFilter");
  const prevClass = classFilter.value || "all";
  const classOpts = [new Option("All classifications", "all")];
  Array.from(state.knownHostClasses).sort().forEach((cls) => {
    classOpts.push(new Option(cls, cls));
  });
  classFilter.replaceChildren(...classOpts);
  classFilter.value = Array.from(state.knownHostClasses).includes(prevClass) ? prevClass : "all";

  const query = $("hostSearch").value.trim().toLowerCase();
  const selectedClass = classFilter.value;
  const sortBy = $("hostSortBy").value;
  const sortOrder = $("hostSortOrder").value;
  const pageSize = Number($("hostPageSize").value) || 25;

  let filtered = state.hosts.filter((host) => {
    const ipMatch = String(host.ip_address || "").toLowerCase().includes(query);
    const macMatch = parseMacList(host.mac_addresses).some((m) => m.toLowerCase().includes(query));
    if (query && !ipMatch && !macMatch) return false;
    const hostType = host.address_type || "UNCLASSIFIED";
    if (selectedClass !== "all" && hostType !== selectedClass) return false;
    return true;
  });

  filtered.sort((a, b) => {
    let av;
    let bv;
    if (sortBy === "total_bytes") {
      av = Number(a.bytes_sent || 0) + Number(a.bytes_received || 0);
      bv = Number(b.bytes_sent || 0) + Number(b.bytes_received || 0);
    } else if (sortBy === "ip_address") {
      av = String(a.ip_address || "");
      bv = String(b.ip_address || "");
      return sortOrder === "asc" ? av.localeCompare(bv) : bv.localeCompare(av);
    } else if (sortBy === "last_seen" || sortBy === "first_seen") {
      av = new Date(a[sortBy] || 0).getTime() || 0;
      bv = new Date(b[sortBy] || 0).getTime() || 0;
    } else {
      av = Number(a[sortBy] || 0);
      bv = Number(b[sortBy] || 0);
    }
    return sortOrder === "asc" ? av - bv : bv - av;
  });

  const total = filtered.length;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  if (state.hostsPage > totalPages) state.hostsPage = totalPages;
  if (state.hostsPage < 1) state.hostsPage = 1;

  const startIdx = (state.hostsPage - 1) * pageSize;
  const pageRows = filtered.slice(startIdx, startIdx + pageSize);

  $("hostsTotalBadge").textContent = formatNumber(state.hosts.length);
  $("hostsPageInfo").textContent = `Page ${state.hostsPage} of ${totalPages}`;
  $("hostsPrevBtn").disabled = state.hostsPage <= 1;
  $("hostsNextBtn").disabled = state.hostsPage >= totalPages;

  const body = $("hostsTable");
  body.replaceChildren();

  if (!pageRows.length) {
    showTableMessage(
      "hostsTable",
      9,
      state.hosts.length ? "No observed hosts match the current filters." : "No observed hosts recorded yet."
    );
  } else {
    pageRows.forEach((host) => {
      const tr = document.createElement("tr");

      const ipTd = document.createElement("td");
      ipTd.className = "ip-text";
      ipTd.textContent = host.ip_address || "—";

      const clsTd = document.createElement("td");
      clsTd.appendChild(hostClassBadge(host.address_type));

      const firstTd = document.createElement("td");
      firstTd.textContent = formatTime(host.first_seen);

      const lastTd = document.createElement("td");
      lastTd.textContent = formatTime(host.last_seen);

      const pSentTd = document.createElement("td");
      pSentTd.textContent = formatNumber(host.packets_sent);

      const pRecvTd = document.createElement("td");
      pRecvTd.textContent = formatNumber(host.packets_received);

      const bSentTd = document.createElement("td");
      bSentTd.textContent = formatBytes(host.bytes_sent);

      const bRecvTd = document.createElement("td");
      bRecvTd.textContent = formatBytes(host.bytes_received);

      const macTd = document.createElement("td");
      macTd.className = "mac-list";
      const macs = parseMacList(host.mac_addresses);
      macTd.textContent = macs.length ? macs.join(", ") : "None observed";

      tr.append(ipTd, clsTd, firstTd, lastTd, pSentTd, pRecvTd, bSentTd, bRecvTd, macTd);
      body.appendChild(tr);
    });
  }

  const endIdx = Math.min(startIdx + pageRows.length, total);
  const rangeText = total ? `${startIdx + 1}–${endIdx} of ${total}` : "0";
  $("hostsCount").textContent = `Showing ${rangeText} matching hosts (${state.hosts.length} total observed)`;
}

function renderTraffic() {
  const summary = state.trafficSummary || {
    total_packets: 0,
    total_bytes: 0,
    average_packet_size: 0,
    protocol_count: 0,
    by_protocol: [],
  };
  const protocols = summary.by_protocol || [];

  $("trScopeLabel").textContent = state.scope === "all"
    ? "All Sessions"
    : state.summary?.capture_id
      ? `Session #${state.summary.capture_id}`
      : "Latest Session";

  $("trTotalPackets").textContent = formatNumber(summary.total_packets);
  $("trTotalBytes").textContent = formatBytes(summary.total_bytes);
  $("trAvgSize").textContent = summary.total_packets > 0
    ? `${Number(summary.average_packet_size || 0).toFixed(2)} B`
    : "0 B";
  $("trProtocolCount").textContent = formatNumber(summary.protocol_count);
  $("trRecordsCount").textContent = `${state.traffic.length} ROW${state.traffic.length === 1 ? "" : "S"}`;

  renderTrafficTimelineChart(state.traffic);
  renderDoughnutChart("trProtocol", "trProtocolChart", "trProtocolEmpty", protocols);

  const protoBody = $("trProtocolTable");
  protoBody.replaceChildren();
  if (!protocols.length) {
    showTableMessage("trProtocolTable", 7, "No protocol statistics available for this scope.");
  } else {
    protocols.forEach((p) => {
      const tr = document.createElement("tr");
      const pktShare = summary.total_packets > 0
        ? ((p.packet_count / summary.total_packets) * 100).toFixed(1) + "%"
        : "0%";
      const byteShare = summary.total_bytes > 0
        ? ((p.total_bytes / summary.total_bytes) * 100).toFixed(1) + "%"
        : "0%";
      const avgSize = p.packet_count > 0
        ? (p.total_bytes / p.packet_count).toFixed(1) + " B"
        : "0 B";

      [
        p.protocol,
        formatNumber(p.packet_count),
        pktShare,
        formatBytes(p.total_bytes),
        byteShare,
        avgSize,
        formatTime(p.latest_timestamp),
      ].forEach((val, idx) => {
        const td = document.createElement("td");
        if (idx === 0) td.style.fontWeight = "700";
        td.textContent = val;
        tr.appendChild(td);
      });
      protoBody.appendChild(tr);
    });
  }

  const recBody = $("trRecordsTable");
  recBody.replaceChildren();
  if (!state.traffic.length) {
    showTableMessage("trRecordsTable", 6, "No traffic_summaries rows recorded for this scope.");
  } else {
    state.traffic.forEach((row) => {
      const tr = document.createElement("tr");
      [
        `#${row.id}`,
        row.capture_id ? `#${row.capture_id}` : "Legacy (NULL)",
        row.protocol || "UNKNOWN",
        formatNumber(row.packet_count),
        formatBytes(row.total_bytes),
        formatTime(row.timestamp),
      ].forEach((val) => {
        const td = document.createElement("td");
        td.textContent = val;
        tr.appendChild(td);
      });
      recBody.appendChild(tr);
    });
  }
}

function buildEvidenceRow(alert) {
  const tr = document.createElement("tr");
  tr.className = "evidence-row";
  const td = document.createElement("td");
  td.colSpan = 9;

  const box = document.createElement("div");
  box.className = "evidence-box";

  const evidenceObj = parseEvidence(alert.evidence);
  if (!evidenceObj || (typeof evidenceObj === "object" && Object.keys(evidenceObj).length === 0)) {
    const empty = document.createElement("p");
    empty.className = "muted small";
    empty.textContent = "No structured evidence metadata was stored for this alert.";
    box.appendChild(empty);
  } else {
    const grid = document.createElement("div");
    grid.className = "evidence-grid";

    Object.entries(evidenceObj).forEach(([key, val]) => {
      const item = document.createElement("div");
      item.className = "evidence-item";
      const label = document.createElement("span");
      label.textContent = key.replace(/_/g, " ");
      const strong = document.createElement("strong");
      if (Array.isArray(val)) {
        strong.textContent = val.join(", ");
      } else if (val && typeof val === "object") {
        strong.textContent = JSON.stringify(val);
      } else {
        strong.textContent = String(val);
      }
      item.append(label, strong);
      grid.appendChild(item);
    });

    const pre = document.createElement("pre");
    pre.className = "evidence-json";
    pre.textContent = JSON.stringify(evidenceObj, null, 2);

    box.append(grid, pre);
  }

  td.appendChild(box);
  tr.appendChild(td);
  return tr;
}

function renderAlerts() {
  state.alerts.forEach((a) => {
    if (a.alert_type) state.knownAlertTypes.add(a.alert_type);
  });

  const typeSelect = $("alertTypeFilter");
  const prevType = typeSelect.value || "all";
  const typeOpts = [new Option("All alert types", "all")];
  Array.from(state.knownAlertTypes).sort().forEach((t) => {
    typeOpts.push(new Option(t, t));
  });
  typeSelect.replaceChildren(...typeOpts);
  typeSelect.value = state.knownAlertTypes.has(prevType) ? prevType : "all";

  const ipQuery = $("alertSourceSearch").value.trim().toLowerCase();
  const sevFilter = $("alertSeverityFilter").value.toLowerCase();
  const typeFilter = typeSelect.value.toLowerCase();
  const detFilter = $("alertDetectorFilter").value.toLowerCase();

  const filtered = state.alerts.filter((alert) => {
    if (ipQuery) {
      const srcMatch = String(alert.source_ip || "").toLowerCase().includes(ipQuery);
      const dstMatch = String(alert.destination_ip || "").toLowerCase().includes(ipQuery);
      if (!srcMatch && !dstMatch) return false;
    }
    if (sevFilter !== "all" && String(alert.severity || "").toLowerCase() !== sevFilter) return false;
    if (typeFilter !== "all" && String(alert.alert_type || "").toLowerCase() !== typeFilter) return false;
    if (detFilter !== "all") {
      const det = String(alert.detector || "").toLowerCase();
      if (detFilter === "unspecified" && det !== "") return false;
      if (detFilter !== "unspecified" && det !== detFilter) return false;
    }
    return true;
  });

  $("alertsCountBadge").textContent = `${filtered.length} / ${state.alerts.length}`;

  const body = $("alertsTable");
  body.replaceChildren();

  if (!filtered.length) {
    showTableMessage(
      "alertsTable",
      9,
      state.alerts.length ? "No security alerts match the current filters." : "No security alerts recorded for this scope."
    );
    return;
  }

  filtered.forEach((alert) => {
    const tr = document.createElement("tr");

    const idTd = document.createElement("td");
    idTd.textContent = `#${alert.id}`;

    const typeTd = document.createElement("td");
    typeTd.style.fontWeight = "600";
    typeTd.textContent = alert.alert_type || "UNKNOWN_ALERT";

    const sevTd = document.createElement("td");
    const sevBadge = document.createElement("span");
    sevBadge.className = `severity ${severityClassFor(alert.severity)}`;
    sevBadge.textContent = alert.severity || "UNKNOWN";
    sevTd.appendChild(sevBadge);

    const detTd = document.createElement("td");
    detTd.textContent = alert.detector || "Legacy / Unspecified";

    const srcTd = createIpCell(alert.source_ip);

    const dstTd = createIpCell(alert.destination_ip);

    const timeTd = document.createElement("td");
    timeTd.textContent = formatTime(alert.timestamp);

    const descTd = document.createElement("td");
    descTd.className = "cell-wrap";
    descTd.textContent = alert.description || "—";

    const actTd = document.createElement("td");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-quiet btn-sm";
    const isExpanded = state.expandedAlertIds.has(alert.id);
    btn.textContent = isExpanded ? "Hide ▴" : "Inspect ▾";
    btn.addEventListener("click", () => {
      if (state.expandedAlertIds.has(alert.id)) {
        state.expandedAlertIds.delete(alert.id);
      } else {
        state.expandedAlertIds.add(alert.id);
      }
      renderAlerts();
    });
    actTd.appendChild(btn);

    tr.append(idTd, typeTd, sevTd, detTd, srcTd, dstTd, timeTd, descTd, actTd);
    body.appendChild(tr);

    if (isExpanded) {
      body.appendChild(buildEvidenceRow(alert));
    }
  });
}

function renderEvents() {
  state.events.forEach((ev) => {
    if (ev.event_type) state.knownEventTypes.add(ev.event_type);
  });

  const typeSelect = $("eventTypeFilter");
  const prevType = typeSelect.value || "all";
  const typeOpts = [new Option("All event types", "all")];
  Array.from(state.knownEventTypes).sort().forEach((t) => {
    typeOpts.push(new Option(t, t));
  });
  typeSelect.replaceChildren(...typeOpts);
  typeSelect.value = state.knownEventTypes.has(prevType) ? prevType : "all";

  const limit = Number($("eventLimitSelect").value) || 50;
  const total = state.eventsTotal;
  const currentPage = Math.floor(state.eventsOffset / limit) + 1;
  const totalPages = Math.max(1, Math.ceil(total / limit));

  $("eventsTotalBadge").textContent = formatNumber(total);
  $("eventsPageInfo").textContent = `Page ${currentPage} of ${totalPages}`;
  $("eventsPrevBtn").disabled = state.eventsOffset <= 0;
  $("eventsNextBtn").disabled = state.eventsOffset + state.events.length >= total;

  const start = total > 0 ? state.eventsOffset + 1 : 0;
  const end = state.eventsOffset + state.events.length;
  $("eventsCount").textContent = total > 0
    ? `Showing ${start}–${end} of ${total} matching events`
    : "0 events matching filters";

  const body = $("eventsTable");
  body.replaceChildren();
  if (!state.events.length) {
    showTableMessage("eventsTable", 7, "No network events match the current filters.");
    return;
  }

  state.events.forEach((ev) => {
    const tr = document.createElement("tr");

    const idTd = document.createElement("td");
    idTd.textContent = `#${ev.id}`;

    const typeTd = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "event-badge";
    badge.textContent = ev.event_type || "EVENT";
    typeTd.appendChild(badge);

    const srcTd = createIpCell(ev.source_ip);

    const dstTd = createIpCell(ev.destination_ip);

    const descTd = document.createElement("td");
    descTd.className = "cell-wrap";
    descTd.textContent = ev.description || "—";

    const capTd = document.createElement("td");
    capTd.textContent = ev.capture_id ? `#${ev.capture_id}` : "Legacy";

    const timeTd = document.createElement("td");
    timeTd.textContent = formatTime(ev.timestamp);

    tr.append(idTd, typeTd, srcTd, dstTd, descTd, capTd, timeTd);
    body.appendChild(tr);
  });
}

function renderCaptures() {
  $("capturesTotalBadge").textContent = formatNumber(state.captures.length);

  const latest = state.captures[0];
  const latestBadge = $("capLatestBadge");
  if (!latest) {
    $("capLatestTitle").textContent = "No capture sessions recorded";
    latestBadge.className = "status-badge status-unknown";
    $("capLatestStatus").textContent = "NONE";
    ["capLatestId", "capLatestInterface", "capLatestFile", "capLatestStart", "capLatestEnd", "capLatestDuration", "capLatestPackets", "capLatestBytes"]
      .forEach((id) => { $(id).textContent = "—"; });
  } else {
    $("capLatestTitle").textContent = `Session #${latest.id} · ${latest.interface}`;
    latestBadge.className = `status-badge ${statusClassFor(latest.status)}`;
    $("capLatestStatus").textContent = latest.status;
    $("capLatestId").textContent = `#${latest.id}`;
    $("capLatestInterface").textContent = latest.interface || "—";
    $("capLatestFile").textContent = latest.capture_filename || latest.capture_file || "—";
    $("capLatestFile").title = latest.capture_file || "";
    $("capLatestStart").textContent = formatTime(latest.started_at);
    $("capLatestEnd").textContent = latest.ended_at ? formatTime(latest.ended_at) : (latest.status === "RUNNING" ? "Active…" : "—");
    $("capLatestDuration").textContent = formatDuration(latest.duration_seconds);
    $("capLatestPackets").textContent = formatNumber(latest.packet_count || latest.recorded_packets);
    $("capLatestBytes").textContent = formatBytes(latest.total_bytes || latest.recorded_bytes);
  }

  const body = $("capturesTable");
  body.replaceChildren();
  if (!state.captures.length) {
    showTableMessage("capturesTable", 12, "No capture sessions recorded in SQLite yet.");
    return;
  }

  state.captures.forEach((cap) => {
    const tr = document.createElement("tr");

    const idTd = document.createElement("td");
    idTd.textContent = `#${cap.id}`;

    const statusTd = document.createElement("td");
    statusTd.appendChild(buildStatusBadge(cap.status));

    const ifaceTd = document.createElement("td");
    ifaceTd.textContent = cap.interface || "—";

    const fileTd = document.createElement("td");
    fileTd.className = "mono-truncate";
    fileTd.style.maxWidth = "220px";
    fileTd.textContent = cap.capture_filename || cap.capture_file || "—";
    fileTd.title = cap.capture_file || "";

    const startTd = document.createElement("td");
    startTd.textContent = formatTime(cap.started_at);

    const endTd = document.createElement("td");
    endTd.textContent = cap.ended_at ? formatTime(cap.ended_at) : (cap.status === "RUNNING" ? "Active…" : "—");

    const durTd = document.createElement("td");
    durTd.textContent = formatDuration(cap.duration_seconds);

    const pktTd = document.createElement("td");
    const pkts = cap.packet_count > 0 ? cap.packet_count : cap.recorded_packets;
    pktTd.textContent = formatNumber(pkts);
    if (cap.packet_count === 0 && cap.recorded_packets > 0) {
      pktTd.title = "Recovered from traffic_summaries (session was not finalized cleanly)";
    }

    const bytesTd = document.createElement("td");
    const bytes = cap.total_bytes > 0 ? cap.total_bytes : cap.recorded_bytes;
    bytesTd.textContent = formatBytes(bytes);

    const alertsTd = document.createElement("td");
    alertsTd.textContent = formatNumber(cap.alert_count);

    const eventsTd = document.createElement("td");
    eventsTd.textContent = formatNumber(cap.event_count);

    const actTd = document.createElement("td");
    const group = document.createElement("div");
    group.className = "action-group";

    const inspectBtn = document.createElement("button");
    inspectBtn.type = "button";
    inspectBtn.className = "btn btn-quiet btn-sm";
    inspectBtn.textContent = "Inspect";
    inspectBtn.addEventListener("click", () => inspectCaptureSession(cap.id));

    const scopeBtn = document.createElement("button");
    scopeBtn.type = "button";
    scopeBtn.className = "btn btn-primary btn-sm";
    scopeBtn.textContent = "Scope View";
    scopeBtn.addEventListener("click", () => {
      state.scope = String(cap.id);
      state.eventsOffset = 0;
      loadDashboard();
      switchSection("overview");
    });

    group.append(inspectBtn, scopeBtn);
    actTd.appendChild(group);

    tr.append(idTd, statusTd, ifaceTd, fileTd, startTd, endTd, durTd, pktTd, bytesTd, alertsTd, eventsTd, actTd);
    body.appendChild(tr);
  });
}

async function inspectCaptureSession(captureId) {
  state.inspectedCaptureId = captureId;
  const inspector = $("captureInspector");
  const body = $("inspectorBody");
  inspector.hidden = false;
  $("inspectorTitle").textContent = `Session #${captureId} Details`;
  body.textContent = "Loading session details…";

  try {
    const res = await fetchAPI(`/api/captures/${captureId}`);
    const s = res.data;
    $("inspectorScopeBtn").onclick = () => {
      state.scope = String(s.id);
      state.eventsOffset = 0;
      loadDashboard();
      switchSection("overview");
    };

    const grid = document.createElement("div");
    grid.className = "inspector-grid";
    const meta = [
      ["Session ID", `#${s.id}`],
      ["Status", s.status],
      ["Interface", s.interface],
      ["Duration", formatDuration(s.duration_seconds)],
      ["Session Packets", formatNumber(s.packet_count || s.recorded_packets)],
      ["Session Bytes", formatBytes(s.total_bytes || s.recorded_bytes)],
      ["Alerts", formatNumber(s.alert_count)],
      ["Events", formatNumber(s.event_count)],
      ["PCAPNG Path", s.capture_file || "—"],
    ];
    meta.forEach(([label, val]) => {
      const item = document.createElement("div");
      item.className = "meta-item";
      const lbl = document.createElement("span");
      lbl.className = "meta-label";
      lbl.textContent = label;
      const strong = document.createElement("strong");
      strong.textContent = val;
      strong.style.wordBreak = "break-all";
      item.append(lbl, strong);
      grid.appendChild(item);
    });

    const protoHeading = document.createElement("h3");
    protoHeading.textContent = "Recorded Protocols";
    protoHeading.style.margin = "4px 0 0";
    protoHeading.style.fontSize = "13px";

    const tableWrap = document.createElement("div");
    tableWrap.className = "table-scroll";
    const table = document.createElement("table");
    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    ["PROTOCOL", "PACKETS", "BYTES", "TIMESTAMP"].forEach((h) => {
      const th = document.createElement("th");
      th.textContent = h;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    const tbody = document.createElement("tbody");

    if (!s.protocols || !s.protocols.length) {
      const emptyTr = document.createElement("tr");
      const emptyTd = document.createElement("td");
      emptyTd.colSpan = 4;
      emptyTd.className = "empty-cell";
      emptyTd.textContent = "No protocol records saved for this session.";
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
    } else {
      s.protocols.forEach((p) => {
        const tr = document.createElement("tr");
        [p.protocol, formatNumber(p.packet_count), formatBytes(p.total_bytes), formatTime(p.timestamp)].forEach((v) => {
          const td = document.createElement("td");
          td.textContent = v;
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    table.append(thead, tbody);
    tableWrap.appendChild(table);

    // Session Alerts table (with Source IP and Destination IP)
    const alertsHeading = document.createElement("h3");
    alertsHeading.textContent = "Session Security Alerts";
    alertsHeading.style.margin = "8px 0 0";
    alertsHeading.style.fontSize = "13px";

    const alertsWrap = document.createElement("div");
    alertsWrap.className = "table-scroll";
    const alertsTable = document.createElement("table");
    const alertsThead = document.createElement("thead");
    const alertsHeadRow = document.createElement("tr");
    ["ID", "ALERT TYPE", "SEVERITY", "DETECTOR", "SOURCE IP", "DESTINATION IP", "TIMESTAMP"].forEach((h) => {
      const th = document.createElement("th");
      th.textContent = h;
      alertsHeadRow.appendChild(th);
    });
    alertsThead.appendChild(alertsHeadRow);
    const alertsTbody = document.createElement("tbody");

    if (!s.alerts || !s.alerts.length) {
      const emptyTr = document.createElement("tr");
      const emptyTd = document.createElement("td");
      emptyTd.colSpan = 7;
      emptyTd.className = "empty-cell";
      emptyTd.textContent = "No security alerts recorded for this session.";
      emptyTr.appendChild(emptyTd);
      alertsTbody.appendChild(emptyTr);
    } else {
      s.alerts.forEach((a) => {
        const tr = document.createElement("tr");
        const idTd = document.createElement("td");
        idTd.textContent = `#${a.id}`;
        const typeTd = document.createElement("td");
        typeTd.textContent = a.alert_type || "UNKNOWN_ALERT";
        const sevTd = document.createElement("td");
        const sevBadge = document.createElement("span");
        sevBadge.className = `severity ${severityClassFor(a.severity)}`;
        sevBadge.textContent = a.severity || "UNKNOWN";
        sevTd.appendChild(sevBadge);
        const detTd = document.createElement("td");
        detTd.textContent = a.detector || "Legacy / Unspecified";
        const srcTd = createIpCell(a.source_ip);
        const dstTd = createIpCell(a.destination_ip);
        const timeTd = document.createElement("td");
        timeTd.textContent = formatTime(a.timestamp);
        tr.append(idTd, typeTd, sevTd, detTd, srcTd, dstTd, timeTd);
        alertsTbody.appendChild(tr);
      });
    }
    alertsTable.append(alertsThead, alertsTbody);
    alertsWrap.appendChild(alertsTable);

    // Recent Session Events table (with Source IP and Destination IP)
    const eventsHeading = document.createElement("h3");
    eventsHeading.textContent = "Recent Session Events";
    eventsHeading.style.margin = "8px 0 0";
    eventsHeading.style.fontSize = "13px";

    const eventsWrap = document.createElement("div");
    eventsWrap.className = "table-scroll";
    const eventsTable = document.createElement("table");
    const eventsThead = document.createElement("thead");
    const eventsHeadRow = document.createElement("tr");
    ["EVENT ID", "EVENT TYPE", "SOURCE IP", "DESTINATION IP", "DESCRIPTION", "TIMESTAMP"].forEach((h) => {
      const th = document.createElement("th");
      th.textContent = h;
      eventsHeadRow.appendChild(th);
    });
    eventsThead.appendChild(eventsHeadRow);
    const eventsTbody = document.createElement("tbody");

    if (!s.events || !s.events.length) {
      const emptyTr = document.createElement("tr");
      const emptyTd = document.createElement("td");
      emptyTd.colSpan = 6;
      emptyTd.className = "empty-cell";
      emptyTd.textContent = "No events recorded for this session.";
      emptyTr.appendChild(emptyTd);
      eventsTbody.appendChild(emptyTr);
    } else {
      s.events.slice(0, 15).forEach((ev) => {
        const tr = document.createElement("tr");
        const idTd = document.createElement("td");
        idTd.textContent = `#${ev.id}`;
        const typeTd = document.createElement("td");
        const badge = document.createElement("span");
        badge.className = "event-badge";
        badge.textContent = ev.event_type || "EVENT";
        typeTd.appendChild(badge);
        const srcTd = createIpCell(ev.source_ip);
        const dstTd = createIpCell(ev.destination_ip);
        const descTd = document.createElement("td");
        descTd.className = "cell-wrap";
        descTd.textContent = ev.description || "—";
        const timeTd = document.createElement("td");
        timeTd.textContent = formatTime(ev.timestamp);
        tr.append(idTd, typeTd, srcTd, dstTd, descTd, timeTd);
        eventsTbody.appendChild(tr);
      });
    }
    eventsTable.append(eventsThead, eventsTbody);
    eventsWrap.appendChild(eventsTable);

    body.replaceChildren(grid, protoHeading, tableWrap, alertsHeading, alertsWrap, eventsHeading, eventsWrap);
  } catch (err) {
    body.textContent = `Could not load session #${captureId}: ${err.message}`;
  }
}

async function loadEventsOnly() {
  try {
    const limit = Number($("eventLimitSelect").value) || 50;
    const eventQuery = buildQuery({
      capture_id: state.scope,
      limit,
      offset: state.eventsOffset,
      event_type: $("eventTypeFilter").value,
      search: $("eventSearch").value.trim(),
      has_destination: $("eventHasDstToggle").checked ? "true" : "",
      order: $("eventOrderSelect").value,
    });
    const eventsRes = await fetchAPI(`/api/events${eventQuery}`);
    state.events = Array.isArray(eventsRes.data) ? eventsRes.data : [];
    state.eventsTotal = Number(eventsRes.total_count ?? state.events.length);
    renderEvents();
  } catch (err) {
    showErrorBanner(`Failed to load events: ${err.message}`);
  }
}

async function loadDashboard() {
  if (state.isRefreshing) return;
  state.isRefreshing = true;

  const refreshBtn = $("refreshBtn");
  refreshBtn.disabled = true;
  refreshBtn.textContent = "Refreshing…";

  try {
    const scopeParam = state.scope;
    const scopeQuery = buildQuery({ capture_id: scopeParam });
    const limit = Number($("eventLimitSelect").value) || 50;
    const eventsQuery = buildQuery({
      capture_id: scopeParam,
      limit,
      offset: state.eventsOffset,
      event_type: $("eventTypeFilter").value,
      search: $("eventSearch").value.trim(),
      has_destination: $("eventHasDstToggle").checked ? "true" : "",
      order: $("eventOrderSelect").value,
    });

    const [capturesRes, summaryRes, hostsRes, trafficRes, alertsRes, eventsRes] = await Promise.all([
      fetchAPI("/api/captures"),
      fetchAPI(`/api/summary${scopeQuery}`),
      fetchAPI("/api/hosts"),
      fetchAPI(`/api/traffic${scopeQuery}`),
      fetchAPI(`/api/alerts${scopeQuery}`),
      fetchAPI(`/api/events${eventsQuery}`),
    ]);

    state.captures = Array.isArray(capturesRes.data) ? capturesRes.data : [];
    syncScopeSelect();

    state.summary = summaryRes.data || {};
    state.hosts = Array.isArray(hostsRes.data) ? hostsRes.data : [];
    state.traffic = Array.isArray(trafficRes.data) ? trafficRes.data : [];
    state.trafficSummary = trafficRes.summary || null;
    state.alerts = Array.isArray(alertsRes.data) ? alertsRes.data : [];
    state.events = Array.isArray(eventsRes.data) ? eventsRes.data : [];
    state.eventsTotal = Number(eventsRes.total_count ?? state.events.length);

    renderOverview();
    renderHosts();
    renderTraffic();
    renderAlerts();
    renderEvents();
    renderCaptures();

    if (state.inspectedCaptureId && !$("captureInspector").hidden) {
      inspectCaptureSession(state.inspectedCaptureId);
    }

    $("lastUpdated").textContent = new Date().toLocaleString();
    setApiStatus(true, "Flask API connected");
    showErrorBanner("");
  } catch (error) {
    console.error("Dashboard refresh failed:", error);
    setApiStatus(false, "API unavailable");
    showErrorBanner(`Unable to refresh dashboard data: ${error.message}`);
  } finally {
    state.isRefreshing = false;
    refreshBtn.disabled = false;
    refreshBtn.innerHTML = '<span aria-hidden="true">↻</span> Refresh';
  }
}

function configureAutoRefresh() {
  if (state.refreshTimer) clearInterval(state.refreshTimer);
  state.refreshTimer = null;
  if (state.autoRefresh) {
    state.refreshTimer = setInterval(loadDashboard, 5000);
  }
  $("autoRefreshBtn").textContent = "Auto-refresh: " + (state.autoRefresh ? "ON" : "OFF");
}

document.addEventListener("DOMContentLoaded", () => {
  // Navigation handling
  document.querySelectorAll("[data-nav]").forEach((el) => {
    el.addEventListener("click", (e) => {
      e.preventDefault();
      switchSection(el.dataset.nav);
    });
  });

  window.addEventListener("hashchange", () => {
    const hash = window.location.hash.replace(/^#/, "");
    if (SECTIONS.includes(hash)) switchSection(hash, false);
  });

  const initialHash = window.location.hash.replace(/^#/, "");
  if (SECTIONS.includes(initialHash)) {
    switchSection(initialHash, false);
  }

  // Topbar controls
  $("refreshBtn").addEventListener("click", loadDashboard);
  $("autoRefreshBtn").addEventListener("click", () => {
    state.autoRefresh = !state.autoRefresh;
    configureAutoRefresh();
  });
  $("sessionScopeSelect").addEventListener("change", (e) => {
    state.scope = e.target.value;
    state.eventsOffset = 0;
    loadDashboard();
  });

  // Hosts controls
  ["hostSearch", "hostClassFilter", "hostSortBy", "hostSortOrder", "hostPageSize"].forEach((id) => {
    $(id).addEventListener(id === "hostSearch" ? "input" : "change", () => {
      state.hostsPage = 1;
      renderHosts();
    });
  });
  $("hostsPrevBtn").addEventListener("click", () => {
    if (state.hostsPage > 1) {
      state.hostsPage -= 1;
      renderHosts();
    }
  });
  $("hostsNextBtn").addEventListener("click", () => {
    state.hostsPage += 1;
    renderHosts();
  });

  // Alerts controls
  ["alertSourceSearch", "alertSeverityFilter", "alertTypeFilter", "alertDetectorFilter"].forEach((id) => {
    $(id).addEventListener(id === "alertSourceSearch" ? "input" : "change", renderAlerts);
  });

  // Events controls
  $("eventSearch").addEventListener("input", () => {
    state.eventsOffset = 0;
    loadEventsOnly();
  });
  ["eventTypeFilter", "eventOrderSelect", "eventLimitSelect", "eventHasDstToggle"].forEach((id) => {
    $(id).addEventListener("change", () => {
      state.eventsOffset = 0;
      loadEventsOnly();
    });
  });
  $("eventsPrevBtn").addEventListener("click", () => {
    const limit = Number($("eventLimitSelect").value) || 50;
    state.eventsOffset = Math.max(0, state.eventsOffset - limit);
    loadEventsOnly();
  });
  $("eventsNextBtn").addEventListener("click", () => {
    const limit = Number($("eventLimitSelect").value) || 50;
    state.eventsOffset += limit;
    loadEventsOnly();
  });

  // Capture inspector close
  $("inspectorCloseBtn").addEventListener("click", () => {
    $("captureInspector").hidden = true;
    state.inspectedCaptureId = null;
  });

  loadDashboard();
  configureAutoRefresh();
});
