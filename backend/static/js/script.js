let trafficChart = null;
let protocolChart = null;
let refreshTimer = null;
let autoRefreshEnabled = true;
let latestHosts = [];
let latestAlerts = [];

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

async function fetchAPI(endpoint) {
  const response = await fetch(endpoint, { headers: { "Accept": "application/json" } });
  let result;
  try { result = await response.json(); }
  catch { throw new Error("The API returned an invalid response."); }
  if (!response.ok || !result.success) {
    throw new Error(result.error || "API request failed (" + response.status + ").");
  }
  return result.data;
}

function setApiStatus(online, message) {
  $("apiStatus").textContent = message;
  $("sidebarApiStatus").textContent = online ? "ONLINE" : "OFFLINE";
  $("sidebarApiStatus").style.color = online ? "var(--green)" : "var(--red)";
  $("apiDot").style.background = online ? "var(--green)" : "var(--red)";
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

function renderHosts() {
  const query = $("hostSearch").value.trim().toLowerCase();
  const filtered = latestHosts.filter(host =>
    String(host.ip_address || "").toLowerCase().includes(query)
  );
  const body = $("hostsTable");
  body.replaceChildren();

  if (!filtered.length) {
    showTableMessage("hostsTable", 4, latestHosts.length ? "No hosts match your search." : "No observed hosts recorded yet.");
  } else {
    filtered.forEach(host => {
      const row = document.createElement("tr");
      const ip = document.createElement("td");
      ip.className = "ip-text";
      ip.textContent = host.ip_address || "—";
      row.appendChild(ip);
      [formatNumber(host.packet_count), formatTime(host.first_seen), formatTime(host.last_seen)].forEach(value => {
        const cell = document.createElement("td");
        cell.textContent = value;
        row.appendChild(cell);
      });
      body.appendChild(row);
    });
  }
  $("hostsCount").textContent = filtered.length + " shown · " + latestHosts.length + " total observed hosts";
}

function renderAlerts() {
  const selected = $("severityFilter").value;
  const filtered = latestAlerts.filter(alert =>
    selected === "all" || String(alert.severity || "").toLowerCase() === selected
  );
  const body = $("alertsTable");
  body.replaceChildren();

  if (!filtered.length) {
    showTableMessage("alertsTable", 4, latestAlerts.length ? "No alerts match this severity." : "No security alerts recorded.");
    return;
  }

  filtered.slice(0, 50).forEach(alert => {
    const row = document.createElement("tr");
    const type = document.createElement("td");
    type.textContent = alert.alert_type || alert.description || "Security alert";
    row.appendChild(type);

    const severityCell = document.createElement("td");
    const badge = document.createElement("span");
    const severity = String(alert.severity || "unknown").toLowerCase();
    badge.className = "severity severity-" + (["critical", "high", "medium", "low"].includes(severity) ? severity : "unknown");
    badge.textContent = severity;
    severityCell.appendChild(badge);
    row.appendChild(severityCell);

    const source = document.createElement("td");
    source.className = "ip-text";
    source.textContent = alert.source_ip || "—";
    row.appendChild(source);

    const time = document.createElement("td");
    time.textContent = formatTime(alert.timestamp);
    row.appendChild(time);
    body.appendChild(row);
  });
}

function renderEvents(events) {
  const body = $("eventsTable");
  body.replaceChildren();
  if (!events.length) {
    showTableMessage("eventsTable", 3, "No monitoring events recorded yet.");
    return;
  }
  events.forEach(event => {
    const row = document.createElement("tr");
    const type = document.createElement("td");
    type.textContent = event.event_type || "Event";
    row.appendChild(type);
    const endpoints = document.createElement("td");
    endpoints.textContent = (event.source_ip || "—") + " → " + (event.destination_ip || "—");
    row.appendChild(endpoints);
    const time = document.createElement("td");
    time.textContent = formatTime(event.timestamp);
    row.appendChild(time);
    body.appendChild(row);
  });
}

function renderTrafficChart(traffic) {
  const sorted = [...traffic].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
  $("trafficEmpty").hidden = sorted.length > 0;
  const labels = sorted.map(item => {
    const date = new Date(item.timestamp);
    return Number.isNaN(date.getTime()) ? item.timestamp : date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
  });
  if (trafficChart) trafficChart.destroy();
  if (!sorted.length) return;

  trafficChart = new Chart($("trafficChart"), {
    type: "line",
    data: {
      labels,
      datasets: [{
        label: "Packets",
        data: sorted.map(item => Number(item.packet_count || 0)),
        borderColor: "#38c9e8",
        backgroundColor: "rgba(56, 201, 232, 0.10)",
        borderWidth: 2,
        pointRadius: 3,
        pointHoverRadius: 5,
        pointBackgroundColor: "#38c9e8",
        fill: true,
        tension: 0.35
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: { labels: { color: "#9aabc1", boxWidth: 9, usePointStyle: true, font: { size: 10 } } },
        tooltip: { backgroundColor: "#0b1422", titleColor: "#e8eef8", bodyColor: "#b9c6d7", borderColor: "#29394e", borderWidth: 1 }
      },
      scales: {
        x: { ticks: { color: "#71829a", maxTicksLimit: 7, font: { size: 9 } }, grid: { color: "rgba(125, 148, 177, .08)" } },
        y: { beginAtZero: true, ticks: { color: "#71829a", precision: 0, font: { size: 9 } }, grid: { color: "rgba(125, 148, 177, .08)" } }
      }
    }
  });
}

function renderProtocolChart(traffic) {
  const counts = {};
  traffic.forEach(item => {
    const name = item.protocol || "Unknown";
    counts[name] = (counts[name] || 0) + Number(item.packet_count || 0);
  });
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  $("protocolEmpty").hidden = entries.length > 0;
  if (protocolChart) protocolChart.destroy();
  if (!entries.length) return;

  protocolChart = new Chart($("protocolChart"), {
    type: "doughnut",
    data: {
      labels: entries.map(entry => entry[0]),
      datasets: [{
        data: entries.map(entry => entry[1]),
        backgroundColor: ["#38c9e8", "#5794ff", "#9b8cff", "#f5b84b", "#35d49a", "#fb7185", "#66809f"],
        borderColor: "#101a2b",
        borderWidth: 3,
        hoverOffset: 5
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "69%",
      plugins: {
        legend: { position: "bottom", labels: { color: "#9aabc1", padding: 13, boxWidth: 8, usePointStyle: true, font: { size: 9 } } },
        tooltip: { backgroundColor: "#0b1422", titleColor: "#e8eef8", bodyColor: "#b9c6d7", borderColor: "#29394e", borderWidth: 1 }
      }
    }
  });
}

async function loadDashboard() {
  $("refreshBtn").disabled = true;
  $("refreshBtn").textContent = "Refreshing…";
  try {
    const [summary, hosts, traffic, alerts, events] = await Promise.all([
      fetchAPI("/api/summary"),
      fetchAPI("/api/hosts"),
      fetchAPI("/api/traffic"),
      fetchAPI("/api/alerts"),
      fetchAPI("/api/events?limit=50")
    ]);

    $("totalPackets").textContent = formatNumber(summary.total_packets);
    $("totalHosts").textContent = formatNumber(summary.total_hosts);
    $("totalBytes").textContent = formatBytes(summary.total_bytes);
    $("totalAlerts").textContent = formatNumber(summary.total_alerts);

    latestHosts = Array.isArray(hosts) ? hosts : [];
    latestAlerts = Array.isArray(alerts) ? alerts : [];
    renderHosts();
    renderAlerts();
    renderEvents(Array.isArray(events) ? events : []);
    renderTrafficChart(Array.isArray(traffic) ? traffic : []);
    renderProtocolChart(Array.isArray(traffic) ? traffic : []);

    $("lastUpdated").textContent = new Date().toLocaleString();
    setApiStatus(true, "Flask API connected");
  } catch (error) {
    console.error("Dashboard refresh failed:", error);
    setApiStatus(false, "API unavailable");
    $("dataNotice").textContent = "Unable to refresh all dashboard data. Check that the Flask server is running and the API/database are accessible. " + error.message;
  } finally {
    $("refreshBtn").disabled = false;
    $("refreshBtn").innerHTML = '<span aria-hidden="true">↻</span> Refresh';
  }
}

function configureAutoRefresh() {
  if (refreshTimer) clearInterval(refreshTimer);
  refreshTimer = null;
  if (autoRefreshEnabled) refreshTimer = setInterval(loadDashboard, 30000);
  $("autoRefreshBtn").textContent = "Auto-refresh: " + (autoRefreshEnabled ? "ON" : "OFF");
}

document.addEventListener("DOMContentLoaded", () => {
  $("refreshBtn").addEventListener("click", loadDashboard);
  $("autoRefreshBtn").addEventListener("click", () => {
    autoRefreshEnabled = !autoRefreshEnabled;
    configureAutoRefresh();
  });
  $("hostSearch").addEventListener("input", renderHosts);
  $("severityFilter").addEventListener("change", renderAlerts);

  document.querySelectorAll(".nav-link").forEach(link => {
    link.addEventListener("click", () => {
      document.querySelectorAll(".nav-link").forEach(item => item.classList.remove("active"));
      link.classList.add("active");
    });
  });

  loadDashboard();
  configureAutoRefresh();
});
