
// NetGuard Dashboard JavaScript

let trafficChart = null;
let protocolChart = null;

// Format bytes into readable values
function formatBytes(bytes) {
    if (bytes < 1024) return bytes + " B";
    if (bytes < 1024 * 1024)
        return (bytes / 1024).toFixed(2) + " KB";

    if (bytes < 1024 * 1024 * 1024)
        return (bytes / (1024 * 1024)).toFixed(2) + " MB";

    return (bytes / (1024 * 1024 * 1024)).toFixed(2) + " GB";
}

// Fetch data from Flask APIs
async function fetchAPI(endpoint) {
    const response = await fetch(endpoint);

    if (!response.ok) {
        throw new Error("API error: " + response.status);
    }

    const result = await response.json();

    if (!result.success) {
        throw new Error(result.error || "Unable to fetch data");
    }

    return result.data;
}

// 1. Dashboard Summary
async function loadSummary() {
    try {
        const data = await fetchAPI("/api/summary");

        document.getElementById("totalPackets").textContent =
            Number(data.total_packets).toLocaleString();

        document.getElementById("totalHosts").textContent =
            Number(data.total_hosts).toLocaleString();

        document.getElementById("totalBytes").textContent =
            formatBytes(Number(data.total_bytes));

        document.getElementById("totalAlerts").textContent =
            Number(data.total_alerts).toLocaleString();

    } catch (error) {
        console.error("Summary Error:", error);
    }
}

// 2. Observed Hosts
async function loadHosts() {
    const table = document.getElementById("hostsTable");

    try {
        table.innerHTML = "";

        const hosts = await fetchAPI("/api/hosts");

        if (hosts.length === 0) {
            table.innerHTML =
                '<tr><td colspan="3">No hosts found</td></tr>';
            return;
        }

        hosts.forEach(host => {
            const row = document.createElement("tr");

            [host.ip_address, host.first_seen, host.last_seen]
                .forEach(value => {
                    const cell = document.createElement("td");
                    cell.textContent = value ?? "-";
                    row.appendChild(cell);
                });

            table.appendChild(row);
        });

    } catch (error) {
        console.error("Hosts Error:", error);
        table.innerHTML =
            '<tr><td colspan="3">Unable to load hosts</td></tr>';
    }
}

// 3. Traffic Over Time Chart
async function loadTrafficChart() {
    try {
        const traffic = await fetchAPI("/api/traffic");

        const sortedTraffic = [...traffic].reverse();

        const labels = sortedTraffic.map(item =>
            item.timestamp
        );

        const packetData = sortedTraffic.map(item =>
            Number(item.packet_count)
        );

        const ctx = document
            .getElementById("trafficChart")
            .getContext("2d");

        if (trafficChart) {
            trafficChart.destroy();
        }

        trafficChart = new Chart(ctx, {
            type: "line",

            data: {
                labels: labels,

                datasets: [{
                    label: "Packets",
                    data: packetData,
                    borderColor: "#0ea5e9",
                    backgroundColor: "rgba(14,165,233,0.15)",
                    fill: true,
                    tension: 0.4
                }]
            },

            options: {
                responsive: true,
                maintainAspectRatio: true,

                plugins: {
                    legend: {
                        display: true
                    }
                },

                scales: {
                    y: {
                        beginAtZero: true
                    }
                }
            }
        });

    } catch (error) {
        console.error("Traffic Chart Error:", error);
    }
}

// 4. Protocol Distribution Chart
async function loadProtocolChart() {
    try {
        const traffic = await fetchAPI("/api/traffic");

        const protocolCounts = {};

        traffic.forEach(item => {
            const protocol = item.protocol;

            protocolCounts[protocol] =
                (protocolCounts[protocol] || 0) +
                Number(item.packet_count);
        });

        const labels = Object.keys(protocolCounts);
        const values = Object.values(protocolCounts);

        const ctx = document
            .getElementById("protocolChart")
            .getContext("2d");

        if (protocolChart) {
            protocolChart.destroy();
        }

        protocolChart = new Chart(ctx, {
            type: "doughnut",

            data: {
                labels: labels,

                datasets: [{
                    data: values,
                    backgroundColor: [
                        "#0ea5e9",
                        "#22c55e",
                        "#f59e0b",
                        "#ef4444",
                        "#8b5cf6",
                        "#64748b"
                    ]
                }]
            },

            options: {
                responsive: true,
                maintainAspectRatio: true
            }
        });

    } catch (error) {
        console.error("Protocol Chart Error:", error);
    }
}

// 5. Security Alerts
async function loadAlerts() {
    const table = document.getElementById("alertsTable");

    try {
        table.innerHTML = "";

        const alerts = await fetchAPI("/api/alerts");

        if (alerts.length === 0) {
            table.innerHTML =
                '<tr><td colspan="3">No security alerts found</td></tr>';
            return;
        }

        alerts.forEach(alert => {
            const row = document.createElement("tr");

            [
                alert.alert_type,
                alert.severity,
                alert.timestamp
            ].forEach(value => {
                const cell = document.createElement("td");
                cell.textContent = value ?? "-";
                row.appendChild(cell);
            });

            table.appendChild(row);
        });

    } catch (error) {
        console.error("Alerts Error:", error);
        table.innerHTML =
            '<tr><td colspan="3">Unable to load alerts</td></tr>';
    }
}

// Load all dashboard information
async function loadDashboard() {
    await Promise.all([
        loadSummary(),
        loadHosts(),
        loadTrafficChart(),
        loadProtocolChart(),
        loadAlerts()
    ]);
}

// Initial dashboard loading
document.addEventListener("DOMContentLoaded", () => {
    loadDashboard();

    // Refresh dashboard every 30 seconds
    setInterval(loadDashboard, 30000);
});
