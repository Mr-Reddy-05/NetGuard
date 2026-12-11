import json
import sqlite3
from pathlib import Path

import database.db as db_module
from alert_engine import AlertEngine
from backend import app as backend_app
from database.live_writer import LiveDatabaseWriter
from dns_monitor import DNSMonitor
from host_monitor import HostMonitor
from port_scan_detector import PortScanDetector


def _use_temp_db(monkeypatch, tmp_path):
    temp_db = tmp_path / "test_netguard.db"
    monkeypatch.setattr(db_module, "DB_PATH", temp_db)
    backend_app._initialized_paths.clear()
    db_module.initialize_database(quiet=True)
    return temp_db


def test_empty_database_endpoints(monkeypatch, tmp_path):
    _use_temp_db(monkeypatch, tmp_path)
    client = backend_app.app.test_client()

    home = client.get("/")
    assert home.status_code == 200
    assert "/api/captures" in home.get_json()["endpoints"]

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert b"NetGuard" in dashboard.data

    summary = client.get("/api/summary")
    assert summary.status_code == 200
    s_data = summary.get_json()["data"]
    assert s_data["total_packets"] == 0
    assert s_data["total_bytes"] == 0
    assert s_data["average_packet_size"] == 0.0
    assert s_data["total_hosts"] == 0
    assert s_data["total_alerts"] == 0
    assert s_data["total_events"] == 0
    assert s_data["capture_status"] == "NO_CAPTURE"
    assert s_data["current_session"] is None

    for endpoint in ("/api/hosts", "/api/traffic", "/api/alerts", "/api/events", "/api/captures"):
        resp = client.get(endpoint)
        assert resp.status_code == 200
        payload = resp.get_json()
        assert payload["success"] is True
        assert payload["count"] == 0
        assert payload["data"] == []


def test_live_writer_commits_during_capture_before_finish(monkeypatch, tmp_path):
    temp_db = _use_temp_db(monkeypatch, tmp_path)
    host_monitor = HostMonitor()
    writer = LiveDatabaseWriter(
        interface="eth0",
        capture_file=tmp_path / "live.pcapng",
        flush_every=10,
    )

    packet = {
        "timestamp": 1700000000.0,
        "src_ip": "10.0.0.5",
        "dst_ip": "8.8.8.8",
        "protocol": "DNS",
        "length": 120,
        "eth_src": "aa:bb:cc:dd:ee:ff",
        "eth_dst": "11:22:33:44:55:66",
    }
    host_monitor.process_packet(packet)
    writer.record_packet(packet, host_monitor)

    writer.save_alert({
        "alert_type": "DNS_HIGH_QUERY_FREQUENCY",
        "severity": "MEDIUM",
        "source_ip": "10.0.0.5",
        "destination_ip": None,
        "timestamp": 1700000001.0,
        "detector": "DNSMonitor",
        "description": "High DNS query frequency.",
        "evidence": {"domain": "example.com", "query_count": 25},
    })

    # Query from an independent SQLite connection BEFORE finish() is called
    conn = sqlite3.connect(temp_db)
    conn.row_factory = sqlite3.Row
    try:
        session = dict(conn.execute("SELECT * FROM capture_sessions WHERE id = ?", (writer.capture_id,)).fetchone())
        assert session["status"] == "RUNNING"
        assert session["packet_count"] == 1
        assert session["total_bytes"] == 120

        traffic = conn.execute("SELECT * FROM traffic_summaries WHERE capture_id = ?", (writer.capture_id,)).fetchall()
        assert len(traffic) == 1
        assert traffic[0]["protocol"] == "DNS"
        assert traffic[0]["packet_count"] == 1

        alerts = conn.execute("SELECT * FROM alerts WHERE capture_id = ?", (writer.capture_id,)).fetchall()
        assert len(alerts) == 1
        assert json.loads(alerts[0]["evidence"])["domain"] == "example.com"
    finally:
        conn.close()

    writer.finish(host_monitor, status="COMPLETED")

    client = backend_app.app.test_client()
    captures = client.get("/api/captures").get_json()["data"]
    assert len(captures) == 1
    assert captures[0]["status"] == "COMPLETED"
    assert captures[0]["packet_count"] == 1
    assert captures[0]["alert_count"] == 1


def test_api_filtering_and_validation(monkeypatch, tmp_path):
    _use_temp_db(monkeypatch, tmp_path)
    hm1 = HostMonitor()
    w1 = LiveDatabaseWriter("wlo1", tmp_path / "c1.pcapng", flush_every=1)
    p1 = {"timestamp": 1700000100.0, "src_ip": "192.168.1.5", "dst_ip": "1.1.1.1", "protocol": "TCP", "length": 100}
    hm1.process_packet(p1)
    w1.record_packet(p1, hm1)
    w1.finish(hm1, status="COMPLETED")

    hm2 = HostMonitor()
    w2 = LiveDatabaseWriter("wlo1", tmp_path / "c2.pcapng", flush_every=1)
    p2 = {"timestamp": 1700000200.0, "src_ip": "192.168.1.6", "dst_ip": "8.8.4.4", "protocol": "UDP", "length": 200}
    hm2.process_packet(p2)
    w2.record_packet(p2, hm2)
    w2.finish(hm2, status="COMPLETED")

    client = backend_app.app.test_client()

    # Session isolation via capture_id
    s1 = client.get(f"/api/summary?capture_id={w1.capture_id}").get_json()["data"]
    assert s1["total_packets"] == 1
    assert s1["total_bytes"] == 100

    s_latest = client.get("/api/summary?capture_id=latest").get_json()["data"]
    assert s_latest["capture_id"] == w2.capture_id
    assert s_latest["total_packets"] == 1
    assert s_latest["total_bytes"] == 200

    t2 = client.get(f"/api/traffic?capture_id={w2.capture_id}").get_json()
    assert t2["count"] == 1
    assert t2["data"][0]["protocol"] == "UDP"

    # Validation checks
    assert client.get("/api/events?limit=0").status_code == 400
    assert client.get("/api/events?limit=101").status_code == 400
    assert client.get("/api/summary?capture_id=abc").status_code == 400
    assert client.get("/api/summary?capture_id=9999").status_code == 404
    assert client.get("/api/captures/9999").status_code == 404


def test_destination_ip_pipeline_ipv4_ipv6_and_none(monkeypatch, tmp_path):
    _use_temp_db(monkeypatch, tmp_path)
    hm = HostMonitor()
    writer = LiveDatabaseWriter("wlo1", tmp_path / "dst.pcapng", flush_every=1)
    engine = AlertEngine(cooldown=0)
    dns = DNSMonitor(time_window=60, frequency_threshold=2, long_name_threshold=30, alert_cooldown=0)
    scanner = PortScanDetector(time_window=10, threshold=2)

    # 1. IPv4 DNS query with destination_ip -> should preserve 8.8.8.8
    for i in range(2):
        pkt = {
            "timestamp": 1700000300.0 + i,
            "src_ip": "192.168.1.50",
            "dst_ip": "8.8.8.8",
            "protocol": "DNS",
            "length": 90,
            "dns_query_name": "telemetry.example.org",
            "dns_is_response": "0",
        }
        hm.process_packet(pkt)
        writer.record_packet(pkt, hm)
        for alert in dns.process_packet(pkt):
            norm = engine.process_alert("DNSMonitor", alert)
            if norm:
                writer.save_alert(norm)

    # 2. IPv6 long DNS query with destination_ip -> should preserve IPv6 resolver address
    ipv6_pkt = {
        "timestamp": 1700000310.0,
        "src_ip": "fe80::1",
        "dst_ip": "2001:4860:4860::8888",
        "protocol": "DNS",
        "length": 140,
        "dns_query_name": "a-very-long-subdomain-name.example.net",
        "dns_is_response": "False",
    }
    hm.process_packet(ipv6_pkt)
    writer.record_packet(ipv6_pkt, hm)
    for alert in dns.process_packet(ipv6_pkt):
        norm = engine.process_alert("DNSMonitor", alert)
        if norm:
            writer.save_alert(norm)

    # 3. Port scan with IPv4 destination_ip
    for port in (22, 80):
        scan_pkt = {
            "timestamp": 1700000320.0,
            "src_ip": "10.0.0.10",
            "dst_ip": "10.0.0.20",
            "protocol": "TCP",
            "tcp_dst": str(port),
            "tcp_syn": "1",
            "tcp_ack": "0",
            "length": 60,
        }
        hm.process_packet(scan_pkt)
        writer.record_packet(scan_pkt, hm)
        scan_alert = scanner.process_packet(scan_pkt)
        if scan_alert:
            norm = engine.process_alert("PortScanDetector", scan_alert)
            if norm:
                writer.save_alert(norm)

    writer.finish(hm, status="COMPLETED")

    client = backend_app.app.test_client()

    alerts_payload = client.get(f"/api/alerts?capture_id={writer.capture_id}").get_json()
    assert alerts_payload["count"] == 3
    by_type = {a["alert_type"]: a for a in alerts_payload["data"]}
    assert by_type["DNS_HIGH_QUERY_FREQUENCY"]["source_ip"] == "192.168.1.50"
    assert by_type["DNS_HIGH_QUERY_FREQUENCY"]["destination_ip"] == "8.8.8.8"
    assert by_type["DNS_LONG_QUERY_NAME"]["source_ip"] == "fe80::1"
    assert by_type["DNS_LONG_QUERY_NAME"]["destination_ip"] == "2001:4860:4860::8888"
    assert by_type["POSSIBLE_PORT_SCAN"]["source_ip"] == "10.0.0.10"
    assert by_type["POSSIBLE_PORT_SCAN"]["destination_ip"] == "10.0.0.20"

    # Destination IP filter on /api/alerts
    filtered_alerts = client.get("/api/alerts?destination_ip=2001:4860").get_json()
    assert filtered_alerts["count"] == 1
    assert filtered_alerts["data"][0]["alert_type"] == "DNS_LONG_QUERY_NAME"

    # Events keep destination_ip for alerts and CONNECTION_OBSERVED flows, and None for HOST_OBSERVED
    events_payload = client.get(f"/api/events?capture_id={writer.capture_id}&limit=50").get_json()
    host_events = [e for e in events_payload["data"] if e["event_type"] == "HOST_OBSERVED"]
    assert len(host_events) >= 1
    assert all(e["destination_ip"] is None for e in host_events)
    conn_events = [e for e in events_payload["data"] if e["event_type"] == "CONNECTION_OBSERVED"]
    assert {(e["source_ip"], e["destination_ip"]) for e in conn_events} == {
        ("192.168.1.50", "8.8.8.8"),
        ("fe80::1", "2001:4860:4860::8888"),
        ("10.0.0.10", "10.0.0.20"),
    }
    dst_only = client.get(f"/api/events?capture_id={writer.capture_id}&has_destination=true&limit=50").get_json()
    assert dst_only["count"] == 6
    assert all(e["destination_ip"] for e in dst_only["data"])
    scan_events = [e for e in events_payload["data"] if e["event_type"] == "POSSIBLE_PORT_SCAN"]
    assert len(scan_events) == 1
    assert scan_events[0]["source_ip"] == "10.0.0.10"
    assert scan_events[0]["destination_ip"] == "10.0.0.20"

    # Capture detail includes both alerts and events
    cap_detail = client.get(f"/api/captures/{writer.capture_id}").get_json()["data"]
    assert len(cap_detail["alerts"]) == 3
    assert len(cap_detail["events"]) >= 4
