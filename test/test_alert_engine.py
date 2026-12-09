
from alert_engine import AlertEngine


def test_dns_alert_normalization():

    engine = AlertEngine()

    alert = {
        "rule_name": "DNS_HIGH_QUERY_FREQUENCY",
        "source_ip": "10.10.19.24",
        "domain": "example.com",
        "query_count": 25,
        "time_window": 60,
        "threshold": 20,
        "timestamp": 1000,
        "severity": "Medium",
        "reason": "Unusually frequent DNS queries."
    }

    result = engine.process_alert("DNSMonitor", alert)

    assert result is not None
    assert result["alert_type"] == "DNS_HIGH_QUERY_FREQUENCY"
    assert result["severity"] == "MEDIUM"
    assert result["source_ip"] == "10.10.19.24"
    assert result["detector"] == "DNSMonitor"
    assert result["evidence"]["domain"] == "example.com"


def test_port_scan_alert_normalization():

    engine = AlertEngine()

    alert = {
        "source_ip": "10.10.19.24",
        "destination_ip": "10.10.22.4",
        "destination_ports": [21, 22, 23, 80, 443],
        "distinct_port_count": 5,
        "time_window": 10,
        "timestamp": 1000,
        "message": "Possible port scan detected"
    }

    result = engine.process_alert("PortScanDetector", alert)

    assert result is not None
    assert result["alert_type"] == "POSSIBLE_PORT_SCAN"
    assert result["severity"] == "MEDIUM"
    assert result["source_ip"] == "10.10.19.24"
    assert result["destination_ip"] == "10.10.22.4"
    assert result["evidence"]["destination_ports"] == [21, 22, 23, 80, 443]


def test_traffic_alert_normalization():

    engine = AlertEngine()

    alert = {
        "type": "HIGH_BYTE_VOLUME",
        "source_ip": "10.10.19.24",
        "window_start": 1000,
        "window_end": 1010,
        "observed": 6000000,
        "threshold": 5242880,
        "details": {
            "total_packets": 1500
        }
    }

    result = engine.process_alert("TrafficAnomalyDetector", alert)

    assert result is not None
    assert result["alert_type"] == "HIGH_BYTE_VOLUME"
    assert result["severity"] == "MEDIUM"
    assert result["timestamp"] == 1010
    assert result["evidence"]["observed"] == 6000000
    assert result["evidence"]["details"]["total_packets"] == 1500


def test_dns_severity_is_preserved():

    engine = AlertEngine()

    alert = {
        "rule_name": "DNS_LONG_QUERY_NAME",
        "source_ip": "10.10.19.24",
        "domain": "unusually-long.example.com",
        "timestamp": 1000,
        "severity": "Low",
        "reason": "Unusually long DNS query name."
    }

    result = engine.process_alert("DNSMonitor", alert)

    assert result["severity"] == "LOW"


def test_duplicate_alert_is_suppressed():

    engine = AlertEngine(cooldown=30)

    alert = {
        "rule_name": "DNS_HIGH_QUERY_FREQUENCY",
        "source_ip": "10.10.19.24",
        "domain": "example.com",
        "timestamp": 1000,
        "severity": "Medium",
        "reason": "Frequent DNS queries."
    }

    first = engine.process_alert("DNSMonitor", alert)

    duplicate = alert.copy()
    duplicate["timestamp"] = 1010

    second = engine.process_alert("DNSMonitor", duplicate)

    assert first is not None
    assert second is None

    summary = engine.get_summary()

    assert summary["total_alerts"] == 1
    assert summary["suppressed_alerts"] == 1


def test_alert_after_cooldown_is_allowed():

    engine = AlertEngine(cooldown=30)

    alert = {
        "rule_name": "DNS_HIGH_QUERY_FREQUENCY",
        "source_ip": "10.10.19.24",
        "domain": "example.com",
        "timestamp": 1000,
        "severity": "Medium",
        "reason": "Frequent DNS queries."
    }

    first = engine.process_alert("DNSMonitor", alert)

    later = alert.copy()
    later["timestamp"] = 1035

    second = engine.process_alert("DNSMonitor", later)

    assert first is not None
    assert second is not None


def test_different_sources_are_independent():

    engine = AlertEngine()

    alert_one = {
        "rule_name": "DNS_HIGH_QUERY_FREQUENCY",
        "source_ip": "10.10.19.24",
        "domain": "example.com",
        "timestamp": 1000,
        "severity": "Medium",
        "reason": "Frequent DNS queries."
    }

    alert_two = alert_one.copy()
    alert_two["source_ip"] = "10.10.22.4"

    first = engine.process_alert("DNSMonitor", alert_one)
    second = engine.process_alert("DNSMonitor", alert_two)

    assert first is not None
    assert second is not None


def test_invalid_alert_is_rejected():

    engine = AlertEngine()

    missing_source = {
        "rule_name": "DNS_HIGH_QUERY_FREQUENCY",
        "timestamp": 1000
    }

    missing_timestamp = {
        "rule_name": "DNS_HIGH_QUERY_FREQUENCY",
        "source_ip": "10.10.19.24"
    }

    assert engine.process_alert("DNSMonitor", missing_source) is None

    assert engine.process_alert("DNSMonitor", missing_timestamp) is None
