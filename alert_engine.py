
class AlertEngine:
    """
    Central alert management for NetGuard.

    Responsibilities:
    1. Normalize alerts from different detectors.
    2. Assign consistent severity.
    3. Preserve detection evidence.
    4. Prevent repeated alerts using cooldown.
    5. Display alerts in a common format.
    """

    def __init__(self, cooldown=30):

        if cooldown < 0:
            raise ValueError("Cooldown cannot be negative.")

        self.cooldown = cooldown
        self.last_alert_time = {}

        self.alert_count = 0
        self.suppressed_count = 0

    def _identify_alert(self, detector, alert):

        if detector == "DNSMonitor":
            return alert.get("rule_name", "UNKNOWN_DNS_ALERT")

        if detector == "PortScanDetector":
            return "POSSIBLE_PORT_SCAN"

        if detector == "TrafficAnomalyDetector":
            return alert.get("type", "UNKNOWN_TRAFFIC_ALERT")

        return alert.get(
            "rule_name",
            alert.get("type", "UNKNOWN_ALERT")
        )

    def _assign_severity(self, detector, alert):

        # Preserve severity already assigned by DNSMonitor.
        if detector == "DNSMonitor":
            severity = alert.get("severity", "Medium")
            return str(severity).upper()

        # A possible port scan is a heuristic detection.
        if detector == "PortScanDetector":
            return "MEDIUM"

        # Traffic thresholds indicate unusual volume or activity,
        # not necessarily malicious behavior.
        if detector == "TrafficAnomalyDetector":
            return "MEDIUM"

        return "MEDIUM"

    def _create_description(self, detector, alert):

        if detector == "DNSMonitor":
            return alert.get(
                "reason",
                "Unusual DNS activity detected."
            )

        if detector == "PortScanDetector":
            return alert.get(
                "message",
                "Possible TCP port scanning activity detected."
            )

        descriptions = {
            "HIGH_PACKET_VOLUME":
                "Unusually high packet volume detected.",

            "HIGH_BYTE_VOLUME":
                "Unusually high data volume detected.",

            "REPEATED_CONNECTION_ATTEMPTS":
                "Repeated TCP connection attempts detected.",

            "UNUSUAL_PROTOCOL_USAGE":
                "Configured protocol usage threshold exceeded."
        }

        return descriptions.get(
            alert.get("type"),
            "Unusual network traffic detected."
        )

    def _get_timestamp(self, alert):

        timestamp = alert.get("timestamp")

        # Traffic anomaly alerts use fixed time windows.
        if timestamp is None:
            timestamp = alert.get("window_end")

        if timestamp is None:
            return None

        try:
            return float(timestamp)
        except (ValueError, TypeError):
            return None

    def _get_fingerprint(
        self,
        detector,
        alert_type,
        source_ip,
        destination_ip,
        evidence
    ):

        return (
            detector,
            alert_type,
            source_ip,
            destination_ip,
            evidence.get("domain"),
            evidence.get("protocol"),
        )

    def process_alert(self, detector, alert, packet=None):

        if not isinstance(alert, dict):
            return None

        source_ip = alert.get("source_ip")

        if not source_ip:
            return None

        alert_type = self._identify_alert(detector, alert)
        severity = self._assign_severity(detector, alert)
        description = self._create_description(detector, alert)

        timestamp = self._get_timestamp(alert)

        if timestamp is None:
            return None

        # Some detectors (for example TrafficAnomalyDetector) store the
        # destination IP inside a nested "details" dictionary.
        details = alert.get("details", {})
        destination_ip = alert.get("destination_ip") or (
            details.get("destination_ip")
            if isinstance(details, dict)
            else None
        )

        # Preserve detector-specific information as evidence.
        excluded_fields = {
            "source_ip",
            "destination_ip",
            "timestamp",
            "severity",
            "reason",
            "message",
            "rule_name",
            "type"
        }

        evidence = {
            key: value
            for key, value in alert.items()
            if key not in excluded_fields
        }

        fingerprint = self._get_fingerprint(
            detector,
            alert_type,
            source_ip,
            destination_ip,
            evidence
        )

        previous_time = self.last_alert_time.get(fingerprint)

        # Suppress repeated alerts within the cooldown period.
        if (
            previous_time is not None
            and timestamp - previous_time < self.cooldown
        ):
            self.suppressed_count += 1
            return None

        self.last_alert_time[fingerprint] = timestamp
        self.alert_count += 1

        packet = packet if isinstance(packet, dict) else {}
        source_mac = packet.get("eth_src") or alert.get("source_mac")
        destination_mac = packet.get("eth_dst") or alert.get("destination_mac")

        return {
            "alert_type": alert_type,
            "severity": severity,
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "source_mac": source_mac,
            "destination_mac": destination_mac,
            "timestamp": timestamp,
            "detector": detector,
            "description": description,
            "evidence": evidence
        }

    def process_alerts(self, detector, alerts, packet=None):

        normalized_alerts = []

        for alert in alerts:

            normalized = self.process_alert(detector, alert, packet=packet)

            if normalized is not None:
                normalized_alerts.append(normalized)

        return normalized_alerts

    @staticmethod
    def display_alert(alert):

        print("\n" + "=" * 65)
        print("                 NETGUARD SECURITY ALERT")
        print("=" * 65)

        print(f"Alert Type    : {alert['alert_type']}")
        print(f"Severity      : {alert['severity']}")
        print(f"Detector      : {alert['detector']}")
        print(f"Source IP     : {alert['source_ip']}")
        print(f"Destination IP: {alert['destination_ip']}")
        print(f"Timestamp     : {alert['timestamp']}")
        print(f"Description   : {alert['description']}")

        print("\nEvidence:")

        for key, value in alert["evidence"].items():
            print(f"{key.replace('_', ' ').title():<20}: {value}")

        print("=" * 65)

    def get_summary(self):

        return {
            "total_alerts": self.alert_count,
            "suppressed_alerts": self.suppressed_count,
            "active_fingerprints": len(self.last_alert_time)
        }