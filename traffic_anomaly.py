
from collections import defaultdict


class TrafficAnomalyDetector:
    """
    Detect unusual traffic patterns using configurable thresholds.

    Features:
    1. High packet volume per source IP.
    2. High byte volume per source IP.
    3. Repeated TCP connection attempts.
    4. Configured protocol usage thresholds.

    Uses fixed (tumbling) time windows.
    """

    def __init__(
        self,
        time_window=10,
        packet_threshold=1000,
        byte_threshold=5 * 1024 * 1024,
        connection_threshold=10,
        protocol_thresholds=None
    ):

        if time_window <= 0:
            raise ValueError("Time window must be greater than zero.")

        self.time_window = time_window

        self.packet_threshold = packet_threshold
        self.byte_threshold = byte_threshold
        self.connection_threshold = connection_threshold

        self.protocol_thresholds = {
            str(protocol).upper(): threshold
            for protocol, threshold in (protocol_thresholds or {}).items()
        }

        # Traffic statistics: (source_ip, window_id)
        self.traffic_stats = defaultdict(
            lambda: {"packets": 0, "bytes": 0}
        )

        # Connection attempts:
        # (source_ip, destination_ip, destination_port, window_id)
        self.connection_stats = defaultdict(int)

        # Protocol statistics:
        # (source_ip, protocol, window_id)
        self.protocol_stats = defaultdict(int)

        # Prevent repeated alerts within the same window.
        self.alerts_emitted = set()

    @staticmethod
    def _is_flag_set(value):
        """Interpret TShark TCP flag values."""

        return str(value).strip().lower() in {
            "1", "true", "yes"
        }

    def _cleanup_old_windows(self, current_window):
        """Remove statistics from expired windows."""

        self.traffic_stats = defaultdict(
            lambda: {"packets": 0, "bytes": 0},
            {
                key: value
                for key, value in self.traffic_stats.items()
                if key[1] >= current_window
            }
        )

        self.connection_stats = defaultdict(
            int,
            {
                key: value
                for key, value in self.connection_stats.items()
                if key[3] >= current_window
            }
        )

        self.protocol_stats = defaultdict(
            int,
            {
                key: value
                for key, value in self.protocol_stats.items()
                if key[2] >= current_window
            }
        )

        self.alerts_emitted = {
            key for key in self.alerts_emitted
            if key[-1] >= current_window
        }

    def _create_alert(
        self,
        alert_type,
        source_ip,
        window_id,
        observed,
        threshold,
        details=None
    ):

        return {
            "type": alert_type,
            "source_ip": source_ip,
            "window_start": window_id * self.time_window,
            "window_end": (window_id + 1) * self.time_window,
            "observed": observed,
            "threshold": threshold,
            "details": details or {}
        }

    def process_packet(self, packet):
        """
        Process one packet and return newly generated alerts.
        """

        timestamp = packet.get("timestamp")
        source_ip = packet.get("src_ip")

        if timestamp is None or not source_ip:
            return []

        try:
            timestamp = float(timestamp)
            packet_length = int(packet.get("length") or 0)
        except (ValueError, TypeError):
            return []

        if timestamp < 0 or packet_length < 0:
            return []

        # Determine the fixed time window.
        window_id = int(timestamp // self.time_window)

        self._cleanup_old_windows(window_id)

        alerts = []

        # -------------------------------------------------
        # 1. Traffic volume monitoring
        # -------------------------------------------------

        traffic_key = (source_ip, window_id)

        stats = self.traffic_stats[traffic_key]

        stats["packets"] += 1
        stats["bytes"] += packet_length

        # Packet count threshold.
        if (
            self.packet_threshold is not None
            and stats["packets"] >= self.packet_threshold
        ):

            alert_key = ("HIGH_PACKET_VOLUME", *traffic_key)

            if alert_key not in self.alerts_emitted:

                alerts.append(
                    self._create_alert(
                        "HIGH_PACKET_VOLUME",
                        source_ip,
                        window_id,
                        stats["packets"],
                        self.packet_threshold,
                        {"total_bytes": stats["bytes"]}
                    )
                )

                self.alerts_emitted.add(alert_key)

        # Byte count threshold.
        if (
            self.byte_threshold is not None
            and stats["bytes"] >= self.byte_threshold
        ):

            alert_key = ("HIGH_BYTE_VOLUME", *traffic_key)

            if alert_key not in self.alerts_emitted:

                alerts.append(
                    self._create_alert(
                        "HIGH_BYTE_VOLUME",
                        source_ip,
                        window_id,
                        stats["bytes"],
                        self.byte_threshold,
                        {"total_packets": stats["packets"]}
                    )
                )

                self.alerts_emitted.add(alert_key)

        # -------------------------------------------------
        # 2. Repeated TCP connection monitoring
        # -------------------------------------------------

        is_syn = self._is_flag_set(packet.get("tcp_syn"))
        is_ack = self._is_flag_set(packet.get("tcp_ack"))

        if is_syn and not is_ack:

            destination_ip = packet.get("dst_ip")

            if destination_ip:

                destination_port = packet.get("tcp_dst") or "UNKNOWN"

                connection_key = (
                    source_ip,
                    destination_ip,
                    destination_port,
                    window_id
                )

                self.connection_stats[connection_key] += 1

                attempts = self.connection_stats[connection_key]

                if (
                    self.connection_threshold is not None
                    and attempts >= self.connection_threshold
                ):

                    alert_key = (
                        "REPEATED_CONNECTION_ATTEMPTS",
                        *connection_key
                    )

                    if alert_key not in self.alerts_emitted:

                        alerts.append(
                            self._create_alert(
                                "REPEATED_CONNECTION_ATTEMPTS",
                                source_ip,
                                window_id,
                                attempts,
                                self.connection_threshold,
                                {
                                    "destination_ip": destination_ip,
                                    "destination_port": destination_port
                                }
                            )
                        )

                        self.alerts_emitted.add(alert_key)

        # -------------------------------------------------
        # 3. Configured protocol monitoring
        # -------------------------------------------------

        protocol = str(
            packet.get("protocol") or "UNKNOWN"
        ).upper()

        protocol_threshold = self.protocol_thresholds.get(protocol)

        if protocol_threshold is not None:

            protocol_key = (
                source_ip,
                protocol,
                window_id
            )

            self.protocol_stats[protocol_key] += 1

            protocol_count = self.protocol_stats[protocol_key]

            if protocol_count >= protocol_threshold:

                alert_key = (
                    "UNUSUAL_PROTOCOL_USAGE",
                    *protocol_key
                )

                if alert_key not in self.alerts_emitted:

                    alerts.append(
                        self._create_alert(
                            "UNUSUAL_PROTOCOL_USAGE",
                            source_ip,
                            window_id,
                            protocol_count,
                            protocol_threshold,
                            {"protocol": protocol}
                        )
                    )

                    self.alerts_emitted.add(alert_key)

        return alerts

    @staticmethod
    def display_alert(alert):
        """Display a readable traffic anomaly alert."""

        print("\n" + "=" * 65)
        print("             NETGUARD TRAFFIC ANOMALY ALERT")
        print("=" * 65)

        print(f"Alert Type : {alert['type']}")
        print(f"Source IP  : {alert['source_ip']}")
        print(f"Window     : {alert['window_start']} - "
              f"{alert['window_end']} seconds")
        print(f"Observed   : {alert['observed']}")
        print(f"Threshold  : {alert['threshold']}")

        for key, value in alert["details"].items():
            print(f"{key.replace('_', ' ').title():<11}: {value}")

        print("=" * 65)
