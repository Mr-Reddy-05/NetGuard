
from collections import defaultdict, deque


class PortScanDetector:

    def __init__(self, time_window=10, threshold=15):

        self.time_window = time_window
        self.threshold = threshold

        # Track SYN attempts separately for each source-destination pair.
        # Key: (source_ip, destination_ip)
        # Value: deque of (timestamp, destination_port)
        self.syn_attempts = defaultdict(deque)

        # Prevent repeated alerts for the same source-destination pair.
        self.last_alert_time = {}

    def _is_flag_set(self, value):
        """Interpret TShark TCP flag values."""

        return str(value).strip().lower() in {
            "1",
            "true",
            "yes",
            "set"
        }

    def process_packet(self, packet):

        src_ip = packet.get("src_ip")
        dst_ip = packet.get("dst_ip")
        dst_port = packet.get("tcp_dst")
        timestamp = packet.get("timestamp")

        syn = packet.get("tcp_syn")
        ack = packet.get("tcp_ack")

        # Required packet information
        if not src_ip or not dst_ip:
            return None

        if not dst_port or timestamp is None:
            return None

        # Only consider initial TCP SYN requests.
        if not self._is_flag_set(syn):
            return None

        if self._is_flag_set(ack):
            return None

        try:
            timestamp = float(timestamp)
            dst_port = int(dst_port)

            if not 1 <= dst_port <= 65535:
                return None

        except (ValueError, TypeError):
            return None

        # Identify this particular source-destination pair.
        connection_pair = (src_ip, dst_ip)

        attempts = self.syn_attempts[connection_pair]

        # Remove attempts outside the configured time window.
        while (
            attempts
            and attempts[0][0] <= timestamp - self.time_window
        ):
            attempts.popleft()

        # Record the current SYN attempt.
        attempts.append((timestamp, dst_port))

        # Count distinct destination ports.
        unique_ports = {
            port for packet_time, port in attempts
        }

        # Check whether the threshold has been reached.
        if len(unique_ports) < self.threshold:
            return None

        # Avoid repeatedly alerting for the same pair.
        previous_alert = self.last_alert_time.get(connection_pair)

        if (
            previous_alert is not None
            and timestamp - previous_alert < self.time_window
        ):
            return None

        self.last_alert_time[connection_pair] = timestamp

        return {
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "destination_ports": sorted(unique_ports),
            "distinct_port_count": len(unique_ports),
            "time_window": self.time_window,
            "timestamp": timestamp,
            "message": "Possible port scan detected"
        }

    def display_alert(self, alert):

        print("\n")
        print("!" * 60)
        print("          POSSIBLE PORT SCAN DETECTED")
        print("!" * 60)

        print(f"Source IP          : {alert['source_ip']}")
        print(f"Destination IP     : {alert['destination_ip']}")

        print(
            f"Distinct Ports     : "
            f"{alert['distinct_port_count']}"
        )

        print(f"Time Window        : {alert['time_window']} seconds")

        print(
            "Destination Ports  : "
            + ", ".join(
                str(port)
                for port in alert["destination_ports"]
            )
        )

        print(f"Alert              : {alert['message']}")
        print("Note               : This is a heuristic, not proof.")
        print("!" * 60)
