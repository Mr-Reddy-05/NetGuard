import json
import time
from datetime import datetime, timezone

from database.db import get_connection, initialize_database


def _utc_iso(timestamp=None):
    """Convert an epoch timestamp to a UTC ISO-8601 string."""
    if timestamp is None:
        value = datetime.now(timezone.utc)
    else:
        value = datetime.fromtimestamp(float(timestamp), tz=timezone.utc)
    return value.isoformat()


class LiveDatabaseWriter:
    """
    Persist live NetGuard monitoring results to SQLite.

    Host and traffic counters are flushed in batches. Alerts and important
    events are committed immediately so they appear promptly in the dashboard.
    Existing database records are preserved across capture sessions.
    """

    def __init__(self, interface, capture_file, flush_every=50):
        if flush_every < 1:
            raise ValueError("flush_every must be at least 1.")

        initialize_database()

        self.connection = get_connection()
        self.connection.execute("PRAGMA journal_mode = WAL")

        self.interface = interface
        self.capture_file = str(capture_file)
        self.flush_every = flush_every

        self.packet_count = 0
        self.total_bytes = 0
        self.pending_traffic = {}
        self.host_snapshots = {}
        self.seen_flows = set()
        self.pending_flows = []
        self.last_flush_at = time.monotonic()

        started_at = _utc_iso()

        cursor = self.connection.execute(
            """
            INSERT INTO capture_sessions
                (interface, capture_file, started_at, status)
            VALUES (?, ?, ?, 'RUNNING')
            """,
            (self.interface, self.capture_file, started_at)
        )
        self.capture_id = cursor.lastrowid
        self.connection.commit()

    def record_packet(self, packet, host_monitor):
        """Record packet totals and periodically flush host/traffic data."""
        protocol = str(packet.get("protocol") or "UNKNOWN")
        packet_length = int(packet.get("length") or 0)

        self.packet_count += 1
        self.total_bytes += packet_length

        current = self.pending_traffic.setdefault(
            protocol,
            {"packet_count": 0, "total_bytes": 0}
        )
        current["packet_count"] += 1
        current["total_bytes"] += packet_length

        src_ip = str(packet.get("src_ip") or packet.get("arp_src_ip") or "").strip()
        dst_ip = str(packet.get("dst_ip") or packet.get("arp_dst_ip") or "").strip()
        if src_ip and dst_ip:
            flow_key = (src_ip, dst_ip)
            if flow_key not in self.seen_flows:
                self.seen_flows.add(flow_key)
                self.pending_flows.append((
                    src_ip,
                    dst_ip,
                    protocol,
                    _utc_iso(packet.get("timestamp")),
                ))

        now = time.monotonic()
        if (
            self.packet_count == 1
            or self.packet_count % self.flush_every == 0
            or now - self.last_flush_at >= 2.0
        ):
            self.flush(host_monitor)

    def _save_hosts(self, host_monitor):
        """Persist only counter deltas since the previous database flush."""
        hosts = host_monitor.get_hosts()

        for ip_address, host in hosts.items():
            previous = self.host_snapshots.get(ip_address, {
                "packets_sent": 0,
                "packets_received": 0,
                "bytes_sent": 0,
                "bytes_received": 0,
            })

            current = {
                "packets_sent": int(host.get("packets_sent", 0)),
                "packets_received": int(host.get("packets_received", 0)),
                "bytes_sent": int(host.get("bytes_sent", 0)),
                "bytes_received": int(host.get("bytes_received", 0)),
            }

            delta = {
                key: max(0, current[key] - previous[key])
                for key in current
            }

            is_new_host = ip_address not in self.host_snapshots
            packet_delta = delta["packets_sent"] + delta["packets_received"]

            # Save newly observed addresses even if they have no IP packet
            # counters yet (for example, an ARP target).
            if is_new_host or packet_delta:
                first_seen = _utc_iso(host.get("first_seen"))
                last_seen = _utc_iso(host.get("last_seen"))
                mac_addresses = sorted(host.get("mac_addresses", set()))

                existing = self.connection.execute(
                    "SELECT mac_addresses FROM hosts WHERE ip_address = ?",
                    (ip_address,)
                ).fetchone()

                existing_macs = set()
                if existing and existing["mac_addresses"]:
                    try:
                        existing_macs = set(json.loads(existing["mac_addresses"]))
                    except (TypeError, json.JSONDecodeError):
                        existing_macs = set()

                merged_macs = sorted(existing_macs.union(mac_addresses))

                self.connection.execute(
                    """
                    INSERT INTO hosts (
                        ip_address, first_seen, last_seen, packet_count,
                        address_type, packets_sent, packets_received,
                        bytes_sent, bytes_received, mac_addresses
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(ip_address) DO UPDATE SET
                        first_seen = MIN(hosts.first_seen, excluded.first_seen),
                        last_seen = MAX(hosts.last_seen, excluded.last_seen),
                        packet_count = hosts.packet_count + excluded.packet_count,
                        address_type = excluded.address_type,
                        packets_sent = hosts.packets_sent + excluded.packets_sent,
                        packets_received = hosts.packets_received + excluded.packets_received,
                        bytes_sent = hosts.bytes_sent + excluded.bytes_sent,
                        bytes_received = hosts.bytes_received + excluded.bytes_received,
                        mac_addresses = excluded.mac_addresses
                    """,
                    (
                        ip_address,
                        first_seen,
                        last_seen,
                        packet_delta,
                        host.get("type", "UNKNOWN"),
                        delta["packets_sent"],
                        delta["packets_received"],
                        delta["bytes_sent"],
                        delta["bytes_received"],
                        json.dumps(merged_macs),
                    )
                )

                if is_new_host:
                    self.connection.execute(
                        """
                        INSERT INTO events (
                            event_type, source_ip, destination_ip,
                            description, timestamp, capture_id
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            "HOST_OBSERVED",
                            ip_address,
                            None,
                            "A network address was observed during live capture.",
                            last_seen,
                            self.capture_id,
                        )
                    )

            self.host_snapshots[ip_address] = current

    def flush(self, host_monitor):
        """Write pending host and protocol counters to SQLite."""
        self._save_hosts(host_monitor)

        timestamp = _utc_iso()

        for protocol, counts in self.pending_traffic.items():
            self.connection.execute(
                """
                INSERT INTO traffic_summaries (
                    protocol, packet_count, total_bytes, timestamp, capture_id
                )
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(capture_id, protocol) DO UPDATE SET
                    packet_count =
                        traffic_summaries.packet_count + excluded.packet_count,
                    total_bytes =
                        traffic_summaries.total_bytes + excluded.total_bytes,
                    timestamp = excluded.timestamp
                """,
                (
                    protocol,
                    counts["packet_count"],
                    counts["total_bytes"],
                    timestamp,
                    self.capture_id,
                )
            )

        self.pending_traffic.clear()

        for src_ip, dst_ip, flow_protocol, flow_ts in self.pending_flows:
            self.connection.execute(
                """
                INSERT INTO events (
                    event_type, source_ip, destination_ip,
                    description, timestamp, capture_id
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    "CONNECTION_OBSERVED",
                    src_ip,
                    dst_ip,
                    f"Observed {flow_protocol} communication between endpoints during live capture.",
                    flow_ts,
                    self.capture_id,
                )
            )
        self.pending_flows.clear()

        self.connection.execute(
            """
            UPDATE capture_sessions
            SET packet_count = ?, total_bytes = ?
            WHERE id = ?
            """,
            (self.packet_count, self.total_bytes, self.capture_id)
        )
        self.connection.commit()
        self.last_flush_at = time.monotonic()

    def save_alert(self, alert):
        """Persist a normalized alert and its corresponding event."""
        timestamp = _utc_iso(alert.get("timestamp"))
        evidence = alert.get("evidence") or {}

        self.connection.execute(
            """
            INSERT INTO alerts (
                alert_type, severity, source_ip, description, timestamp,
                destination_ip, source_mac, destination_mac,
                detector, evidence, capture_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.get("alert_type", "UNKNOWN_ALERT"),
                alert.get("severity", "MEDIUM"),
                alert.get("source_ip"),
                alert.get("description", "Unusual network activity detected."),
                timestamp,
                alert.get("destination_ip"),
                alert.get("source_mac"),
                alert.get("destination_mac"),
                alert.get("detector"),
                json.dumps(evidence, default=str),
                self.capture_id,
            )
        )

        self.connection.execute(
            """
            INSERT INTO events (
                event_type, source_ip, destination_ip,
                description, timestamp, capture_id
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                alert.get("alert_type", "SECURITY_ALERT"),
                alert.get("source_ip"),
                alert.get("destination_ip"),
                alert.get("description", "A security alert was generated."),
                timestamp,
                self.capture_id,
            )
        )

        self.connection.commit()

    def finish(self, host_monitor=None, status="COMPLETED"):
        """Flush remaining counters and close the capture session."""
        try:
            if host_monitor is not None:
                self.flush(host_monitor)
            else:
                self.connection.commit()

            self.connection.execute(
                """
                UPDATE capture_sessions
                SET ended_at = ?, status = ?, packet_count = ?, total_bytes = ?
                WHERE id = ?
                """,
                (
                    _utc_iso(),
                    status,
                    self.packet_count,
                    self.total_bytes,
                    self.capture_id,
                )
            )
            self.connection.commit()
        finally:
            self.connection.close()
