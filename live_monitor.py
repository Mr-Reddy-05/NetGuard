"""Continuous NetGuard capture with incremental SQLite persistence.

The original live_capture.py remains the offline PCAPNG analysis workflow.
This service runs dumpcap (to preserve the raw PCAPNG) and TShark (to stream
decoded packet fields) concurrently. It stores metadata and aggregates only;
packet payloads are never written to SQLite.
"""

import argparse
import csv
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from alert_engine import AlertEngine
from database.db import get_connection, initialize_database
from dns_monitor import DNSMonitor
from host_monitor import HostMonitor
from host_report import generate_host_report
from port_scan_detector import PortScanDetector
from traffic_anomaly import TrafficAnomalyDetector


PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_INTERFACE = "wlo1"
FLUSH_INTERVAL = 1.0

TSHARK_FIELDS = [
    "frame.time_epoch",
    "ip.src",
    "ipv6.src",
    "ip.dst",
    "ipv6.dst",
    "_ws.col.Protocol",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
    "tcp.flags.syn",
    "tcp.flags.ack",
    "frame.len",
    "arp.src.proto_ipv4",
    "arp.dst.proto_ipv4",
    "eth.src",
    "eth.dst",
    "dns.qry.name",
    "dns.flags.response",
]


def timestamp_text(epoch):
    return datetime.fromtimestamp(
        float(epoch), tz=timezone.utc
    ).isoformat(timespec="milliseconds")


def get_interface_addresses(interface):
    try:
        result = subprocess.run(
            ["ip", "-j", "address", "show", "dev", interface],
            capture_output=True,
            text=True,
            check=True,
        )
        addresses = set()
        for item in json.loads(result.stdout):
            for info in item.get("addr_info", []):
                if info.get("local"):
                    addresses.add(info["local"])
        return addresses
    except (OSError, subprocess.CalledProcessError, json.JSONDecodeError):
        return set()


def parse_packet_row(row):
    if len(row) != len(TSHARK_FIELDS):
        return None

    (
        timestamp, ipv4_src, ipv6_src, ipv4_dst, ipv6_dst, protocol,
        tcp_src, tcp_dst, udp_src, udp_dst, tcp_syn, tcp_ack, length,
        arp_src_ip, arp_dst_ip, eth_src, eth_dst, dns_query_name,
        dns_is_response,
    ) = row

    try:
        packet_timestamp = float(timestamp)
        packet_length = int(length)
    except (TypeError, ValueError):
        return None

    if packet_length < 0:
        return None

    return {
        "timestamp": packet_timestamp,
        "src_ip": ipv4_src or ipv6_src or None,
        "dst_ip": ipv4_dst or ipv6_dst or None,
        "protocol": protocol or "UNKNOWN",
        "tcp_src": tcp_src or None,
        "tcp_dst": tcp_dst or None,
        "udp_src": udp_src or None,
        "udp_dst": udp_dst or None,
        "tcp_syn": tcp_syn or None,
        "tcp_ack": tcp_ack or None,
        "length": packet_length,
        "arp_src_ip": arp_src_ip or None,
        "arp_dst_ip": arp_dst_ip or None,
        "eth_src": eth_src or None,
        "eth_dst": eth_dst or None,
        "dns_query_name": dns_query_name or None,
        "dns_is_response": dns_is_response or None,
    }


class LiveDatabaseWriter:
    """Writes short transactions so the dashboard can read during capture."""

    def __init__(self, interface, capture_file):
        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        connection = get_connection()
        try:
            cursor = connection.execute(
                """
                INSERT INTO capture_sessions
                    (interface, capture_file, started_at, status)
                VALUES (?, ?, ?, 'RUNNING')
                """,
                (interface, str(capture_file), now),
            )
            self.capture_id = cursor.lastrowid
            connection.execute(
                """
                INSERT INTO events
                    (event_type, description, timestamp, capture_id)
                VALUES (?, ?, ?, ?)
                """,
                (
                    "CAPTURE_STARTED",
                    f"Live capture started on interface {interface}.",
                    now,
                    self.capture_id,
                ),
            )
            connection.commit()
        finally:
            connection.close()

        self.total_packets = 0
        self.total_bytes = 0

    def flush(self, host_deltas, traffic_counts, alerts, events):
        if not host_deltas and not traffic_counts and not alerts and not events:
            return

        connection = get_connection()
        try:
            for ip, host in host_deltas.items():
                existing = connection.execute(
                    "SELECT mac_addresses FROM hosts WHERE ip_address = ?",
                    (ip,),
                ).fetchone()

                old_macs = set()
                if existing and existing["mac_addresses"]:
                    try:
                        old_macs = set(json.loads(existing["mac_addresses"]))
                    except (TypeError, json.JSONDecodeError):
                        old_macs = set()

                macs = old_macs | set(host["mac_addresses"])
                packet_delta = (
                    host["packets_sent_delta"] + host["packets_received_delta"]
                )

                connection.execute(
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
                        ip,
                        timestamp_text(host["first_seen"]),
                        timestamp_text(host["last_seen"]),
                        packet_delta,
                        host["type"],
                        host["packets_sent_delta"],
                        host["packets_received_delta"],
                        host["bytes_sent_delta"],
                        host["bytes_received_delta"],
                        json.dumps(sorted(macs)),
                    ),
                )

            for protocol, values in traffic_counts.items():
                connection.execute(
                    """
                    INSERT INTO traffic_summaries
                        (protocol, packet_count, total_bytes, timestamp, capture_id)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(capture_id, protocol) DO UPDATE SET
                        packet_count = traffic_summaries.packet_count + excluded.packet_count,
                        total_bytes = traffic_summaries.total_bytes + excluded.total_bytes,
                        timestamp = excluded.timestamp
                    """,
                    (
                        protocol,
                        values["packets"],
                        values["bytes"],
                        datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                        self.capture_id,
                    ),
                )

            for alert in alerts:
                connection.execute(
                    """
                    INSERT INTO alerts (
                        alert_type, severity, source_ip, description, timestamp,
                        destination_ip, detector, evidence
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert["alert_type"],
                        alert["severity"],
                        alert["source_ip"],
                        alert["description"],
                        timestamp_text(alert["timestamp"]),
                        alert.get("destination_ip"),
                        alert["detector"],
                        json.dumps(alert.get("evidence", {}), sort_keys=True),
                    ),
                )

            for event in events:
                connection.execute(
                    """
                    INSERT INTO events (
                        event_type, source_ip, destination_ip, description,
                        timestamp, capture_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        event["event_type"],
                        event.get("source_ip"),
                        event.get("destination_ip"),
                        event["description"],
                        timestamp_text(event["timestamp"]),
                        self.capture_id,
                    ),
                )

            packet_batch = sum(item["packets"] for item in traffic_counts.values())
            byte_batch = sum(item["bytes"] for item in traffic_counts.values())
            self.total_packets += packet_batch
            self.total_bytes += byte_batch

            connection.execute(
                """
                UPDATE capture_sessions
                SET packet_count = packet_count + ?,
                    total_bytes = total_bytes + ?
                WHERE id = ?
                """,
                (packet_batch, byte_batch, self.capture_id),
            )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def finish(self, status="STOPPED"):
        now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        connection = get_connection()
        try:
            connection.execute(
                """
                UPDATE capture_sessions
                SET ended_at = ?, status = ?
                WHERE id = ?
                """,
                (now, status, self.capture_id),
            )
            connection.execute(
                """
                INSERT INTO events
                    (event_type, description, timestamp, capture_id)
                VALUES (?, ?, ?, ?)
                """,
                (
                    "CAPTURE_STOPPED" if status == "STOPPED" else "CAPTURE_ERROR",
                    f"Live capture {status.lower()}. "
                    f"Packets stored: {self.total_packets}; bytes: {self.total_bytes}.",
                    now,
                    self.capture_id,
                ),
            )
            connection.commit()
        finally:
            connection.close()


def host_delta_snapshot(host_monitor, previous):
    deltas = {}
    for ip, host in host_monitor.get_hosts().items():
        old = previous.get(ip, (0, 0, 0, 0))
        current = (
            host["packets_sent"],
            host["packets_received"],
            host["bytes_sent"],
            host["bytes_received"],
        )
        delta = tuple(current[index] - old[index] for index in range(4))
        if ip not in previous or any(delta):
            deltas[ip] = {
                **host,
                "packets_sent_delta": delta[0],
                "packets_received_delta": delta[1],
                "bytes_sent_delta": delta[2],
                "bytes_received_delta": delta[3],
            }
        previous[ip] = current
    return deltas


def stop_process(process, name, timeout=5):
    if process is None or process.poll() is not None:
        return
    try:
        process.send_signal(signal.SIGINT)
        process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"{name} did not stop in time; terminating it.", flush=True)
        process.terminate()
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def run_live_monitor(interface):
    for program in ("dumpcap", "tshark", "ip"):
        if shutil.which(program) is None:
            raise RuntimeError(f"Required program not found: {program}")

    capture_dir = PROJECT_DIR / "captures"
    capture_dir.mkdir(exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S_%f")
    capture_file = capture_dir / f"live_{stamp}.pcapng"

    initialize_database()
    local_ips = get_interface_addresses(interface)

    host_monitor = HostMonitor()
    port_detector = PortScanDetector(time_window=10, threshold=15)
    dns_monitor = DNSMonitor(
        time_window=60,
        frequency_threshold=20,
        long_name_threshold=100,
        alert_cooldown=60,
    )
    anomaly_detector = TrafficAnomalyDetector(
        time_window=10,
        packet_threshold=1000,
        byte_threshold=5 * 1024 * 1024,
        connection_threshold=10,
        protocol_thresholds={},
        local_ips=local_ips,
    )
    alert_engine = AlertEngine(cooldown=30)

    writer = LiveDatabaseWriter(interface, capture_file)
    previous_hosts = {}
    traffic_counts = {}
    pending_alerts = []
    pending_events = []
    last_flush = time.monotonic()
    tshark = None
    dumpcap = None
    status = "STOPPED"

    environment = os.environ.copy()
    config_dir = Path("/tmp/netguard-wireshark")
    config_dir.mkdir(exist_ok=True)
    environment["XDG_CONFIG_HOME"] = str(config_dir)

    dumpcap_command = [
        "dumpcap", "-q", "-i", interface, "-w", str(capture_file)
    ]
    tshark_command = [
        "tshark", "-i", interface, "-l",
        "-T", "fields",
        "-E", "separator=\\t",
        "-E", "quote=d",
        "-E", "occurrence=f",
    ]
    for field in TSHARK_FIELDS:
        tshark_command.extend(["-e", field])

    print("=" * 65)
    print("                 NETGUARD LIVE DATABASE MONITOR")
    print("=" * 65)
    print(f"Interface    : {interface}")
    print(f"Local IPs    : {', '.join(sorted(local_ips)) or 'Not detected'}")
    print(f"PCAPNG file  : {capture_file}")
    print(f"Database ID  : {writer.capture_id}")
    print("\nLive packets are being analysed and saved to SQLite.")
    print("Open the dashboard at http://127.0.0.1:5000/dashboard")
    print("Press CTRL+C to stop.\n", flush=True)

    try:
        dumpcap = subprocess.Popen(
            dumpcap_command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(0.5)
        if dumpcap.poll() is not None:
            raise RuntimeError("dumpcap stopped before capture could start.")

        tshark = subprocess.Popen(
            tshark_command,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            env=environment,
        )

        reader = csv.reader(tshark.stdout, delimiter="\t", quotechar='"')
        packet_count = 0

        for row in reader:
            if len(row) != len(TSHARK_FIELDS):
                continue

            packet = parse_packet_row(row)
            if packet is None:
                continue

            packet_count += 1
            protocol = packet["protocol"]
            stats = traffic_counts.setdefault(
                protocol, {"packets": 0, "bytes": 0}
            )
            stats["packets"] += 1
            stats["bytes"] += packet["length"]

            before = set(host_monitor.get_hosts())
            host_monitor.process_packet(packet)
            after = set(host_monitor.get_hosts())

            for new_ip in after - before:
                pending_events.append({
                    "event_type": "HOST_FIRST_SEEN",
                    "source_ip": new_ip,
                    "timestamp": packet["timestamp"],
                    "description": (
                        f"Address {new_ip} was first observed in this capture. "
                        "This records observation, not device identity."
                    ),
                })

            detectors = [
                ("PortScanDetector", port_detector.process_packet(packet)),
            ]
            detectors.append(
                ("DNSMonitor", dns_monitor.process_packet(packet))
            )
            detectors.append(
                ("TrafficAnomalyDetector", anomaly_detector.process_packet(packet))
            )

            for detector_name, detected in detectors:
                if not detected:
                    continue
                alerts = detected if isinstance(detected, list) else [detected]
                for alert in alerts:
                    normalized = alert_engine.process_alert(detector_name, alert)
                    if normalized is not None:
                        pending_alerts.append(normalized)
                        alert_engine.display_alert(normalized)

            now = time.monotonic()
            if now - last_flush >= FLUSH_INTERVAL:
                host_deltas = host_delta_snapshot(host_monitor, previous_hosts)
                writer.flush(
                    host_deltas, traffic_counts, pending_alerts, pending_events
                )
                traffic_counts.clear()
                pending_alerts.clear()
                pending_events.clear()
                last_flush = now

                if packet_count % 100 == 0:
                    print(
                        f"\rPackets analysed: {packet_count} | "
                        f"SQLite session: {writer.capture_id}",
                        end="",
                        flush=True,
                    )

            if tshark.poll() is not None:
                break

        if tshark.poll() not in (None, 0):
            raise RuntimeError("TShark exited unexpectedly during live capture.")
        status = "STOPPED"

    except KeyboardInterrupt:
        print("\n\nCtrl+C received. Finalizing live capture...", flush=True)
        status = "STOPPED"
    except Exception as error:
        status = "ERROR"
        print(f"\nLive monitoring error: {error}", file=sys.stderr)
    finally:
        stop_process(tshark, "TShark")
        stop_process(dumpcap, "dumpcap")

        if tshark and tshark.stdout:
            tshark.stdout.close()

        try:
            host_deltas = host_delta_snapshot(host_monitor, previous_hosts)
            writer.flush(
                host_deltas, traffic_counts, pending_alerts, pending_events
            )
            writer.finish(status)
        except Exception as error:
            print(f"Could not finalize SQLite session: {error}", file=sys.stderr)

    # Generate the same observed-address Word report as live_capture.py.
    report_file = PROJECT_DIR / "reports" / f"unique_addresses_{stamp}.docx"
    try:
        generate_host_report(host_monitor, report_file, capture_file)
        print(f"\nHost details report saved: {report_file}")
    except Exception as error:
        print(f"\nCould not generate host details report: {error}", file=sys.stderr)

    print("\n\n" + "=" * 65)
    print("                 LIVE SESSION SUMMARY")
    print("=" * 65)
    print(f"Packets saved : {writer.total_packets}")
    print(f"Bytes saved   : {writer.total_bytes}")
    print(f"Observed hosts: {len(host_monitor.get_hosts())}")
    print(f"Alerts stored : {alert_engine.get_summary()['total_alerts']}")
    print(f"Capture file  : {capture_file}")
    print(f"Session ID    : {writer.capture_id}")
    print("=" * 65)
    print("NetGuard live monitoring stopped.")


def main():
    parser = argparse.ArgumentParser(
        description="Continuously capture, analyse, and persist NetGuard traffic."
    )
    parser.add_argument(
        "-i", "--interface",
        default=DEFAULT_INTERFACE,
        help=f"Network interface to monitor (default: {DEFAULT_INTERFACE})",
    )
    args = parser.parse_args()
    run_live_monitor(args.interface)


if __name__ == "__main__":
    main()
