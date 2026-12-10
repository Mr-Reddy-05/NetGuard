import os
import json
os.umask(0o027)
import subprocess
import csv
import shutil
import tempfile
import os

from pathlib import Path
from datetime import datetime

from packet_statistics import calculate_statistics
from host_monitor import HostMonitor
from port_scan_detector import PortScanDetector
from host_report import generate_host_report
from dns_monitor import DNSMonitor
from traffic_anomaly import TrafficAnomalyDetector
from alert_engine import AlertEngine



def process_packet(
    row,
    host_monitor,
    port_scan_detector,
    dns_monitor=None,
    traffic_anomaly_detector=None,
    alert_engine=None
):
    """Process one TShark row and update NetGuard analysis modules."""

    (
        timestamp,
        ipv4_src,
        ipv6_src,
        ipv4_dst,
        ipv6_dst,
        protocol,
        tcp_src,
        tcp_dst,
        udp_src,
        udp_dst,
        tcp_syn,
        tcp_ack,
        length,
        arp_src_ip,
        arp_dst_ip,
        eth_src,
        eth_dst,
        dns_query_name,
        dns_is_response
    ) = row

    # Support both IPv4 and IPv6.
    src_ip = ipv4_src or ipv6_src
    dst_ip = ipv4_dst or ipv6_dst

    try:
        packet_length = int(length)
        packet_timestamp = float(timestamp)
    except (ValueError, TypeError):
        return None

    packet = {
        "timestamp": packet_timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol or "UNKNOWN",
        "tcp_src": tcp_src,
        "tcp_dst": tcp_dst,
        "udp_src": udp_src,
        "udp_dst": udp_dst,
        "tcp_syn": tcp_syn,
        "tcp_ack": tcp_ack,
        "length": packet_length,
        "arp_src_ip": arp_src_ip,
        "arp_dst_ip": arp_dst_ip,
        "eth_src": eth_src,
        "eth_dst": eth_dst,

        # Day 12: DNS metadata.
        "dns_query_name": dns_query_name,
        "dns_is_response": dns_is_response
    }

    # Day 10: update observed network addresses.
    host_monitor.process_packet(packet)

    # Day 11: detect possible TCP port scanning.
    port_scan_alert = port_scan_detector.process_packet(packet)

    if port_scan_alert:
        if alert_engine is not None:
            normalized = alert_engine.process_alert(
                "PortScanDetector", port_scan_alert
            )
            if normalized is not None:
                alert_engine.display_alert(normalized)
        else:
            # Preserve compatibility with older direct callers.
            port_scan_detector.display_alert(port_scan_alert)

    # Day 12: analyse DNS activity.
    if dns_monitor is not None:

        dns_alerts = dns_monitor.process_packet(packet)

        for dns_alert in dns_alerts:
            if alert_engine is not None:
                normalized = alert_engine.process_alert(
                    "DNSMonitor", dns_alert
                )
                if normalized is not None:
                    alert_engine.display_alert(normalized)
            else:
                dns_monitor.display_alert(dns_alert)

    # Day 13: detect unusual traffic patterns.
    if traffic_anomaly_detector is not None:

        anomaly_alerts = traffic_anomaly_detector.process_packet(packet)

        for anomaly_alert in anomaly_alerts:
            if alert_engine is not None:
                normalized = alert_engine.process_alert(
                    "TrafficAnomalyDetector", anomaly_alert
                )
                if normalized is not None:
                    alert_engine.display_alert(normalized)
            else:
                traffic_anomaly_detector.display_alert(anomaly_alert)

    return packet


def display_statistics(packets):
    """Calculate and display packet statistics."""

    result = calculate_statistics(packets)

    print("\n" + "=" * 55)
    print("                 PACKET STATISTICS")
    print("=" * 55)

    print(f"Total Packets       : {result['total_packets']}")
    print(f"Total Bytes         : {result['total_bytes']}")
    print(
        f"Average Packet Size : "
        f"{result['average_packet_size']:.2f} bytes"
    )
    print(f"Largest Packet      : {result['largest_packet_size']}")
    print(f"Smallest Packet     : {result['smallest_packet_size']}")

    print("\nProtocol Distribution:")

    if result["protocol_counts"]:
        for protocol, count in sorted(result["protocol_counts"].items()):
            print(f"{protocol:<15}: {count}")
    else:
        print("No packets captured.")

    print("=" * 55)


def display_host_summary(host_monitor):
    """Display only the compact observed-address summary."""

    hosts = host_monitor.get_hosts()

    unicast_count = sum(
        1 for host in hosts.values()
        if "UNICAST" in host["type"] or host["type"] == "LINK-LOCAL"
    )

    special_count = len(hosts) - unicast_count

    print("\n" + "=" * 75)
    print(f"Unique Observed Addresses : {len(hosts)}")
    print(f"Observed Unicast Addresses: {unicast_count}")
    print(f"Special Addresses         : {special_count}")
    print("=" * 75)


def get_tshark_environment():
    """Use a temporary Wireshark configuration directory."""

    environment = os.environ.copy()

    config_directory = Path("/tmp/netguard-wireshark")
    config_directory.mkdir(exist_ok=True)

    environment["XDG_CONFIG_HOME"] = str(config_directory)

    return environment


def get_interface_addresses(interface):
    """Return IPv4 and IPv6 addresses assigned to a network interface."""

    try:
        result = subprocess.run(
            ["ip", "-j", "address", "show", "dev", interface],
            capture_output=True,
            text=True,
            check=True
        )

        interface_data = json.loads(result.stdout)
        addresses = set()

        for interface_entry in interface_data:
            for address_info in interface_entry.get("addr_info", []):
                address = address_info.get("local")
                if address:
                    addresses.add(address)

        return addresses

    except (
        FileNotFoundError,
        subprocess.CalledProcessError,
        json.JSONDecodeError
    ):
        return set()

def analyze_capture(capture_file, alert_engine=None, local_ips=None):
    """Analyse the saved PCAPNG using TShark.

    local_ips contains the IPv4/IPv6 addresses assigned to the capture interface.
    It is optional to preserve compatibility with existing callers.
    """

    if alert_engine is None:
        alert_engine = AlertEngine(cooldown=30)

    print("\nPreparing capture for offline analysis...")

    packets = []

    # Day 10: observed network address monitoring.
    host_monitor = HostMonitor()

    # Day 11: TCP port scan detection.
    port_scan_detector = PortScanDetector(
        time_window=10,
        threshold=15
    )

    # Day 12: DNS activity monitoring.
    dns_monitor = DNSMonitor(
        time_window=60,
        frequency_threshold=20,
        long_name_threshold=100,
        alert_cooldown=60
    )

    # Day 13: unusual traffic pattern detection.
    traffic_anomaly_detector = TrafficAnomalyDetector(
        time_window=10,
        packet_threshold=1000,
        byte_threshold=5 * 1024 * 1024,
        connection_threshold=10,
        protocol_thresholds={},
        local_ips=local_ips
    )

    environment = get_tshark_environment()

    # Use a temporary capture copy to work around AppArmor restrictions.
    with tempfile.TemporaryDirectory(prefix="netguard_") as temp_directory:

        temporary_capture = Path(temp_directory) / "analysis.pcapng"

        shutil.copy2(capture_file, temporary_capture)

        command = [
            "tshark",
            "-r", str(temporary_capture),
            "-T", "fields",
            "-E", "separator=\t",
            "-E", "quote=d",

            # Packet timestamp.
            "-e", "frame.time_epoch",

            # IPv4 and IPv6 addresses.
            "-e", "ip.src",
            "-e", "ipv6.src",
            "-e", "ip.dst",
            "-e", "ipv6.dst",

            # Protocol.
            "-e", "_ws.col.Protocol",

            # TCP and UDP ports.
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "udp.srcport",
            "-e", "udp.dstport",

            # TCP flags.
            "-e", "tcp.flags.syn",
            "-e", "tcp.flags.ack",

            # Packet length.
            "-e", "frame.len",

            # ARP information.
            "-e", "arp.src.proto_ipv4",
            "-e", "arp.dst.proto_ipv4",

            # Ethernet addresses.
            "-e", "eth.src",
            "-e", "eth.dst",

            # Day 12: DNS information.
            "-e", "dns.qry.name",
            "-e", "dns.flags.response"
        ]

        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
            env=environment
        )

        try:
            reader = csv.reader(process.stdout, delimiter="\t")

            for row in reader:

                if len(row) != 19:
                    continue

                packet = process_packet(
                    row,
                    host_monitor,
                    port_scan_detector,
                    dns_monitor,
                    traffic_anomaly_detector,
                    alert_engine
                )

                if packet is not None:

                    packets.append({
                        "protocol": packet["protocol"],
                        "length": packet["length"]
                    })

            stderr_output = (
                process.stderr.read() if process.stderr else ""
            )

            return_code = process.wait()

            if return_code != 0:
                raise RuntimeError(
                    "TShark packet analysis failed:\n" + stderr_output
                )

        finally:

            if process.stdout:
                process.stdout.close()

            if process.stderr:
                process.stderr.close()

        # Protocol hierarchy.
        hierarchy_command = [
            "tshark",
            "-r", str(temporary_capture),
            "-q",
            "-z", "io,phs"
        ]

        hierarchy_result = subprocess.run(
            hierarchy_command,
            capture_output=True,
            text=True,
            env=environment
        )

        if hierarchy_result.returncode != 0:
            raise RuntimeError(
                "TShark protocol hierarchy analysis failed:\n"
                + hierarchy_result.stderr
            )

        hierarchy = hierarchy_result.stdout

    return packets, hierarchy, host_monitor, dns_monitor


def display_hierarchy(hierarchy):
    """Display the complete protocol hierarchy."""

    print("\n" + "=" * 55)
    print("                 PROTOCOL HIERARCHY")
    print("=" * 55)

    if hierarchy.strip():
        print(hierarchy)
    else:
        print("No protocol hierarchy available.")

    print("=" * 55)


def start_capture():

    interface = "wlo1"

    # Capture the interface's assigned IPv4/IPv6 addresses so the anomaly
    # detector can classify inbound and outbound traffic accurately.
    local_ips = get_interface_addresses(interface)

    project_directory = Path(__file__).resolve().parent

    capture_directory = project_directory / "captures"
    capture_directory.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S_%f")

    capture_file = capture_directory / f"capture_{timestamp}.pcapng"

    command = [
        "dumpcap",
        "-q",
        "-i", interface,
        "-w", str(capture_file)
    ]

    process = None

    try:

        print("=" * 55)
        print("                 NETGUARD LIVE MONITOR")
        print("=" * 55)

        print(f"\nInterface : {interface}")
        print(f"Saving to : {capture_file}")

        print("\nMonitoring network traffic continuously.")
        print("Press CTRL+C to stop monitoring.\n", flush=True)

        process = subprocess.Popen(command)
        process.wait()

    except KeyboardInterrupt:

        print("\n\nCtrl+C detected. Stopping capture...", flush=True)

    except FileNotFoundError as error:

        print(f"\nRequired program not found: {error}")
        return

    finally:

        if process is not None:
            process.wait()

        print("\nCapture stopped.")

    if not capture_file.exists() or capture_file.stat().st_size == 0:

        print("\nNo valid capture file was created.")
        return

    print("\nOriginal PCAPNG saved successfully:")
    print(capture_file)

    print(f"File size: {capture_file.stat().st_size} bytes")

    try:

        # Day 14: one central engine manages alerts from every detector.
        alert_engine = AlertEngine(cooldown=30)

        packets, hierarchy, host_monitor, dns_monitor = analyze_capture(
            capture_file,
            alert_engine,
            local_ips
        )

        # 1. Packet statistics.
        display_statistics(packets)

        # 2. Save observed-host details to a Word document.
        report_directory = project_directory / "reports"

        report_file = report_directory / (
            f"unique_addresses_{timestamp}.docx"
        )

        generate_host_report(
            host_monitor,
            report_file,
            capture_file
        )

        print("\nHOST DETAILS REPORT")
        print(f"Saved Word report : {report_file}")

        # 3. Compact unique-address summary.
        display_host_summary(host_monitor)

        # 4. Day 12: DNS activity summary.
        dns_monitor.display_summary()

        # 5. Protocol hierarchy.
        display_hierarchy(hierarchy)

        # 6. Day 14: unified alert summary.
        alert_summary = alert_engine.get_summary()

        print("\n" + "=" * 65)
        print("                 CENTRAL ALERT SUMMARY")
        print("=" * 65)
        print(f"Total Alerts Processed : {alert_summary['total_alerts']}")
        print(f"Suppressed Alerts      : {alert_summary['suppressed_alerts']}")
        print(f"Active Alert Identities: {alert_summary['active_fingerprints']}")
        print("=" * 65)

    except Exception as error:

        print(f"\nAnalysis error: {error}")

        print("Your original PCAPNG file is still saved safely.")

    print("\nNetGuard session completed.")


if __name__ == "__main__":
    start_capture()