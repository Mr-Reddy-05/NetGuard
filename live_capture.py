import os
import json
import argparse
os.umask(0o027)
import subprocess
import signal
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
from database.live_writer import LiveDatabaseWriter



def process_packet(
    row,
    host_monitor,
    port_scan_detector,
    dns_monitor=None,
    traffic_anomaly_detector=None,
    alert_engine=None,
    db_writer=None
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
                "PortScanDetector", port_scan_alert, packet=packet
            )
            if normalized is not None:
                alert_engine.display_alert(normalized)
                if db_writer is not None:
                    db_writer.save_alert(normalized)
        else:
            # Preserve compatibility with older direct callers.
            port_scan_detector.display_alert(port_scan_alert)

    # Day 12: analyse DNS activity.
    if dns_monitor is not None:

        dns_alerts = dns_monitor.process_packet(packet)

        for dns_alert in dns_alerts:
            if alert_engine is not None:
                normalized = alert_engine.process_alert(
                    "DNSMonitor", dns_alert, packet=packet
                )
                if normalized is not None:
                    alert_engine.display_alert(normalized)
                    if db_writer is not None:
                        db_writer.save_alert(normalized)
            else:
                dns_monitor.display_alert(dns_alert)

    # Day 13: detect unusual traffic patterns.
    if traffic_anomaly_detector is not None:

        anomaly_alerts = traffic_anomaly_detector.process_packet(packet)

        for anomaly_alert in anomaly_alerts:
            if alert_engine is not None:
                normalized = alert_engine.process_alert(
                    "TrafficAnomalyDetector", anomaly_alert, packet=packet
                )
                if normalized is not None:
                    alert_engine.display_alert(normalized)
                    if db_writer is not None:
                        db_writer.save_alert(normalized)
            else:
                traffic_anomaly_detector.display_alert(anomaly_alert)

    # Persist packet/protocol totals and the latest host counters in batches.
    if db_writer is not None:
        db_writer.record_packet(packet, host_monitor)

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


def stop_capture_process(process, process_name, timeout=8):
    """Stop a capture process gracefully, with guarded fallbacks.

    Returns True when the process has exited, otherwise False.
    """
    if process is None:
        return True

    if process.poll() is not None:
        return True

    # SIGINT is the graceful stop signal for TShark and Dumpcap.
    try:
        process.send_signal(signal.SIGINT)
    except ProcessLookupError:
        return True
    except PermissionError as error:
        print(
            f"Permission denied sending SIGINT to {process_name}: {error}",
            flush=True
        )
    except OSError as error:
        print(
            f"Could not send SIGINT to {process_name}: {error}",
            flush=True
        )

    try:
        process.wait(timeout=timeout)
        return True
    except subprocess.TimeoutExpired:
        print(
            f"{process_name} did not stop after SIGINT; trying SIGTERM.",
            flush=True
        )
    except ChildProcessError:
        return process.poll() is not None

    try:
        process.terminate()
    except ProcessLookupError:
        return True
    except PermissionError as error:
        print(
            f"Permission denied sending SIGTERM to {process_name}: {error}",
            flush=True
        )
    except OSError as error:
        print(
            f"Could not send SIGTERM to {process_name}: {error}",
            flush=True
        )

    try:
        process.wait(timeout=3)
        return True
    except subprocess.TimeoutExpired:
        print(
            f"{process_name} is still running; trying SIGKILL.",
            flush=True
        )
    except ChildProcessError:
        return process.poll() is not None

    try:
        process.kill()
    except ProcessLookupError:
        return True
    except PermissionError as error:
        print(
            f"Permission denied sending SIGKILL to {process_name}: {error}",
            flush=True
        )
        return False
    except OSError as error:
        print(
            f"Could not send SIGKILL to {process_name}: {error}",
            flush=True
        )
        return False

    try:
        process.wait(timeout=3)
        return True
    except (subprocess.TimeoutExpired, ChildProcessError):
        return process.poll() is not None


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


def analyze_captures_directory(capture_directory=None):
    """Analyse every PCAPNG file in a directory and report per-file failures.

    Returns the number of successfully analysed captures.
    """
    project_directory = Path(__file__).resolve().parent
    capture_directory = (
        Path(capture_directory) if capture_directory is not None
        else project_directory / "captures"
    )
    capture_files = sorted(capture_directory.glob("*.pcapng"))
    if not capture_files:
        print(f"No .pcapng files found in: {capture_directory}")
        return 0

    report_directory = capture_directory.parent / "reports"
    report_directory.mkdir(parents=True, exist_ok=True)
    successful = 0

    for capture_file in capture_files:
        print("\n" + "=" * 70)
        print(f"ANALYSING CAPTURE: {capture_file.name}")
        print("=" * 70)
        alert_engine = AlertEngine(cooldown=30)
        try:
            packets, hierarchy, host_monitor, dns_monitor = analyze_capture(
                capture_file, alert_engine
            )
            display_statistics(packets)
            report_file = report_directory / (
                f"unique_addresses_{capture_file.stem}.docx"
            )
            generate_host_report(host_monitor, report_file, capture_file)
            print("\nHOST DETAILS REPORT")
            print(f"Saved Word report : {report_file}")
            display_host_summary(host_monitor)
            dns_monitor.display_summary()
            display_hierarchy(hierarchy)
            summary = alert_engine.get_summary()
            print("\nCENTRAL ALERT SUMMARY")
            print(f"Total Alerts Processed : {summary['total_alerts']}")
            print(f"Suppressed Alerts      : {summary['suppressed_alerts']}")
            print(f"Active Alert Identities: {summary['active_fingerprints']}")
            successful += 1
        except Exception as error:
            print(f"Could not analyse {capture_file.name}: {error}")
            continue

    print(
        f"\nOffline analysis completed: {successful} of "
        f"{len(capture_files)} capture(s) processed successfully."
    )
    return successful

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

    local_ips = get_interface_addresses(interface)
    project_directory = Path(__file__).resolve().parent

    capture_directory = project_directory / "captures"
    capture_directory.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S_%f")
    capture_file = capture_directory / f"capture_{timestamp}.pcapng"

    # Dumpcap is the single live capture source. Its PCAPNG byte stream is
    # duplicated by tee: one identical copy is saved to disk and the other
    # is decoded by TShark for the existing packet-processing pipeline.
    dumpcap_command = [
        "dumpcap",
        "-q",
        "-i", interface,
        "-w", "-"
    ]

    tshark_command = [
        "tshark",
        "-r", "-",
        "-l",
        "-T", "fields",
        "-E", "separator=\t",
        "-E", "quote=d",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ipv6.src",
        "-e", "ip.dst",
        "-e", "ipv6.dst",
        "-e", "_ws.col.Protocol",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "udp.srcport",
        "-e", "udp.dstport",
        "-e", "tcp.flags.syn",
        "-e", "tcp.flags.ack",
        "-e", "frame.len",
        "-e", "arp.src.proto_ipv4",
        "-e", "arp.dst.proto_ipv4",
        "-e", "eth.src",
        "-e", "eth.dst",
        "-e", "dns.qry.name",
        "-e", "dns.flags.response"
    ]

    host_monitor = HostMonitor()
    port_scan_detector = PortScanDetector(time_window=10, threshold=15)
    dns_monitor = DNSMonitor(
        time_window=60,
        frequency_threshold=20,
        long_name_threshold=100,
        alert_cooldown=60
    )
    traffic_anomaly_detector = TrafficAnomalyDetector(
        time_window=10,
        packet_threshold=1000,
        byte_threshold=5 * 1024 * 1024,
        connection_threshold=10,
        protocol_thresholds={},
        local_ips=local_ips
    )
    live_alert_engine = AlertEngine(cooldown=30)

    dumpcap_process = None
    tee_process = None
    tshark_process = None
    db_writer = None
    reader = None
    capture_status = "COMPLETED"
    stop_requested = False

    def process_live_rows(packet_reader):
        """Feed decoded rows through the existing NetGuard pipeline."""
        for row in packet_reader:
            if len(row) != 19:
                continue

            process_packet(
                row,
                host_monitor,
                port_scan_detector,
                dns_monitor,
                traffic_anomaly_detector,
                live_alert_engine,
                db_writer
            )

    try:
        print("=" * 55)
        print("                 NETGUARD LIVE MONITOR")
        print("=" * 55)
        print(f"\nInterface : {interface}")
        print(f"Saving to : {capture_file}")
        print("\nLive packet analysis and database integration are starting.")
        print("Press CTRL+C to stop monitoring.\n", flush=True)

        # Open the database session before capture starts, so the first packet
        # in the PCAPNG stream is also eligible for SQLite persistence.
        try:
            db_writer = LiveDatabaseWriter(
                interface=interface,
                capture_file=capture_file,
                flush_every=50
            )
            print(
                f"SQLite session created: {db_writer.capture_id}",
                flush=True
            )
        except Exception as error:
            print(
                f"Database integration unavailable; capture will continue: {error}",
                flush=True
            )

        dumpcap_process = subprocess.Popen(
            dumpcap_command,
            stdout=subprocess.PIPE
        )

        tee_process = subprocess.Popen(
            ["tee", str(capture_file)],
            stdin=dumpcap_process.stdout,
            stdout=subprocess.PIPE
        )

        # Close the parent's duplicate descriptors. The child processes keep
        # their pipe ends, allowing EOF to propagate cleanly during shutdown.
        dumpcap_process.stdout.close()

        tshark_process = subprocess.Popen(
            tshark_command,
            stdin=tee_process.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
            env=get_tshark_environment()
        )
        tee_process.stdout.close()

        reader = csv.reader(tshark_process.stdout, delimiter="\t")
        process_live_rows(reader)

        tshark_return_code = tshark_process.wait()
        if tshark_return_code != 0:
            capture_status = "FAILED"
            print(
                f"TShark live packet stream exited with status {tshark_return_code}.",
                flush=True
            )

    except KeyboardInterrupt:
        stop_requested = True
        print("\n\nCtrl+C detected. Stopping live monitoring...", flush=True)

    except FileNotFoundError as error:
        capture_status = "FAILED"
        print(f"\nRequired program not found: {error}")

    except Exception as error:
        capture_status = "FAILED"
        print(f"\nLive monitoring error: {error}")

    finally:
        # Stop the one capture source first. This closes Dumpcap's PCAPNG
        # stream; tee then finishes writing the exact same bytes to the file.
        dumpcap_stopped = stop_capture_process(
            dumpcap_process, "Dumpcap"
        )

        if not dumpcap_stopped:
            capture_status = "FAILED"
            print(
                "WARNING: Dumpcap could not be confirmed stopped.",
                flush=True
            )

        # Release any parent-side pipe descriptors left open by a partial
        # startup failure. On the normal path these descriptors are already
        # closed immediately after their downstream process is launched.
        if dumpcap_process is not None and dumpcap_process.stdout is not None:
            if not dumpcap_process.stdout.closed:
                dumpcap_process.stdout.close()

        if tee_process is not None and tee_process.stdout is not None:
            if not tee_process.stdout.closed:
                tee_process.stdout.close()

        # Drain every remaining decoded row before finalizing SQLite. This is
        # important: TShark must finish reading the tee stream, and all rows
        # from that stream must reach the database before the session closes.
        if reader is not None:
            try:
                process_live_rows(reader)
            except Exception as error:
                capture_status = "FAILED"
                print(
                    f"Could not finish processing the decoded packet stream: {error}",
                    flush=True
                )

        # Once TShark reaches EOF it closes its input and tee can exit.
        if tee_process is not None:
            try:
                tee_return_code = tee_process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                capture_status = "FAILED"
                print("tee did not finish writing the PCAPNG file; stopping it.", flush=True)
                try:
                    tee_process.terminate()
                    tee_return_code = tee_process.wait(timeout=3)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        tee_process.kill()
                        tee_return_code = tee_process.wait(timeout=3)
                    except (OSError, subprocess.TimeoutExpired):
                        tee_return_code = -1

            # When the user presses Ctrl+C, tee may also receive SIGINT
            # from the terminal process group. That is an expected shutdown
            # result, not a capture failure. Other non-zero exits remain errors.
            expected_tee_interrupt = (
                stop_requested and tee_return_code == -signal.SIGINT
            )

            if tee_return_code != 0 and not expected_tee_interrupt:
                capture_status = "FAILED"
                print(
                    f"PCAPNG stream writer (tee) exited with status {tee_return_code}.",
                    flush=True
                )

        if tshark_process is not None:
            try:
                tshark_return_code = tshark_process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                capture_status = "FAILED"
                print("TShark did not finish after the capture stream closed.", flush=True)
                tshark_return_code = None

            if tshark_return_code not in (None, 0):
                capture_status = "FAILED"
                print(
                    f"TShark live packet stream exited with status {tshark_return_code}.",
                    flush=True
                )

            if tshark_process.stdout is not None:
                try:
                    tshark_process.stdout.close()
                except OSError as error:
                    print(f"Could not close TShark output: {error}", flush=True)

        # Always attempt to finalize SQLite, even if process shutdown failed.
        if db_writer is not None:
            try:
                db_writer.finish(host_monitor, status=capture_status)
                print("Live database session finalized.", flush=True)
            except Exception as error:
                print(f"Could not finalize database session: {error}", flush=True)

        print("\nCapture stopped.", flush=True)

    if not capture_file.exists() or capture_file.stat().st_size == 0:
        print("\nNo valid capture file was created.")
        return

    print("\nOriginal PCAPNG saved successfully:")
    print(capture_file)
    print(f"File size: {capture_file.stat().st_size} bytes")

    try:
        # Preserve the existing end-of-capture analysis and Word report.
        alert_engine = AlertEngine(cooldown=30)

        packets, hierarchy, final_host_monitor, final_dns_monitor = analyze_capture(
            capture_file,
            alert_engine,
            local_ips
        )

        display_statistics(packets)

        report_directory = project_directory / "reports"
        report_file = report_directory / (
            f"unique_addresses_{timestamp}.docx"
        )

        generate_host_report(
            final_host_monitor,
            report_file,
            capture_file
        )

        print("\nHOST DETAILS REPORT")
        print(f"Saved Word report : {report_file}")

        display_host_summary(final_host_monitor)
        final_dns_monitor.display_summary()
        display_hierarchy(hierarchy)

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
    parser = argparse.ArgumentParser(description="NetGuard network traffic monitor")
    parser.add_argument(
        "--analyze-captures",
        action="store_true",
        help="analyse all PCAPNG files in the captures directory without live capture"
    )
    parser.add_argument(
        "--capture-directory",
        type=Path,
        default=None,
        help="optional directory containing PCAPNG files (used with --analyze-captures)"
    )
    args = parser.parse_args()
    if args.analyze_captures:
        analyze_captures_directory(args.capture_directory)
    else:
        start_capture()