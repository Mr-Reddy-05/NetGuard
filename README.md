NetGuard – Network Traffic Monitoring and Threat Detection System

A beginner-level Python-based network monitoring and threat detection prototype that captures network traffic, analyses packet metadata, monitors observed network addresses, and detects possible TCP port scanning activity.

1.  Project Overview

Project Name: NetGuard  
Project Type: Individual Cybersecurity Project  
Domain: Network Security and Traffic Monitoring  
Development Status: Day 11 Completed  
Primary Language: Python

NetGuard is designed to monitor network traffic and identify potentially suspicious activities using packet analysis and basic detection techniques.

The project uses Wireshark's command-line utilities, particularly `dumpcap` and `TShark`, to capture and analyse network traffic. Python modules process the extracted packet information to generate statistics, monitor observed network addresses, and detect possible TCP port scanning behaviour.

The system also generates Word reports containing information about observed network addresses.

2.  Project Objectives

The primary objectives of NetGuard are:

- Understand Python programming concepts required for cybersecurity development.
- Learn how to capture and analyse network traffic.
- Extract useful metadata from captured packets.
- Calculate packet statistics and protocol distributions.
- Monitor observed IP addresses and their network activity.
- Identify possible TCP port scanning behaviour.
- Generate readable reports of observed network addresses.
- Preserve captured network traffic for further investigation.

3.  Technologies and Tools Used

| Technology     | Purpose                                          |
| -------------- | ------------------------------------------------ |
| Python         | Main programming language                        |
| Wireshark      | Network protocol analysis                        |
| TShark         | Command-line packet analysis                     |
| dumpcap        | Live packet capture                              |
| PyShark        | Python interface for packet analysis experiments |
| Scapy          | Packet manipulation and experimentation          |
| Nmap           | Port scanning and detection testing              |
| pytest         | Python testing                                   |
| python-docx    | Word report generation                           |
| Linux / Ubuntu | Development environment                          |
| Git and GitHub | Version control and project management           |

4.  Project Development Progress

Day 1–8: Python Learning and Preparation

The first eight days focused on learning Python programming concepts and preparing the foundation for NetGuard.

The learning process concentrated on understanding how Python functions and data structures could be used to process network-related information.

Topics covered included:

- Understanding and creating Python functions.
- Working with dictionaries and accessing stored values.
- Using conditional statements and logical operators.
- Handling missing dictionary values using `.get()`.
- Implementing exception handling.
- Working with reusable functions.
- Understanding basic data validation.
- Setting up the Python development environment.
- Installing and managing project dependencies.
- Practising structured data processing in preparation for packet analysis.

These activities established the programming foundation needed for the later NetGuard implementation.

Day 9: Packet Capture and Packet Statistics

Day 9 focused on implementing the packet capture and analysis workflow.

Major activities:

1. Implemented live packet capture using `dumpcap`.
2. Saved captured traffic in PCAPNG format.
3. Implemented capture termination using `Ctrl+C`.
4. Used TShark to analyse captured packet files.
5. Extracted packet metadata using TShark fields.
6. Implemented packet statistics calculation.
7. Displayed protocol distribution.
8. Generated protocol hierarchy statistics.

Packet statistics implemented:

- Total packets.
- Total bytes.
- Average packet size.
- Largest packet size.
- Smallest packet size.
- Protocol distribution.

The project also established a workflow for analysing temporary copies of capture files while preserving the original PCAPNG files.

Day 10: Host Monitoring

Day 10 focused on monitoring IP addresses observed in captured network traffic.

A dedicated `HostMonitor` class was implemented in `host_monitor.py`.

Major activities:

- Identifying unique observed IP addresses.
- Classifying observed address types.
- Recording first-seen timestamps.
- Recording last-seen timestamps.
- Tracking sent and received packet counts.
- Tracking sent and received bytes.
- Recording ARP query information.
- Collecting observed MAC addresses.
- Generating a summary of observed addresses.

The host monitoring functionality provides a basic view of network activity associated with observed IP addresses.

Host summary metrics:

- Unique observed addresses.
- Observed unicast addresses.
- Special addresses.

An observed IP address does not necessarily represent a unique physical device. NetGuard therefore reports observed network addresses rather than claiming to identify individual devices.

Day 11: TCP Port Scan Detection and Host Reports

Day 11 focused on integrating basic threat detection into the NetGuard monitoring workflow.

A dedicated `PortScanDetector` class was implemented in `port_scan_detector.py`.

TCP port scan detection approach:

The detector monitors TCP packets and identifies initial SYN connection attempts.

It considers the following conditions:

- TCP SYN flag is set.
- TCP ACK flag is not set.
- Multiple distinct destination ports are contacted.
- Attempts occur within a configured time window.

Current detection configuration:

| Parameter           |                Value |
| ------------------- | -------------------: |
| Detection threshold |    15 distinct ports |
| Time window         |           10 seconds |
| Protocol            |                  TCP |
| Detection condition | Initial SYN attempts |

The detector tracks scanning activity using source and destination IP address pairs and generates a possible port scan alert when the configured threshold is reached.

The alert is heuristic-based and does not prove malicious activity.

Word report generation:

A separate `host_report.py` module was added to generate timestamped Word documents.

The reports contain:

- Report generation timestamp.
- Source capture filename.
- Observed address summary.
- Individual observed IP addresses.
- Address classifications.
- First-seen and last-seen timestamps.
- Sent and received packet counts.
- Sent and received byte counts.
- ARP query information.
- Observed MAC addresses.

The original PCAPNG capture remains preserved separately from the Word report.

5.  System Architecture

NetGuard follows a modular architecture.

```text
                  NETWORK INTERFACE
                         |
                         v
                      dumpcap
                         |
                         v
                  PCAPNG CAPTURE
                         |
                         v
                      TShark
                         |
                         v
                 PACKET METADATA
                         |
          +--------------+--------------+
          |              |              |
          v              v              v
   Packet Statistics  Host Monitor  Port Scan Detector
          |              |              |
          v              v              v
   Protocol Stats   Host Summary    Detection Alerts
                         |
                         v
                   host_report.py
                         |
                         v
                    WORD REPORT
```

Main Project Modules

| File                    | Responsibility                                                    |
| ----------------------- | ----------------------------------------------------------------- |
| `live_capture.py`       | Coordinates live capture, offline analysis and module integration |
| `packet_statistics.py`  | Calculates packet statistics and protocol distribution            |
| `host_monitor.py`       | Tracks observed network addresses and their activity              |
| `port_scan_detector.py` | Detects possible TCP port scanning behaviour                      |
| `host_report.py`        | Generates Word reports of observed hosts                          |

6.  Features Implemented

Live Network Monitoring

- Captures live traffic from a selected network interface.
- Saves captured traffic in PCAPNG format.
- Supports stopping capture using `Ctrl+C`.
- Preserves the original capture file.

Packet Analysis

- Extracts packet metadata using TShark.
- Processes IPv4, IPv6 and ARP information.
- Calculates packet statistics.
- Displays protocol distribution.
- Displays protocol hierarchy.

Host Monitoring

- Tracks unique observed network addresses.
- Records first-seen and last-seen timestamps.
- Tracks sent and received packets and bytes.
- Collects observed MAC address information.
- Displays address summary statistics.

TCP Port Scan Detection

- Monitors initial TCP SYN attempts.
- Tracks distinct destination ports.
- Uses a configurable time window and threshold.
- Generates possible port scan alerts.
- Displays source and destination IP addresses.
- Includes a warning that detection is heuristic-based.

Word Report Generation

- Generates timestamped `.docx` reports.
- Includes observed address information.
- Provides a readable summary of network observations.
- Keeps reports separate from original packet captures.

7.  Testing and Results

The following results were obtained during the successful live integration test on 7 December 2026.

Live Capture Results

| Metric                 | Observed Result |
| ---------------------- | --------------: |
| Network interface      |          `wlo1` |
| Total packets captured |           1,271 |
| Packets dropped        |               0 |
| Captured file size     |   616,560 bytes |
| Total analysed bytes   |   573,626 bytes |
| Average packet size    |    451.32 bytes |
| Largest packet         |     6,581 bytes |
| Smallest packet        |        56 bytes |

Protocol Distribution

| Protocol | Packets |
| -------- | ------: |
| ARP      |     203 |
| DNS      |      57 |
| ICMPv6   |       6 |
| IGMPv3   |       7 |
| QUIC     |      34 |
| SSL      |       3 |
| TCP      |     553 |
| TLSv1.2  |     121 |
| TLSv1.3  |     285 |
| UDP      |       2 |

Observed Address Summary

| Metric                     | Result |
| -------------------------- | -----: |
| Unique observed addresses  |     72 |
| Observed unicast addresses |     64 |
| Special addresses          |      8 |

TCP Port Scan Detection Test

A controlled Nmap TCP connect scan was performed against the user's own mobile device on the same network.

Test configuration:

```bash
nmap -Pn -sT -p 1-30 -T3 10.10.22.4
```

Observed detection alert:

```text
POSSIBLE PORT SCAN DETECTED

Source IP          : 10.10.24.221
Destination IP     : 10.10.22.4
Distinct Ports     : 15
Time Window        : 10 seconds
Destination Ports  : 3, 4, 5, 8, 9, 10, 11, 15, 20,
                     21, 22, 23, 24, 25, 26

Alert              : Possible port scan detected
Note               : This is a heuristic, not proof.
```

Nmap reported that the target was reachable and the 30 scanned TCP ports were closed.

This does not prevent detection because closed TCP ports can still receive initial SYN attempts. NetGuard detects the connection attempts rather than requiring ports to be open.

Test result: The detector successfully generated a possible port scan alert during the real capture and Nmap integration test.

8.  Technical Challenges and Solutions

TShark File Access Restrictions

TShark encountered permission restrictions when attempting to analyse capture files directly from the project directory.

Solution: The capture file is copied to a temporary location under `/tmp` before offline analysis.

The original PCAPNG file remains unchanged.

Wireshark Configuration Warning

TShark produced configuration-related permission warnings when accessing its preferences directory.

Solution: A temporary configuration directory is specified using the `XDG_CONFIG_HOME` environment variable.

Python 3.14 and PyShark Live Capture Compatibility

PyShark live capture encountered event-loop and child-watcher compatibility issues in the Python 3.14 environment.

Solution: The project uses `dumpcap` and TShark through Python's `subprocess` module for its live capture and analysis workflow.

Terminal Output Management

Printing every captured packet created excessive terminal output.

Solution: The terminal output was simplified to show packet statistics, observed address summaries, protocol hierarchy and detection alerts. Detailed host information is saved in a Word report.

9.  Current Project Limitations

NetGuard is an educational prototype. The following limitations are acknowledged:

1. Port scan detection is based on a simple heuristic and may produce false positives or miss slower scans.
2. The current detection feature focuses on TCP SYN-based scanning.
3. Observed IP addresses do not establish the identity of physical devices.
4. Host monitoring depends on the packet information available in the capture.
5. NDP solicitation and advertisement counters are not yet populated by the current packet parser.
6. The project does not yet provide a graphical dashboard.
7. The current implementation does not provide comprehensive intrusion detection or automatic blocking.
8. Encrypted application traffic is not decrypted; the project analyses available packet metadata.

9. Future Improvements

Potential improvements include:

- Implementing IPv6 Neighbor Discovery Protocol metadata extraction.
- Improving port scan detection and reducing false positives.
- Adding additional suspicious traffic detection rules.
- Implementing DNS-based anomaly monitoring.
- Developing a graphical dashboard.
- Adding real-time alert logging.
- Improving report formatting and visualisation.
- Expanding automated unit and integration tests.

11. Conclusion

By the end of Day 11, NetGuard has progressed from Python programming preparation to a working network traffic monitoring and basic threat detection prototype.

The project can capture live network traffic, preserve packet captures, extract packet metadata, calculate packet statistics, monitor observed network addresses, generate protocol hierarchy information, detect possible TCP port scanning behaviour and generate Word reports.

The successful Nmap integration test demonstrated that the TCP port scan detection module can identify a controlled scan in captured network traffic.

NetGuard will continue to be developed with a focus on improving detection capabilities, monitoring accuracy, usability and reporting.

---

Project: NetGuard – Network Traffic Monitoring and Threat Detection System  
Development Progress: Completed through Day 11  
Project Status: Working prototype; further development in progress.
