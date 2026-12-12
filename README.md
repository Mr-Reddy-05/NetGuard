# NetGuard – Network Traffic Monitoring and Threat Detection System

NetGuard is an educational, Python-based network traffic monitoring and threat-detection prototype. It captures live network traffic, analyses packet metadata, monitors observed IP addresses, identifies selected unusual traffic patterns, and produces readable reports and alerts.

The project is being developed incrementally as an individual cybersecurity learning project. It uses Wireshark command-line utilities for packet capture and analysis, with Python modules for statistics, monitoring, detection, alert handling, and reporting.

> **Project status:** Core prototype implemented through Day 14. Detection rules are heuristic-based and are intended for learning and controlled testing, not as a replacement for a production intrusion detection system.

## Table of Contents

- [Project Objectives](#project-objectives)
- [Features](#features)
- [Technologies and Tools](#technologies-and-tools)
- [Architecture and Data Flow](#architecture-and-data-flow)
- [Project Structure](#project-structure)
- [Detection Logic and Default Configuration](#detection-logic-and-default-configuration)
- [Installation](#installation)
- [Running NetGuard](#running-netguard)
- [Web Dashboard and API](#web-dashboard-and-api)
- [Testing and Validation](#testing-and-validation)
- [Capture and Database Integrity Verification](#capture-and-database-integrity-verification)
- [Development Progress](#development-progress)
- [Technical Notes](#technical-notes)
- [Limitations](#limitations)
- [Future Improvements](#future-improvements)

## Project Objectives

- Learn Python concepts through a practical cybersecurity project.
- Capture live network traffic and preserve it in PCAPNG format.
- Extract useful packet metadata using TShark.
- Calculate packet and protocol statistics.
- Monitor observed IPv4 and IPv6 addresses and their traffic activity.
- Detect possible TCP port scans.
- Monitor DNS query patterns.
- Identify configured traffic-volume and connection-pattern anomalies.
- Normalize alerts from different detection modules.
- Generate Word reports containing observed-address information.

## Features

### 1. Live Packet Capture

- Captures traffic from a selected network interface using `dumpcap`.
- Saves the original capture in PCAPNG format.
- Supports stopping a capture with `Ctrl+C`.
- Preserves the original capture for later analysis.

### 2. Packet and Protocol Analysis

- Uses TShark to extract packet metadata from saved captures.
- Supports IPv4 and IPv6 source and destination address fields.
- Extracts protocol, TCP/UDP ports, TCP flags, packet length, Ethernet addresses, ARP fields, and DNS query metadata.
- Calculates total packets, total bytes, average packet size, largest packet, and smallest packet.
- Displays protocol distribution and protocol hierarchy.

### 3. Observed Address Monitoring

The `HostMonitor` module tracks addresses observed in captured traffic. It records:

- Address classification (private unicast, public unicast, link-local, loopback, multicast, and other special categories).
- First-seen and last-seen timestamps.
- Packets and bytes sent and received.
- ARP query observations.
- MAC addresses observed in packet metadata.

NetGuard reports **observed network addresses**. An IP address or MAC address in a capture does not, by itself, establish the identity of a physical device.

### 4. TCP Port Scan Detection

The `PortScanDetector` module looks for repeated initial TCP connection attempts:

- TCP SYN flag is set.
- TCP ACK flag is not set.
- Attempts are grouped by source and destination IP pair.
- Distinct destination ports are counted within a time window.
- A possible port-scan alert is generated when the configured threshold is reached.

This is a heuristic. Normal software, diagnostics, and other network activity can also create many connection attempts.

### 5. DNS Activity Monitoring

The `DNSMonitor` module analyses DNS query metadata:

- Counts DNS queries by source IP and queried domain.
- Maintains a configurable time window.
- Detects repeated queries for the same domain.
- Optionally flags unusually long query names.
- Ignores DNS response packets for query-frequency counting.
- Uses a cooldown to reduce repeated DNS alerts.

An unusual domain or query pattern is not proof of malware or compromise. DNS monitoring also depends on DNS metadata being visible in the capture.

### 6. Traffic Anomaly Detection

The `TrafficAnomalyDetector` module uses fixed time windows and configurable thresholds to monitor:

- High packet volume from a source address.
- High byte volume from a source address.
- Repeated initial TCP connection attempts to a destination and port.
- Protocol usage when a protocol-specific threshold is configured.

The detector keeps supporting evidence such as packet and byte totals, destination counts, protocol counts, and traffic-direction counts. Direction is classified using the local interface addresses supplied to the detector; it is reported as unknown rather than guessed when the endpoints cannot be matched.

### 7. Centralized Alert Management

The `AlertEngine` module provides a common alert format for the DNS, port-scan, and traffic-anomaly detectors.

It:

- Normalizes detector-specific alert types and descriptions.
- Assigns a consistent severity label.
- Preserves detector-specific evidence.
- Includes source and destination addresses when available.
- Uses alert fingerprints and a configurable cooldown to suppress repeated alerts.
- Tracks emitted and suppressed alert counts.

The current implementation assigns **Medium** severity to port-scan and traffic-volume alerts. DNS alerts retain the severity supplied by the DNS detector. Severity is a prioritization label, not a statement that malicious activity has been confirmed.

### 8. Word Report Generation

The `host_report.py` module creates timestamped `.docx` reports containing:

- Report generation time and source capture filename.
- Summary of unique observed, unicast, and special addresses.
- Individual observed address classifications.
- First-seen and last-seen timestamps.
- Sent and received packet and byte counts.
- ARP and NDP counter columns.
- Observed MAC addresses.

The report is stored separately from the original PCAPNG capture.

## Technologies and Tools

| Technology / Tool | Purpose |
| --- | --- |
| Python | Main programming language |
| Wireshark | Network protocol analysis |
| TShark | Command-line packet metadata extraction and protocol hierarchy |
| dumpcap | Live packet capture |
| python-docx | Word report generation |
| pytest | Automated module testing |
| Nmap | Controlled port-scan testing |
| Linux / Ubuntu | Development and execution environment |
| Git and GitHub | Version control and project hosting |

The packet-processing and detection modules primarily use the Python standard library. The Flask dashboard requires `Flask`, Word report generation requires `python-docx`, and automated tests use `pytest`. Install the complete Python dependency set from `requirements.txt`.

## Architecture and Data Flow

```text
                    NETWORK INTERFACE
                            |
                         dumpcap
                            |
                +-----------+-----------+
                |                       |
                v                       v
          ORIGINAL PCAPNG          TShark stream
                |                       |
                |                 PACKET METADATA
                |                       |
                |          +------------+-------------+
                |          |            |             |
                |          v            v             v
                |     Statistics   HostMonitor   Detection Modules
                |                               DNS / Port Scan /
                |                               Traffic Anomalies
                |                                      |
                |                                      v
                |                                  AlertEngine
                |                                      |
                +----------------------+---------------+
                                       |
                                       v
                              SQLite Live Writer
                                       |
                                       v
                                SQLite Database
                                       |
                                       v
                                  Flask API
                                       |
                                       v
                                Web Dashboard
                             Overview / Hosts /
                           Traffic / Alerts /
                         Events / Capture Sessions

          Saved PCAPNG --> Offline TShark Analysis
                                  |
                                  v
                         Word Host Report
```

## Project Structure

The main modules in the repository are:

| File | Responsibility |
| --- | --- |
| `live_capture.py` | Coordinates live capture, TShark analysis, module integration, and terminal output |
| `packet_statistics.py` | Calculates packet and protocol statistics |
| `host_monitor.py` | Tracks observed network addresses and associated metadata |
| `port_scan_detector.py` | Detects possible TCP SYN-based port scanning |
| `dns_monitor.py` | Monitors DNS query frequency and long query names |
| `traffic_anomaly.py` | Detects packet-volume, byte-volume, repeated-connection, and configured protocol anomalies |
| `alert_engine.py` | Normalizes alerts, preserves evidence, assigns severity, and suppresses repeats |
| `host_report.py` | Generates observed-address Word reports |
| `backend/app.py` | Flask dashboard and JSON API |
| `backend/templates/dashboard.html` | Dashboard interface |
| `backend/static/js/` | Dashboard interactions and alert notifications |
| `backend/static/css/` | Dashboard and notification styles |
| `database/` | SQLite schema, safe migrations, and live database writer |
| `test/` | Automated pytest coverage |
| `captures/` | Stores original PCAPNG captures |
| `reports/` | Stores generated Word reports |

## Detection Logic and Default Configuration

The following values are the defaults currently used by the integrated analysis workflow. They can be adjusted in the relevant module or where the detector is initialized in `live_capture.py`.

| Detector | Setting | Current value |
| --- | --- | ---: |
| TCP port scan | Distinct destination-port threshold | 15 |
| TCP port scan | Time window | 10 seconds |
| DNS monitoring | Query-frequency threshold | 20 queries |
| DNS monitoring | Query-frequency window | 60 seconds |
| DNS monitoring | Long-name threshold | 100 characters |
| DNS monitoring | DNS alert cooldown | 60 seconds |
| Traffic anomaly | Time window | 10 seconds |
| Traffic anomaly | Packet-volume threshold | 1,000 packets |
| Traffic anomaly | Byte-volume threshold | 5 MiB (5,242,880 bytes) |
| Traffic anomaly | Repeated TCP connection threshold | 10 attempts |
| Central alert engine | Alert cooldown | 30 seconds |

Protocol-specific anomaly thresholds are configurable. The integrated workflow currently initializes them as an empty mapping, so no protocol-specific threshold rule is active by default.

## Installation

### Requirements

- Linux environment with Python 3.
- Wireshark command-line utilities: `dumpcap` and `tshark`.
- Permission to capture packets on the selected network interface.
- Python packages listed in `requirements.txt` (`Flask`, `python-docx`, and `pytest`).

### 1. Clone the repository

```bash
git clone https://github.com/Mr-Reddy-05/NetGuard.git
cd NetGuard
```

### 2. Create and activate a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### 3. Install the Python packages

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

### 4. Install Wireshark command-line tools

On Ubuntu or a Debian-based distribution:

```bash
sudo apt update
sudo apt install wireshark tshark
```

Check that the required tools are available:

```bash
dumpcap --version
tshark --version
```

Packet capture may require additional system permissions. Configure capture permissions according to your Linux distribution's Wireshark/dumpcap guidance. Do not run the application with elevated privileges unless required by your local setup.

## Running NetGuard

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Start the monitor:

```bash
python live_capture.py
```

The current `live_capture.py` configuration selects the `wlo1` interface. If your active network interface has a different name, update the `interface` value in `start_capture()` before running the program. The Flask dashboard is a separate process; start it using the instructions below.

NetGuard will:

1. Start live capture with `dumpcap`.
2. Continue capturing until you press `Ctrl+C`.
3. Preserve the original PCAPNG file.
4. Analyse the saved capture directly using TShark.
5. Run packet statistics, host monitoring, DNS monitoring, port-scan detection, and traffic-anomaly detection.
6. Display normalized alerts and summaries.
7. Generate a timestamped Word report in `reports/`.

Example output files:

```text
captures/
└── capture_YYYY-MM-DD_HH-MM-SS_microseconds.pcapng

reports/
└── unique_addresses_YYYY-MM-DD_HH-MM-SS_microseconds.docx
```

To analyse every existing `.pcapng` file directly inside `captures/` without
starting a live capture, run:

```bash
python live_capture.py --analyze-captures
```

Each successful analysis produces a Word report in `reports/`. Captures created
by a normal live-capture run continue to be analysed automatically. TShark must
have read access to `captures/`; if the installed TShark is confined by a
system security profile, its administrator must grant read access to this
project's capture directory. NetGuard does not make capture files world-readable
or change system security policy automatically.

## Web Dashboard and API

Start the Flask dashboard from the repository root in a second terminal, with the virtual environment active:

```bash
python -m backend.app
```

Open `http://127.0.0.1:5000/dashboard` in your browser. The dashboard reads the SQLite database populated by the live capture process. Start or stop packet capture separately with `python live_capture.py` in the first terminal.

The dashboard includes an overview, observed hosts, traffic analysis, security alerts, network events, and capture-session history. Its JSON API includes:

- `GET /api/summary`
- `GET /api/hosts`
- `GET /api/traffic`
- `GET /api/alerts`
- `GET /api/events`
- `GET /api/captures`
- `GET /api/captures/<capture_id>`

The dashboard loads Chart.js and web fonts from external CDNs, so those visual assets require an internet connection. Browser desktop notifications require permission, and alert audio must be enabled by the user through the dashboard control. Use a modern browser and keep the dashboard open to receive live alert notifications.

## Testing and Validation

Run the automated test suite from the repository root:

```bash
pytest -q
```

Tests use temporary SQLite databases and mocked capture processes where appropriate; they do not require live packet capture. NetGuard has also been tested using saved PCAPNG files, normal browsing traffic, and controlled network activity.

### DNS monitoring validation

An offline DNS test capture produced the following observations:

| Metric | Result |
| --- | ---: |
| DNS queries processed | 37 |
| Unique queried domains | 6 |
| Source addresses | 1 |
| High-frequency alerts | 1 |
| Long-name alerts | 0 |

The high-frequency test exercised the configured query threshold. DNS responses were excluded from query counting.

### Traffic anomaly validation

A controlled data-transfer test was used to exercise the traffic-volume thresholds. In a 10-second window, the detector generated high-byte-volume alerts for source address `10.10.19.24` when observed bytes exceeded the configured 5 MiB threshold. Packet-volume alerts were also exercised.

One recorded byte-volume observation was approximately 5,242,949 bytes against a threshold of 5,242,880 bytes.

These alerts indicate that a configured volume threshold was crossed; they do not establish malicious intent.

### Integrated capture validation – 9 December 2026

| Metric | Observed result |
| --- | ---: |
| Packets captured | 31,912 |
| Packets dropped | 0 |
| Captured bytes | 40,868,921 |
| Observed addresses in host report | 27 |
| DNS queries | 9 |
| Unique queried domains | 4 |
| DNS anomaly alerts | 0 |

The controlled HTTP transfer returned status `200`. The traffic-volume detector generated alerts during the controlled high-volume activity.

### Integrated capture validation – 10 December 2026

The capture `capture_2026-12-10_07-45-05_264566.pcapng` was analysed together with its generated observed-address report.

| Metric | Observed result |
| --- | ---: |
| Packets analysed | 1,119 |
| Capture duration | Approximately 6 seconds |
| Packets dropped | 0 |
| Observed unicast addresses | 7 |
| UDP packets | 1,113 |
| ICMPv6 packets | 4 |
| ARP packets | 2 |
| TCP packets | 0 |
| DNS packets | 0 |

The main observed flow was between `192.168.1.34` and `162.159.198.2` over UDP port 443. This is consistent with encrypted QUIC/HTTP/3 traffic, but the capture metadata alone does not establish the application protocol.

No detector threshold was reached in this short capture, so no alert was expected. A capture with no alerts is not, by itself, evidence that a network is safe.

### Alert engine validation

The central alert engine was checked for:

- Normalizing DNS, TCP port-scan, and traffic-anomaly alerts.
- Assigning severity labels consistently.
- Preserving detector evidence.
- Extracting destination addresses from top-level or nested alert details.
- Suppressing repeated alert fingerprints during the cooldown period.
- Maintaining emitted and suppressed alert summary counts.


### Capture and database integrity verification – 10 December 2026

Session 8 was used to validate the single-source live-capture pipeline and its SQLite accounting.

The capture uses one `dumpcap` stream. The stream is written to the original PCAPNG file and passed to TShark for live packet decoding and database recording. After capture stops, NetGuard analyses the saved PCAPNG file offline.

**Session details**

| Metric | Result |
| --- | ---: |
| Capture session ID | 8 |
| Interface | `wlo1` |
| Session status | `COMPLETED` |
| Packets captured | 5,273 |
| Packets received / dropped | 5,273 / 0 |
| PCAPNG file size | 5,092,272 bytes |
| Total packet bytes | 4,918,476 |
| Offline analysis packets | 5,273 |

**Protocol-level comparison**

The protocol totals recorded in SQLite's `traffic_summaries` table were compared with the offline PCAPNG analysis.

| Protocol | Packets | Bytes |
| --- | ---: | ---: |
| ARP | 8 | 442 |
| UDP | 5,265 | 4,918,034 |
| **Total** | **5,273** | **4,918,476** |

The SQLite totals matched the offline analysis exactly:

- Packet count: `5,273 = 5,273`
- Total bytes: `4,918,476 = 4,918,476`
- Protocol packet and byte totals also matched for ARP and UDP.

The test also verified that an intentional `Ctrl+C` shutdown finalized the SQLite session with status `COMPLETED`. An earlier run had been marked `FAILED` because the `tee` process received the expected SIGINT during terminal shutdown; the shutdown handling was adjusted so that this expected interrupt is not treated as a capture failure. Other non-zero `tee` exit statuses continue to be treated as errors.

This validation demonstrates matching PCAPNG, offline-analysis, and SQLite accounting for this test capture. It does not establish correctness under every possible capture failure or network condition.

## Development Progress

| Day | Work completed |
| --- | --- |
| Days 1–8 | Python fundamentals, functions, dictionaries, conditionals, exception handling, reusable logic, and project environment preparation |
| Day 9 | Live packet capture, PCAPNG storage, TShark extraction, packet statistics, protocol distribution, and protocol hierarchy |
| Day 10 | Observed IPv4/IPv6 address monitoring, address classification, timestamps, packet/byte counters, ARP observations, and MAC metadata |
| Day 11 | TCP SYN-based port-scan detection and timestamped Word host reports |
| Day 12 | DNS query monitoring, query-frequency detection, long-query-name checks, and DNS activity summaries |
| Day 13 | Fixed-window traffic anomaly detection for packet volume, byte volume, repeated TCP connection attempts, and configurable protocol thresholds |
| Day 14 | Centralized alert normalization, severity assignment, evidence preservation, cooldown-based suppression, and unified alert summary |
| Dashboard integration | Flask web dashboard, JSON APIs, SQLite-backed capture/session history, host/traffic/alert/event views |
| Notification integration | Browser desktop notifications and severity-based in-dashboard alert sounds/cards |

## Technical Notes

### TShark access and configuration

In the development environment, direct TShark access to capture files from the project directory encountered permission/AppArmor restrictions in some execution contexts. The analysis workflow therefore copies the capture to a temporary directory before reading it.

The application also uses a temporary Wireshark configuration directory through `XDG_CONFIG_HOME`. The original PCAPNG file is preserved.

### Single-source capture, database recording, and offline analysis

During live capture, NetGuard uses one `dumpcap` stream. The stream is duplicated: one copy is saved as the original PCAPNG file, while the other is decoded by TShark and recorded in SQLite. This avoids relying on two independent live capture processes for the PCAPNG and database packet streams.

After capture stops, NetGuard also analyses the saved PCAPNG file offline to produce the terminal statistics, protocol hierarchy, alerts, and host report. The SQLite session stores capture metadata, packet and byte totals, protocol summaries, observed hosts, alerts, and events.

The Session 8 validation above confirmed matching packet and byte totals between the saved capture's offline analysis and the SQLite records for that run.

### Encrypted traffic

NetGuard analyses available packet metadata. It does not decrypt TLS, QUIC, or other encrypted application payloads.

## Limitations

1. NetGuard is an educational prototype, not a production-grade IDS or IPS.
2. Detection rules use configurable thresholds and heuristics; false positives and false negatives are possible.
3. Port-scan detection currently focuses on initial TCP SYN attempts.
4. Traffic anomaly thresholds are fixed-window rules and may not represent every network's normal baseline.
5. Protocol-specific traffic thresholds are configurable but are not enabled in the default integrated configuration.
6. DNS detection depends on DNS query metadata being visible in the capture; encrypted DNS may limit visibility.
7. Observed addresses do not prove the identity of physical devices or users.
8. Traffic direction depends on known local interface addresses; unknown direction is not guessed.
9. The host monitor contains ARP and NDP counters, but the current TShark extraction pipeline does not yet populate all NDP fields.
10. The project does not decrypt application traffic or automatically block traffic.
11. The capture interface is currently configured as `wlo1` in `live_capture.py` and may need to be changed on another system.

## Future Improvements

- Complete IPv6 Neighbor Discovery metadata extraction and integration.
- Add more robust baseline-based anomaly detection.
- Expand protocol-specific detection rules and validation.
- Add more controlled integration tests for each detector.
- Improve alert persistence and exportable alert reports.
- Make network-interface selection configurable.
- Improve configuration management and deployment documentation.

## Conclusion

NetGuard has grown from a Python learning exercise into a modular network-monitoring and threat-detection prototype with a Flask web dashboard. It can capture and preserve live network traffic, analyse packet metadata, calculate protocol statistics, monitor observed network addresses, detect selected DNS and traffic anomalies, identify possible TCP port scans, centralize alerts, persist capture and alert data in SQLite, present historical and live monitoring views, deliver browser notifications, and generate Word reports.

The project is being developed incrementally, with each detection feature validated through controlled tests and saved packet captures. Its alerts are intended to guide further investigation rather than make definitive security judgments.

---

Project: NetGuard – Network Traffic Monitoring and Threat Detection System  
Development Progress: Completed through Day 14  
Project Status: Integrated educational prototype; detection remains heuristic-based and further development is possible.
