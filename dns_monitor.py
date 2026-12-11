
from collections import defaultdict, deque


class DNSMonitor:

    def __init__(
        self,
        time_window=60,
        frequency_threshold=20,
        long_name_threshold=100,
        alert_cooldown=60
    ):
        self.time_window = time_window
        self.frequency_threshold = frequency_threshold
        self.long_name_threshold = long_name_threshold
        self.alert_cooldown = alert_cooldown

        # Track DNS queries by source IP and domain.
        self.query_history = defaultdict(deque)
        self.query_destination_history = defaultdict(deque)

        # Prevent repeated frequency alerts.
        self.last_frequency_alert = {}

        # Prevent repeated long-domain alerts.
        self.last_long_name_alert = {}

        # DNS statistics.
        self.total_queries = 0
        self.unique_domains = set()
        self.source_ips = set()

        self.frequency_alert_count = 0
        self.long_name_alert_count = 0

    def _is_dns_query(self, response_flag):
    # """
    # Return True only for DNS query packets.
    # TShark may represent dns.flags.response as:
    # False / True or 0 / 1.
    # """

        value = str(response_flag).strip().lower()

        return value in ("0", "false")
    
    def process_packet(self, packet):
        """Process DNS metadata and identify unusual query patterns."""

        alerts = []

        domain = packet.get("dns_query_name")
        response_flag = packet.get("dns_is_response")
        src_ip = packet.get("src_ip")
        dst_ip = packet.get("dst_ip")
        dst_ip = str(dst_ip).strip() if dst_ip else None
        timestamp = packet.get("timestamp")

        # Ignore packets without DNS query information.
        if not domain or not src_ip:
            return alerts

        # Only process DNS queries, not responses.
        if not self._is_dns_query(response_flag):
            return alerts

        try:
            timestamp = float(timestamp)
        except (ValueError, TypeError):
            return alerts

        # Normalize domain names.
        domain = domain.strip().lower().rstrip(".")

        if not domain:
            return alerts

        self.total_queries += 1
        self.unique_domains.add(domain)
        self.source_ips.add(src_ip)

        # Track queries for this source IP and domain.
        key = (src_ip, domain)
        history = self.query_history[key]
        dst_history = self.query_destination_history[key]

        # Remove queries outside the configured time window.
        while (
            history
            and history[0] <= timestamp - self.time_window
        ):
            history.popleft()

        while (
            dst_history
            and dst_history[0][0] <= timestamp - self.time_window
        ):
            dst_history.popleft()

        # Record the current DNS query.
        history.append(timestamp)
        dst_history.append((timestamp, dst_ip))

        unique_dst_ips = sorted({
            target_ip for _, target_ip in dst_history if target_ip
        })
        frequency_destination_ip = (
            unique_dst_ips[0] if len(unique_dst_ips) == 1 else None
        )

        # Check query frequency.
        if len(history) >= self.frequency_threshold:

            previous_alert = self.last_frequency_alert.get(key)

            if (
                previous_alert is None
                or timestamp - previous_alert >= self.alert_cooldown
            ):

                self.last_frequency_alert[key] = timestamp
                self.frequency_alert_count += 1

                freq_alert = {
                    "rule_name": "DNS_HIGH_QUERY_FREQUENCY",
                    "source_ip": src_ip,
                    "destination_ip": frequency_destination_ip,
                    "domain": domain,
                    "query_count": len(history),
                    "time_window": self.time_window,
                    "threshold": self.frequency_threshold,
                    "timestamp": timestamp,
                    "severity": "Medium",
                    "reason": (
                        "The source IP generated an unusually high "
                        "number of DNS queries for the same domain."
                    )
                }
                if len(unique_dst_ips) > 1:
                    freq_alert["destination_ips"] = unique_dst_ips
                alerts.append(freq_alert)

        # Check for unusually long domain names.
        if len(domain) > self.long_name_threshold:

            previous_alert = self.last_long_name_alert.get(key)

            if (
                previous_alert is None
                or timestamp - previous_alert >= self.alert_cooldown
            ):

                self.last_long_name_alert[key] = timestamp
                self.long_name_alert_count += 1

                alerts.append({
                    "rule_name": "DNS_LONG_QUERY_NAME",
                    "source_ip": src_ip,
                    "destination_ip": dst_ip,
                    "domain": domain,
                    "domain_length": len(domain),
                    "threshold": self.long_name_threshold,
                    "timestamp": timestamp,
                    "severity": "Low",
                    "reason": (
                        "The DNS query contains an unusually long "
                        "domain name and requires investigation."
                    )
                })

        return alerts

    def get_summary(self):
        """Return DNS monitoring statistics."""

        return {
            "total_queries": self.total_queries,
            "unique_domains": len(self.unique_domains),
            "unique_sources": len(self.source_ips),
            "frequency_alerts": self.frequency_alert_count,
            "long_name_alerts": self.long_name_alert_count
        }

    def display_alert(self, alert):
        """Display a DNS anomaly alert."""

        print("\n")
        print("!" * 65)
        print("                 DNS ANOMALY DETECTED")
        print("!" * 65)

        print(f"Rule Name       : {alert['rule_name']}")
        print(f"Source IP       : {alert['source_ip']}")
        print(f"Domain          : {alert['domain']}")

        if "query_count" in alert:
            print(f"Query Count     : {alert['query_count']}")
            print(f"Time Window     : {alert['time_window']} seconds")
            print(f"Threshold       : {alert['threshold']}")

        if "domain_length" in alert:
            print(f"Domain Length   : {alert['domain_length']}")
            print(f"Length Threshold: {alert['threshold']}")

        print(f"Severity        : {alert['severity']}")
        print(f"Reason          : {alert['reason']}")

        print("Note            : An unusual DNS pattern is not proof of malware.")
        print("!" * 65)

    def display_summary(self):
        """Display DNS monitoring statistics."""

        result = self.get_summary()

        print("\n" + "=" * 65)
        print("                    DNS ACTIVITY SUMMARY")
        print("=" * 65)

        print(f"Total DNS Queries       : {result['total_queries']}")
        print(f"Unique Queried Domains  : {result['unique_domains']}")
        print(f"Unique Source Addresses : {result['unique_sources']}")

        print("\nDNS Anomaly Alerts:")
        print(f"High Frequency Alerts   : {result['frequency_alerts']}")
        print(f"Long Domain Alerts      : {result['long_name_alerts']}")

        print("=" * 65)
