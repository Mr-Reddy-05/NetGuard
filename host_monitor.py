
import ipaddress
from datetime import datetime, timezone


class HostMonitor:

    def __init__(self):
        self.hosts = {}

    def _classify_ip(self, ip):

        address = ipaddress.ip_address(ip)

        if address.is_unspecified:
            return "UNSPECIFIED"

        if address.is_multicast:
            return "MULTICAST"

        if address.is_loopback:
            return "LOOPBACK"

        if address.is_link_local:
            return "LINK-LOCAL"

        if address.is_private:
            return "PRIVATE UNICAST"

        if address.is_global:
            return "PUBLIC UNICAST"

        return "OTHER SPECIAL"

    def _ensure_host(self, ip, timestamp):

        if not ip:
            return None

        ip = str(ip).strip()

        try:
            address_type = self._classify_ip(ip)
        except ValueError:
            return None

        if ip not in self.hosts:
            self.hosts[ip] = {
                "ip": ip,
                "type": address_type,
                "first_seen": timestamp,
                "last_seen": timestamp,
                "packets_sent": 0,
                "packets_received": 0,
                "bytes_sent": 0,
                "bytes_received": 0,
                "arp_queries": 0,
                "ndp_solicitations": 0,
                "ndp_advertisements": 0,
                "mac_addresses": set()
            }

        host = self.hosts[ip]

        host["first_seen"] = min(
            host["first_seen"], timestamp
        )

        host["last_seen"] = max(
            host["last_seen"], timestamp
        )

        return host

    def _update_host(
        self, ip, timestamp, packet_length, direction, mac=None
    ):

        host = self._ensure_host(ip, timestamp)

        if host is None:
            return

        if mac:
            host["mac_addresses"].add(mac.lower())

        if direction == "sent":
            host["packets_sent"] += 1
            host["bytes_sent"] += packet_length

        elif direction == "received":
            host["packets_received"] += 1
            host["bytes_received"] += packet_length

    def process_packet(self, packet):

        timestamp = float(packet["timestamp"])
        packet_length = int(packet["length"])

        src_ip = packet.get("src_ip")
        dst_ip = packet.get("dst_ip")

        arp_src_ip = packet.get("arp_src_ip")
        arp_dst_ip = packet.get("arp_dst_ip")

        eth_src = packet.get("eth_src")
        eth_dst = packet.get("eth_dst")

        # IPv6 Neighbor Discovery information.
        ndp_target = packet.get("ndp_target")
        ndp_type = str(
            packet.get("icmpv6_type") or ""
        ).strip()

        # Process normal IPv4 and IPv6 traffic.
        if src_ip:
            self._update_host(
                src_ip, timestamp, packet_length, "sent", eth_src
            )

        if dst_ip:
            self._update_host(
                dst_ip, timestamp, packet_length, "received", eth_dst
            )

        # Process ARP source and destination.
        if arp_src_ip:
            self._update_host(
                arp_src_ip, timestamp, packet_length, "sent", eth_src
            )

        if arp_dst_ip:
            target = self._ensure_host(arp_dst_ip, timestamp)

            if target is not None:
                target["arp_queries"] += 1

        # Process IPv6 Neighbor Solicitation (ICMPv6 type 135).
        if ndp_type == "135" and ndp_target:

            target = self._ensure_host(ndp_target, timestamp)

            if target is not None:
                target["ndp_solicitations"] += 1

        # Process IPv6 Neighbor Advertisement (ICMPv6 type 136).
        elif ndp_type == "136" and ndp_target:

            target = self._ensure_host(ndp_target, timestamp)

            if target is not None:
                target["ndp_advertisements"] += 1

    def get_hosts(self):
        return self.hosts

    def display_hosts(self):

        print("\nOBSERVED NETWORK ADDRESSES")
        print("=" * 75)

        for ip, host in sorted(self.hosts.items()):

            first_seen = datetime.fromtimestamp(
                host["first_seen"], tz=timezone.utc
            ).astimezone().strftime("%H:%M:%S")

            last_seen = datetime.fromtimestamp(
                host["last_seen"], tz=timezone.utc
            ).astimezone().strftime("%H:%M:%S")

            mac_addresses = sorted(host["mac_addresses"])

            print(f"\nIP Address          : {ip}")
            print(f"Address Type        : {host['type']}")
            print(f"First Seen          : {first_seen}")
            print(f"Last Seen           : {last_seen}")

            print(f"Packets Sent        : {host['packets_sent']}")
            print(f"Packets Received    : {host['packets_received']}")
            print(f"Bytes Sent          : {host['bytes_sent']}")
            print(f"Bytes Received      : {host['bytes_received']}")

            print(f"ARP Queries         : {host['arp_queries']}")
            print(f"NDP Solicitations   : {host['ndp_solicitations']}")
            print(f"NDP Advertisements  : {host['ndp_advertisements']}")

            print(
                f"MAC Addresses       : "
                f"{', '.join(mac_addresses) if mac_addresses else 'N/A'}"
            )

        unicast_count = sum(
            1 for host in self.hosts.values()
            if "UNICAST" in host["type"]
            or host["type"] == "LINK-LOCAL"
        )

        special_count = len(self.hosts) - unicast_count

        print("\n" + "=" * 75)
        print(f"Unique Observed Addresses : {len(self.hosts)}")
        print(f"Observed Unicast Addresses: {unicast_count}")
        print(f"Special Addresses         : {special_count}")
        print("=" * 75)
