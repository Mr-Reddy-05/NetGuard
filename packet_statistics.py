
def calculate_statistics(packets):

    statistics = {
        "total_packets": 0,
        "total_bytes": 0,
        "average_packet_size": 0,
        "protocol_counts": {},
        "largest_packet_size": None,
        "smallest_packet_size": None
    }

    for packet in packets:

        packet_size = packet["length"]
        protocol = packet["protocol"].upper()

        # Count packets and bytes
        statistics["total_packets"] += 1
        statistics["total_bytes"] += packet_size

        # Count all observed protocols
        statistics["protocol_counts"][protocol] = (
            statistics["protocol_counts"].get(protocol, 0) + 1
        )

        # Find largest packet
        largest = statistics["largest_packet_size"]

        if largest is None or packet_size > largest:
            statistics["largest_packet_size"] = packet_size

        # Find smallest packet
        smallest = statistics["smallest_packet_size"]

        if smallest is None or packet_size < smallest:
            statistics["smallest_packet_size"] = packet_size

    # Calculate average packet size
    if statistics["total_packets"] > 0:
        statistics["average_packet_size"] = (
            statistics["total_bytes"] / statistics["total_packets"]
        )

    return statistics
