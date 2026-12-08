
from traffic_anomaly import TrafficAnomalyDetector


def make_packet(
    timestamp=100,
    src="10.10.24.221",
    dst="10.10.22.4",
    protocol="TCP",
    length=100,
    syn="0",
    ack="0",
    port="80"
):
    return {
        "timestamp": timestamp,
        "src_ip": src,
        "dst_ip": dst,
        "protocol": protocol,
        "length": length,
        "tcp_syn": syn,
        "tcp_ack": ack,
        "tcp_dst": port
    }


def test_high_packet_volume():
    detector = TrafficAnomalyDetector(
        packet_threshold=3,
        byte_threshold=None
    )

    alerts = []

    for i in range(3):
        alerts.extend(
            detector.process_packet(
                make_packet(timestamp=100 + i)
            )
        )

    assert len(alerts) >= 1
    assert alerts[0]["type"] == "HIGH_PACKET_VOLUME"


def test_high_byte_volume():
    detector = TrafficAnomalyDetector(
        packet_threshold=None,
        byte_threshold=250
    )

    alerts = []

    for i in range(3):
        alerts.extend(
            detector.process_packet(
                make_packet(timestamp=100 + i, length=100)
            )
        )

    assert len(alerts) >= 1
    assert alerts[0]["type"] == "HIGH_BYTE_VOLUME"


def test_repeated_tcp_connections():
    detector = TrafficAnomalyDetector(
        packet_threshold=None,
        byte_threshold=None,
        connection_threshold=3
    )

    alerts = []

    for i in range(3):
        alerts.extend(
            detector.process_packet(
                make_packet(
                    timestamp=100 + i,
                    syn="1",
                    ack="0"
                )
            )
        )

    assert len(alerts) >= 1
    assert alerts[0]["type"] == "REPEATED_CONNECTION_ATTEMPTS"


def test_acknowledgement_packets_not_counted():
    detector = TrafficAnomalyDetector(
        packet_threshold=None,
        byte_threshold=None,
        connection_threshold=2
    )

    for i in range(5):
        alerts = detector.process_packet(
            make_packet(
                timestamp=100 + i,
                syn="1",
                ack="1"
            )
        )

        assert alerts == []


def test_protocol_threshold():
    detector = TrafficAnomalyDetector(
        packet_threshold=None,
        byte_threshold=None,
        connection_threshold=None,
        protocol_thresholds={"DNS": 2}
    )

    detector.process_packet(
        make_packet(protocol="DNS", timestamp=100)
    )

    alerts = detector.process_packet(
        make_packet(protocol="DNS", timestamp=101)
    )

    assert len(alerts) >= 1
    assert alerts[0]["type"] == "UNUSUAL_PROTOCOL_USAGE"


def test_normal_traffic():
    detector = TrafficAnomalyDetector()

    alerts = detector.process_packet(make_packet())

    assert alerts == []


def test_separate_time_windows():
    detector = TrafficAnomalyDetector(
        time_window=10,
        packet_threshold=2,
        byte_threshold=None
    )

    first = detector.process_packet(
        make_packet(timestamp=101)
    )

    second = detector.process_packet(
        make_packet(timestamp=112)
    )

    assert first == []
    assert second == []


def test_separate_source_addresses():
    detector = TrafficAnomalyDetector(
        packet_threshold=2,
        byte_threshold=None
    )

    detector.process_packet(
        make_packet(src="10.10.24.221")
    )

    alerts = detector.process_packet(
        make_packet(src="10.10.27.121")
    )

    assert alerts == []
