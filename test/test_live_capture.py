import io
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import live_capture


def test_analyze_capture_uses_temporary_copy_for_tshark(tmp_path, monkeypatch):
    capture_file = tmp_path / "existing.pcapng"
    capture_file.touch()
    process = SimpleNamespace(
        stdout=io.StringIO("\t".join([""] * 19) + "\n"),
        stderr=io.StringIO(),
        wait=Mock(return_value=0)
    )
    popen = Mock(return_value=process)
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout=""))
    monkeypatch.setattr(live_capture.subprocess, "Popen", popen)
    monkeypatch.setattr(live_capture.subprocess, "run", run)
    monkeypatch.setattr(live_capture, "get_tshark_environment", lambda: {})
    monkeypatch.setattr(live_capture, "process_packet", lambda *args: None)

    live_capture.analyze_capture(capture_file)

    packet_capture_path = Path(popen.call_args.args[0][2])
    hierarchy_capture_path = Path(run.call_args.args[0][2])

    assert packet_capture_path.name == "analysis.pcapng"
    assert packet_capture_path.parent.name.startswith("netguard_")
    assert hierarchy_capture_path == packet_capture_path
    assert packet_capture_path != capture_file.resolve()


def test_analyze_captures_directory_processes_all_pcapng_and_reports_failures(
    tmp_path, monkeypatch
):
    capture_directory = tmp_path / "captures"
    capture_directory.mkdir()
    (capture_directory / "second.pcapng").touch()
    (capture_directory / "first.pcapng").touch()
    (capture_directory / "ignored.pcap").touch()
    analyzed_files = []
    report_files = []

    class FakeAlertEngine:
        def __init__(self, cooldown):
            self.cooldown = cooldown

        def get_summary(self):
            return {
                "total_alerts": 0,
                "suppressed_alerts": 0,
                "active_fingerprints": 0
            }

    class FakeDNSMonitor:
        def display_summary(self):
            pass

    def analyze(capture_file, alert_engine):
        analyzed_files.append(Path(capture_file).name)
        if Path(capture_file).name == "first.pcapng":
            raise RuntimeError("unreadable capture")
        return [], "", object(), FakeDNSMonitor()

    monkeypatch.setattr(live_capture, "AlertEngine", FakeAlertEngine)
    monkeypatch.setattr(live_capture, "analyze_capture", analyze)
    monkeypatch.setattr(live_capture, "display_statistics", lambda packets: None)
    monkeypatch.setattr(live_capture, "display_host_summary", lambda hosts: None)
    monkeypatch.setattr(live_capture, "display_hierarchy", lambda hierarchy: None)
    monkeypatch.setattr(
        live_capture,
        "generate_host_report",
        lambda hosts, report_file, capture_file: report_files.append(report_file)
    )

    result = live_capture.analyze_captures_directory(capture_directory)

    assert analyzed_files == ["first.pcapng", "second.pcapng"]
    assert len(report_files) == 1
    assert result == 1
