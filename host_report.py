from datetime import datetime, timezone
from pathlib import Path

from docx import Document
from docx.enum.section import WD_ORIENT
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_CELL_VERTICAL_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.shared import Inches, Pt


def _format_timestamp(timestamp):
    """Convert a Unix timestamp into local readable date and time."""

    if timestamp is None:
        return "N/A"

    return (
        datetime.fromtimestamp(timestamp, tz=timezone.utc)
        .astimezone()
        .strftime("%Y-%m-%d %H:%M:%S")
    )


def _set_cell_text(cell, value):
    cell.text = str(value)
    cell.vertical_alignment = WD_CELL_VERTICAL_ALIGNMENT.CENTER


def generate_host_report(host_monitor, output_file, capture_file=None):
    """Create a Word report containing all observed network addresses."""

    output_file = Path(output_file)
    output_file.parent.mkdir(parents=True, exist_ok=True)

    hosts = host_monitor.get_hosts()

    document = Document()
    section = document.sections[0]
    section.orientation = WD_ORIENT.LANDSCAPE
    section.page_width, section.page_height = (
        section.page_height,
        section.page_width
    )
    section.top_margin = Inches(0.55)
    section.bottom_margin = Inches(0.55)
    section.left_margin = Inches(0.5)
    section.right_margin = Inches(0.5)

    styles = document.styles
    styles["Normal"].font.name = "Arial"
    styles["Normal"].font.size = Pt(8)

    title = document.add_heading("NetGuard - Observed Network Addresses", 0)
    title.alignment = WD_ALIGN_PARAGRAPH.CENTER

    subtitle = document.add_paragraph()
    subtitle.alignment = WD_ALIGN_PARAGRAPH.CENTER
    subtitle.add_run("Network Traffic Monitoring and Threat Detection System").italic = True

    document.add_paragraph(
        f"Report generated: {datetime.now().astimezone().strftime('%Y-%m-%d %H:%M:%S')}"
    )
    if capture_file:
        document.add_paragraph(f"Source capture: {Path(capture_file).name}")

    unicast_count = sum(
        1 for host in hosts.values()
        if "UNICAST" in host["type"] or host["type"] == "LINK-LOCAL"
    )
    special_count = len(hosts) - unicast_count

    summary = document.add_table(rows=2, cols=3)
    summary.style = "Light Shading Accent 1"
    summary.alignment = WD_TABLE_ALIGNMENT.CENTER

    headers = [
        "Unique Observed Addresses",
        "Observed Unicast Addresses",
        "Special Addresses"
    ]
    values = [len(hosts), unicast_count, special_count]

    for index, heading in enumerate(headers):
        _set_cell_text(summary.rows[0].cells[index], heading)
        _set_cell_text(summary.rows[1].cells[index], values[index])

    document.add_paragraph()
    document.add_heading("Individual Host Details", level=1)

    note = document.add_paragraph(
        "Note: An observed IP address is a network-layer address seen in the "
        "capture. It does not by itself prove the identity of a physical device."
    )
    note.paragraph_format.space_after = Pt(6)

    columns = [
        "IP Address",
        "Address Type",
        "First Seen",
        "Last Seen",
        "Packets Sent",
        "Packets Received",
        "Bytes Sent",
        "Bytes Received",
        "ARP Queries",
        "NDP Solicitations",
        "NDP Advertisements",
        "MAC Addresses"
    ]

    table = document.add_table(rows=1, cols=len(columns))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = True

    for index, heading in enumerate(columns):
        _set_cell_text(table.rows[0].cells[index], heading)
        for run in table.rows[0].cells[index].paragraphs[0].runs:
            run.bold = True
            run.font.size = Pt(7)

    for ip, host in sorted(hosts.items()):
        row = table.add_row().cells
        values = [
            ip,
            host.get("type", "N/A"),
            _format_timestamp(host.get("first_seen")),
            _format_timestamp(host.get("last_seen")),
            host.get("packets_sent", 0),
            host.get("packets_received", 0),
            host.get("bytes_sent", 0),
            host.get("bytes_received", 0),
            host.get("arp_queries", 0),
            host.get("ndp_solicitations", 0),
            host.get("ndp_advertisements", 0),
            ", ".join(sorted(host.get("mac_addresses", set()))) or "N/A"
        ]

        for index, value in enumerate(values):
            _set_cell_text(row[index], value)
            for paragraph in row[index].paragraphs:
                for run in paragraph.runs:
                    run.font.size = Pt(6)

    if not hosts:
        document.add_paragraph("No observed network addresses were recorded.")

    document.add_paragraph()
    document.add_paragraph(
        "Generated automatically by NetGuard. This report summarizes "
        "observations from the associated packet capture."
    )

    document.save(output_file)
    return output_file
