"""Console formatters and JSON/CSV exporters for packet capture output."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Iterable

from .models import PacketRecord, TrafficStats, format_hexdump

ANSI_RESET = "\033[0m"
ANSI_BOLD = "\033[1m"
ANSI_DIM = "\033[2m"

PROTO_COLORS = {
    "HTTP": "\033[92m",   # Green
    "DNS": "\033[96m",    # Cyan
    "TCP": "\033[94m",    # Blue
    "UDP": "\033[95m",    # Magenta
    "ICMP": "\033[93m",   # Yellow
    "ARP": "\033[33m",    # Amber
    "TLS": "\033[36m",    # Teal
    "HTTPS": "\033[36m",
    "SSH": "\033[91m",    # Red
}


def _endpoint(ip: str, port: int | None) -> str:
    return f"{ip}:{port}" if port is not None else ip


def format_packet_line(record: PacketRecord, *, use_color: bool = True) -> str:
    """Format a compact single-line summary row for a captured packet."""
    src = _endpoint(record.src_ip, record.src_port)
    dst = _endpoint(record.dst_ip, record.dst_port)
    proto = f"{record.protocol:<6}"
    if use_color:
        color = PROTO_COLORS.get(record.protocol, "\033[97m")
        proto = f"{color}{ANSI_BOLD}{proto}{ANSI_RESET}"
    return (
        f"#{record.index:<4} {record.timestamp[11:23]}  "
        f"{proto}  {src:<22} -> {dst:<22}  "
        f"{record.length:>4}B  {record.info}"
    )


def format_packet_verbose(
    record: PacketRecord, raw_payload: bytes = b"", *, use_color: bool = True
) -> str:
    """Format multi-line detailed layer breakdown plus hex/ASCII payload dump."""
    header = format_packet_line(record, use_color=use_color)
    lines = [
        header,
        f"       Ethernet : {record.src_mac} -> {record.dst_mac} | Frame Length: {record.length} bytes",
    ]
    if record.ip_version is not None:
        lines.append(
            f"       Network  : IPv{record.ip_version} {record.src_ip} -> {record.dst_ip} "
            f"(TTL/HopLimit={record.ttl})"
        )
    if record.transport not in ("-", "ARP"):
        port_part = (
            f" {record.src_port} -> {record.dst_port}"
            if record.src_port is not None and record.dst_port is not None
            else ""
        )
        flag_part = f" Flags=[{record.tcp_flags}]" if record.tcp_flags else ""
        lines.append(f"       Transport: {record.transport}{port_part}{flag_part}")
    if record.details:
        details_text = ", ".join(f"{k}={v}" for k, v in record.details.items())
        lines.append(f"       Details  : {details_text}")
    if raw_payload:
        lines.append(f"       Payload  : {len(raw_payload)} bytes")
        lines.append(format_hexdump(raw_payload))
    elif record.payload_ascii:
        lines.append(f"       Payload  : {record.payload_ascii}")
    return "\n".join(lines)


def format_summary_report(stats: TrafficStats, *, use_color: bool = True) -> str:
    """Render an end-of-capture protocol and traffic summary."""
    b = ANSI_BOLD if use_color else ""
    r = ANSI_RESET if use_color else ""
    lines = [
        "",
        f"{b}================ Traffic Analysis Summary ================ {r}",
        f"Total Packets : {stats.total_packets}",
        f"Total Bytes   : {stats.total_bytes:,}",
        "",
        f"{b}Protocol Distribution:{r}",
    ]
    for proto, cnt in stats.protocol_counts.most_common():
        pct = (cnt / stats.total_packets * 100.0) if stats.total_packets else 0.0
        bar = "#" * max(1, int(pct / 4))
        lines.append(f"  {proto:<8} {cnt:>5} ({pct:5.1f}%)  {bar}")

    if stats.src_ip_counts:
        lines.append("")
        lines.append(f"{b}Top Source IPs:{r}")
        for ip, cnt in stats.src_ip_counts.most_common(5):
            lines.append(f"  {ip:<20} {cnt:>5} packets")

    if stats.dst_port_counts:
        lines.append("")
        lines.append(f"{b}Top Destination Ports:{r}")
        for port, cnt in stats.dst_port_counts.most_common(5):
            lines.append(f"  Port {port:<15} {cnt:>5} packets")

    if stats.observations:
        lines.append("")
        lines.append(f"{b}Security Observations:{r}")
        for obs in stats.observations:
            lines.append(f"  [!] {obs}")

    lines.append(f"{b}=========================================================={r}")
    return "\n".join(lines)


def export_json(records: Iterable[PacketRecord], stats: TrafficStats, out_path: str | Path) -> Path:
    """Export captured packet records and statistics to a JSON file."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "summary": stats.summary_dict(),
        "packets": [rec.to_dict() for rec in records],
    }
    target.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return target


def export_csv(records: Iterable[PacketRecord], out_path: str | Path) -> Path:
    """Export captured packet records to a flat CSV file."""
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "index",
        "timestamp",
        "length",
        "protocol",
        "transport",
        "src_mac",
        "dst_mac",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "ip_version",
        "ttl",
        "tcp_flags",
        "payload_len",
        "info",
        "payload_ascii",
    ]
    with target.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for rec in records:
            row = rec.to_dict()
            writer.writerow({k: row[k] for k in fieldnames})
    return target
