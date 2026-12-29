"""Data models and traffic statistics aggregation for the network sniffer."""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class PacketRecord:
    """Structured representation of a single captured and analyzed packet."""

    index: int
    timestamp: str
    length: int
    protocol: str
    src_ip: str = "-"
    dst_ip: str = "-"
    src_port: int | None = None
    dst_port: int | None = None
    src_mac: str = "-"
    dst_mac: str = "-"
    ip_version: int | None = None
    ttl: int | None = None
    transport: str = "-"
    tcp_flags: str = ""
    info: str = ""
    payload_len: int = 0
    payload_ascii: str = ""
    payload_hex: str = ""
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize record into a JSON/CSV friendly dictionary."""
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "length": self.length,
            "protocol": self.protocol,
            "transport": self.transport,
            "src_mac": self.src_mac,
            "dst_mac": self.dst_mac,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "ip_version": self.ip_version,
            "ttl": self.ttl,
            "tcp_flags": self.tcp_flags,
            "info": self.info,
            "payload_len": self.payload_len,
            "payload_ascii": self.payload_ascii,
            "payload_hex": self.payload_hex,
            "details": self.details,
        }


def format_timestamp(epoch: float | None = None) -> str:
    """Return an ISO-8601 UTC timestamp string."""
    dt = (
        datetime.fromtimestamp(epoch, tz=timezone.utc)
        if epoch is not None
        else datetime.now(tz=timezone.utc)
    )
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def payload_to_ascii(data: bytes, max_len: int = 512) -> str:
    """Convert raw payload bytes to a printable ASCII preview."""
    if not data:
        return ""
    sample = data[:max_len]
    rendered = "".join(chr(b) if 32 <= b <= 126 else "." for b in sample)
    if len(data) > max_len:
        rendered += f"... (+{len(data) - max_len} bytes)"
    return rendered


def format_hexdump(data: bytes, max_bytes: int = 256, width: int = 16) -> str:
    """Render a classic Wireshark-style hex + ASCII dump of payload bytes."""
    if not data:
        return "(no payload)"
    truncated = len(data) > max_bytes
    view = data[:max_bytes]
    lines: list[str] = []
    for offset in range(0, len(view), width):
        chunk = view[offset : offset + width]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"  {offset:04x}  {hex_part:<{width * 3 - 1}}  |{ascii_part}|")
    if truncated:
        lines.append(f"  ... ({len(data) - max_bytes} additional bytes truncated)")
    return "\n".join(lines)


class TrafficStats:
    """Aggregates traffic metrics and flags basic suspicious observations."""

    def __init__(self) -> None:
        self.total_packets: int = 0
        self.total_bytes: int = 0
        self.protocol_counts: Counter[str] = Counter()
        self.src_ip_counts: Counter[str] = Counter()
        self.dst_ip_counts: Counter[str] = Counter()
        self.dst_port_counts: Counter[int] = Counter()
        self.conversations: Counter[tuple[str, str]] = Counter()
        self._syn_targets: dict[str, set[int]] = defaultdict(set)
        self.observations: list[str] = []
        self._flagged_scanners: set[str] = set()

    def update(self, record: PacketRecord) -> None:
        """Update aggregate statistics with a newly parsed packet."""
        self.total_packets += 1
        self.total_bytes += record.length
        self.protocol_counts[record.protocol] += 1

        if record.src_ip and record.src_ip != "-":
            self.src_ip_counts[record.src_ip] += 1
        if record.dst_ip and record.dst_ip != "-":
            self.dst_ip_counts[record.dst_ip] += 1
        if record.src_ip != "-" and record.dst_ip != "-":
            pair = tuple(sorted((record.src_ip, record.dst_ip)))
            self.conversations[pair] += 1
        if record.dst_port is not None:
            self.dst_port_counts[record.dst_port] += 1

        # Basic heuristic: detect potential TCP SYN scan (>= 4 distinct dst ports)
        if record.tcp_flags == "S" and record.src_ip != "-" and record.dst_port is not None:
            self._syn_targets[record.src_ip].add(record.dst_port)
            if (
                len(self._syn_targets[record.src_ip]) >= 4
                and record.src_ip not in self._flagged_scanners
            ):
                self._flagged_scanners.add(record.src_ip)
                self.observations.append(
                    f"Potential TCP SYN port scan from {record.src_ip} "
                    f"targeting {len(self._syn_targets[record.src_ip])}+ ports"
                )

        # Basic heuristic: cleartext credentials in HTTP payload
        if record.protocol == "HTTP" and record.payload_ascii:
            lower = record.payload_ascii.lower()
            if any(k in lower for k in ("password=", "passwd=", "authorization: basic")):
                self.observations.append(
                    f"Cleartext credential material detected in HTTP packet #{record.index} "
                    f"({record.src_ip} -> {record.dst_ip})"
                )

    def summary_dict(self) -> dict[str, Any]:
        """Return a structured summary dictionary."""
        return {
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "protocols": dict(self.protocol_counts.most_common()),
            "top_source_ips": self.src_ip_counts.most_common(5),
            "top_destination_ips": self.dst_ip_counts.most_common(5),
            "top_destination_ports": self.dst_port_counts.most_common(5),
            "observations": list(self.observations),
        }
