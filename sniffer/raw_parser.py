"""Pure standard-library raw socket capture and binary frame parser.

Demonstrates low-level packet dissection using Python's ``socket`` and ``struct``
modules without third-party dependencies.
"""

from __future__ import annotations

import platform
import socket
import struct
import time
from typing import Callable

from .models import PacketRecord, format_timestamp, payload_to_ascii

ETH_P_ALL = 0x0003
ETH_TYPE_IPV4 = 0x0800
ETH_TYPE_ARP = 0x0806
ETH_TYPE_IPV6 = 0x86DD

IP_PROTO_NAMES = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    58: "ICMPv6",
}

TCP_FLAG_BITS = [
    (0x01, "F"),  # FIN
    (0x02, "S"),  # SYN
    (0x04, "R"),  # RST
    (0x08, "P"),  # PSH
    (0x10, "A"),  # ACK
    (0x20, "U"),  # URG
]

ICMP_TYPE_NAMES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    8: "Echo Request",
    11: "Time Exceeded",
}


def format_mac(raw_mac: bytes) -> str:
    """Convert 6-byte raw MAC address into colon-separated hex notation."""
    return ":".join(f"{b:02x}" for b in raw_mac)


def decode_tcp_flags(flags_byte: int) -> str:
    """Decode TCP control flag bits into compact Scapy-like string (e.g. 'SA')."""
    return "".join(char for mask, char in TCP_FLAG_BITS if flags_byte & mask)


def _detect_app_protocol(
    transport: str, src_port: int | None, dst_port: int | None, payload: bytes
) -> tuple[str, str]:
    """Identify common application-layer protocols from ports and payload bytes."""
    ports = {p for p in (src_port, dst_port) if p is not None}

    if 53 in ports and len(payload) >= 12:
        qname = _parse_dns_qname(payload)
        qr_flag = (payload[2] >> 7) & 1
        kind = "Response" if qr_flag else "Query"
        info = f"DNS {kind}: {qname}" if qname else f"DNS {kind}"
        return "DNS", info

    if payload:
        try:
            first_line = payload.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
        except Exception:
            first_line = ""
        http_prefixes = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1.")
        if first_line.startswith(http_prefixes):
            return "HTTP", first_line[:100]

    if 443 in ports:
        if len(payload) >= 6 and payload[0] == 0x16:
            return "TLS", "TLS Handshake Record"
        return "HTTPS", "Encrypted TLS/HTTPS Traffic"
    if 22 in ports:
        banner = payload.decode("ascii", errors="ignore").strip()[:60] if payload.startswith(b"SSH-") else ""
        return "SSH", banner or "SSH Traffic"
    if 80 in ports or 8080 in ports:
        return "HTTP", f"HTTP ({transport})"

    return transport, ""


def _parse_dns_qname(payload: bytes) -> str:
    """Extract the first question domain name from a raw DNS payload."""
    if len(payload) < 13:
        return ""
    idx = 12
    labels: list[str] = []
    while idx < len(payload):
        length = payload[idx]
        if length == 0:
            break
        if length & 0xC0:  # Compression pointer
            break
        idx += 1
        if idx + length > len(payload):
            break
        labels.append(payload[idx : idx + length].decode("ascii", errors="replace"))
        idx += length
    return ".".join(labels)


def parse_ethernet_frame(raw_data: bytes, index: int = 1, timestamp: float | None = None) -> PacketRecord:
    """Parse a raw Ethernet II frame into a structured :class:`PacketRecord`."""
    ts_str = format_timestamp(timestamp)
    if len(raw_data) < 14:
        return PacketRecord(
            index=index,
            timestamp=ts_str,
            length=len(raw_data),
            protocol="UNKNOWN",
            info="Truncated Ethernet frame",
        )

    dst_mac_raw, src_mac_raw, eth_type = struct.unpack("!6s6sH", raw_data[:14])
    dst_mac = format_mac(dst_mac_raw)
    src_mac = format_mac(src_mac_raw)
    eth_payload = raw_data[14:]

    if eth_type == ETH_TYPE_ARP:
        return _parse_arp(eth_payload, index, ts_str, len(raw_data), src_mac, dst_mac)
    if eth_type == ETH_TYPE_IPV4:
        return _parse_ipv4(eth_payload, index, ts_str, len(raw_data), src_mac, dst_mac)
    if eth_type == ETH_TYPE_IPV6:
        return _parse_ipv6(eth_payload, index, ts_str, len(raw_data), src_mac, dst_mac)

    return PacketRecord(
        index=index,
        timestamp=ts_str,
        length=len(raw_data),
        protocol=f"ETH(0x{eth_type:04x})",
        src_mac=src_mac,
        dst_mac=dst_mac,
        info=f"EtherType 0x{eth_type:04x}",
        payload_len=len(eth_payload),
        payload_ascii=payload_to_ascii(eth_payload),
        payload_hex=eth_payload[:64].hex(),
    )


def _parse_arp(
    data: bytes, index: int, ts_str: str, total_len: int, src_mac: str, dst_mac: str
) -> PacketRecord:
    if len(data) < 28:
        return PacketRecord(
            index=index,
            timestamp=ts_str,
            length=total_len,
            protocol="ARP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            info="Malformed ARP packet",
        )
    _htype, _ptype, _hlen, _plen, op, sha, spa, tha, tpa = struct.unpack("!HHBBH6s4s6s4s", data[:28])
    sender_ip = socket.inet_ntoa(spa)
    target_ip = socket.inet_ntoa(tpa)
    sender_mac = format_mac(sha)
    target_mac = format_mac(tha)
    if op == 1:
        info = f"Who has {target_ip}? Tell {sender_ip}"
    elif op == 2:
        info = f"{sender_ip} is at {sender_mac}"
    else:
        info = f"ARP opcode={op}"
    return PacketRecord(
        index=index,
        timestamp=ts_str,
        length=total_len,
        protocol="ARP",
        transport="ARP",
        src_mac=sender_mac,
        dst_mac=target_mac if op == 2 else dst_mac,
        src_ip=sender_ip,
        dst_ip=target_ip,
        info=info,
        details={"arp_op": op, "sender_mac": sender_mac, "target_mac": target_mac},
    )


def _parse_ipv4(
    data: bytes, index: int, ts_str: str, total_len: int, src_mac: str, dst_mac: str
) -> PacketRecord:
    if len(data) < 20:
        return PacketRecord(
            index=index,
            timestamp=ts_str,
            length=total_len,
            protocol="IPv4",
            src_mac=src_mac,
            dst_mac=dst_mac,
            info="Truncated IPv4 header",
        )
    ver_ihl, _tos, _ip_len, _ident, _flags_frag, ttl, proto, _chk, src, dst = struct.unpack(
        "!BBHHHBBH4s4s", data[:20]
    )
    ihl = (ver_ihl & 0x0F) * 4
    src_ip = socket.inet_ntoa(src)
    dst_ip = socket.inet_ntoa(dst)
    l4_data = data[ihl:]

    return _parse_transport(
        proto=proto,
        l4_data=l4_data,
        index=index,
        ts_str=ts_str,
        total_len=total_len,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_version=4,
        ttl=ttl,
    )


def _parse_ipv6(
    data: bytes, index: int, ts_str: str, total_len: int, src_mac: str, dst_mac: str
) -> PacketRecord:
    if len(data) < 40:
        return PacketRecord(
            index=index,
            timestamp=ts_str,
            length=total_len,
            protocol="IPv6",
            src_mac=src_mac,
            dst_mac=dst_mac,
            info="Truncated IPv6 header",
        )
    _vtcfl, _plen, next_hdr, hop_limit, src, dst = struct.unpack("!IHBB16s16s", data[:40])
    src_ip = socket.inet_ntop(socket.AF_INET6, src)
    dst_ip = socket.inet_ntop(socket.AF_INET6, dst)
    l4_data = data[40:]
    return _parse_transport(
        proto=next_hdr,
        l4_data=l4_data,
        index=index,
        ts_str=ts_str,
        total_len=total_len,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_version=6,
        ttl=hop_limit,
    )


def _parse_transport(
    *,
    proto: int,
    l4_data: bytes,
    index: int,
    ts_str: str,
    total_len: int,
    src_mac: str,
    dst_mac: str,
    src_ip: str,
    dst_ip: str,
    ip_version: int,
    ttl: int,
) -> PacketRecord:
    transport_name = IP_PROTO_NAMES.get(proto, f"PROTO-{proto}")

    if proto == 6 and len(l4_data) >= 20:  # TCP
        src_port, dst_port, seq, ack, offset_res, flags_byte, window = struct.unpack(
            "!HHLLBBH", l4_data[:16]
        )
        data_offset = (offset_res >> 4) * 4
        flags = decode_tcp_flags(flags_byte)
        payload = l4_data[data_offset:]
        app_proto, app_info = _detect_app_protocol("TCP", src_port, dst_port, payload)
        info = app_info or f"[{flags or 'NONE'}] Seq={seq} Ack={ack} Win={window} Len={len(payload)}"
        return PacketRecord(
            index=index,
            timestamp=ts_str,
            length=total_len,
            protocol=app_proto,
            transport="TCP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            ip_version=ip_version,
            ttl=ttl,
            tcp_flags=flags,
            info=info,
            payload_len=len(payload),
            payload_ascii=payload_to_ascii(payload),
            payload_hex=payload[:256].hex(),
            details={"seq": seq, "ack": ack, "window": window},
        )

    if proto == 17 and len(l4_data) >= 8:  # UDP
        src_port, dst_port, udp_len, _chk = struct.unpack("!HHHH", l4_data[:8])
        payload = l4_data[8:]
        app_proto, app_info = _detect_app_protocol("UDP", src_port, dst_port, payload)
        info = app_info or f"UDP Len={udp_len}"
        return PacketRecord(
            index=index,
            timestamp=ts_str,
            length=total_len,
            protocol=app_proto,
            transport="UDP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            ip_version=ip_version,
            ttl=ttl,
            info=info,
            payload_len=len(payload),
            payload_ascii=payload_to_ascii(payload),
            payload_hex=payload[:256].hex(),
            details={"udp_length": udp_len},
        )

    if proto == 1 and len(l4_data) >= 4:  # ICMP
        icmp_type, icmp_code, _chk = struct.unpack("!BBH", l4_data[:4])
        payload = l4_data[8:] if len(l4_data) >= 8 else b""
        type_label = ICMP_TYPE_NAMES.get(icmp_type, f"Type {icmp_type}")
        return PacketRecord(
            index=index,
            timestamp=ts_str,
            length=total_len,
            protocol="ICMP",
            transport="ICMP",
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip=src_ip,
            dst_ip=dst_ip,
            ip_version=ip_version,
            ttl=ttl,
            info=f"{type_label} (type={icmp_type}, code={icmp_code})",
            payload_len=len(payload),
            payload_ascii=payload_to_ascii(payload),
            payload_hex=payload[:256].hex(),
            details={"icmp_type": icmp_type, "icmp_code": icmp_code},
        )

    return PacketRecord(
        index=index,
        timestamp=ts_str,
        length=total_len,
        protocol=transport_name,
        transport=transport_name,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        ip_version=ip_version,
        ttl=ttl,
        info=f"{transport_name} ({len(l4_data)} bytes)",
        payload_len=len(l4_data),
        payload_ascii=payload_to_ascii(l4_data),
        payload_hex=l4_data[:256].hex(),
    )


def capture_raw_socket(
    *,
    interface: str | None = None,
    count: int = 0,
    timeout: float | None = None,
    callback: Callable[[PacketRecord, bytes], None] | None = None,
) -> list[PacketRecord]:
    """Capture live packets using Python's built-in ``socket`` library.

    Requires root privileges (Linux CAP_NET_RAW) or Administrator (Windows).
    """
    records: list[PacketRecord] = []
    system = platform.system().lower()

    if system == "linux":
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
        if interface:
            sock.bind((interface, 0))
    else:
        host = socket.gethostbyname(socket.gethostname())
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        sock.bind((host, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        if hasattr(socket, "SIO_RCVALL"):
            sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

    sock.settimeout(1.0)
    start_time = time.monotonic()

    try:
        idx = 0
        while True:
            if count > 0 and idx >= count:
                break
            if timeout is not None and (time.monotonic() - start_time) >= timeout:
                break
            try:
                raw_packet, _addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            idx += 1
            if system == "linux":
                record = parse_ethernet_frame(raw_packet, index=idx, timestamp=time.time())
            else:
                record = _parse_ipv4(
                    raw_packet, idx, format_timestamp(time.time()), len(raw_packet), "-", "-"
                )
            records.append(record)
            if callback:
                callback(record, raw_packet)
    except KeyboardInterrupt:
        pass
    finally:
        if system != "linux" and hasattr(socket, "SIO_RCVALL"):
            try:
                sock.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
            except OSError:
                pass
        sock.close()

    return records
