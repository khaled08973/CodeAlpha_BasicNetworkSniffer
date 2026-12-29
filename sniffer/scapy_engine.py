"""Scapy-based live packet capture and offline PCAP analysis engine."""

from __future__ import annotations

from pathlib import Path
from typing import Callable

from scapy.all import (  # type: ignore
    ARP,
    DNS,
    DNSQR,
    DNSRR,
    ICMP,
    IP,
    IPv6,
    TCP,
    UDP,
    Ether,
    Raw,
    rdpcap,
    sniff,
    wrpcap,
)

from .models import PacketRecord, format_timestamp, payload_to_ascii

ICMP_LABELS = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    8: "Echo Request",
    11: "Time Exceeded",
}


def parse_scapy_packet(pkt, index: int) -> PacketRecord:
    """Dissect a Scapy packet object into a normalized :class:`PacketRecord`."""
    epoch = float(getattr(pkt, "time", 0.0)) or None
    ts_str = format_timestamp(epoch)
    total_len = len(pkt)

    src_mac = pkt[Ether].src if pkt.haslayer(Ether) else "-"
    dst_mac = pkt[Ether].dst if pkt.haslayer(Ether) else "-"

    # ARP packets
    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        if arp.op == 1:
            info = f"Who has {arp.pdst}? Tell {arp.psrc}"
        elif arp.op == 2:
            info = f"{arp.psrc} is at {arp.hwsrc}"
        else:
            info = f"ARP op={arp.op}"
        return PacketRecord(
            index=index,
            timestamp=ts_str,
            length=total_len,
            protocol="ARP",
            transport="ARP",
            src_mac=arp.hwsrc,
            dst_mac=arp.hwdst,
            src_ip=arp.psrc,
            dst_ip=arp.pdst,
            info=info,
            details={"arp_op": int(arp.op)},
        )

    src_ip = "-"
    dst_ip = "-"
    ip_version: int | None = None
    ttl: int | None = None
    details: dict[str, object] = {}

    if pkt.haslayer(IP):
        ip = pkt[IP]
        src_ip = ip.src
        dst_ip = ip.dst
        ip_version = 4
        ttl = int(ip.ttl)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_ip = ip6.src
        dst_ip = ip6.dst
        ip_version = 6
        ttl = int(ip6.hlim)

    payload_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
    transport = "-"
    protocol = "IP" if ip_version else "ETH"
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags = ""
    info = ""

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        transport = "TCP"
        protocol = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        tcp_flags = str(tcp.flags)
        details.update({"seq": int(tcp.seq), "ack": int(tcp.ack), "window": int(tcp.window)})
        info = f"[{tcp_flags}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window} Len={len(payload_bytes)}"
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        transport = "UDP"
        protocol = "UDP"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        details["udp_length"] = int(udp.len)
        info = f"UDP Len={udp.len}"
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        transport = "ICMP"
        protocol = "ICMP"
        label = ICMP_LABELS.get(int(icmp.type), f"Type {icmp.type}")
        details.update({"icmp_type": int(icmp.type), "icmp_code": int(icmp.code)})
        info = f"{label} (type={icmp.type}, code={icmp.code})"

    # Application-layer inspection: DNS / mDNS
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        is_mdns = 5353 in (src_port, dst_port)
        protocol = "mDNS" if is_mdns else "DNS"
        qname = ""
        if dns.qdcount > 0 and pkt.haslayer(DNSQR):
            raw_qname = pkt[DNSQR].qname
            qname = (
                raw_qname.decode("utf-8", errors="replace").rstrip(".")
                if isinstance(raw_qname, bytes)
                else str(raw_qname).rstrip(".")
            )
        if dns.qr == 1:
            answers: list[str] = []
            if dns.ancount > 0 and pkt.haslayer(DNSRR):
                for i in range(dns.ancount):
                    try:
                        rr = dns.an[i]
                        answers.append(str(rr.rdata))
                    except Exception:
                        break
            ans_str = ", ".join(answers) if answers else "no answer"
            info = f"{protocol} Response: {qname} -> {ans_str}" if qname else f"{protocol} Response"
            details["dns_answers"] = answers
        else:
            info = f"{protocol} Query: {qname}" if qname else f"{protocol} Packet ({len(payload_bytes)}B)"
        if qname:
            details["dns_qname"] = qname

    # Application-layer inspection: HTTP / TLS / SSH
    elif payload_bytes:
        first_line = payload_bytes.split(b"\r\n", 1)[0].decode("ascii", errors="ignore")
        http_prefixes = ("GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1.")
        if first_line.startswith(http_prefixes):
            protocol = "HTTP"
            info = first_line[:110]
            headers = _extract_http_headers(payload_bytes)
            if headers:
                details["http_headers"] = headers
                if "Host" in headers and not first_line.startswith("HTTP/"):
                    info = f"{first_line[:80]} (Host: {headers['Host']})"
        elif src_port == 443 or dst_port == 443:
            protocol = "TLS" if payload_bytes[0] == 0x16 else "HTTPS"
            info = "TLS Handshake Record" if protocol == "TLS" else f"Encrypted HTTPS ({len(payload_bytes)}B)"
        elif (src_port == 22 or dst_port == 22) and payload_bytes.startswith(b"SSH-"):
            protocol = "SSH"
            info = first_line[:80]
    elif src_port == 443 or dst_port == 443:
        protocol = "HTTPS"
    elif src_port == 22 or dst_port == 22:
        protocol = "SSH"

    return PacketRecord(
        index=index,
        timestamp=ts_str,
        length=total_len,
        protocol=protocol,
        transport=transport,
        src_mac=src_mac,
        dst_mac=dst_mac,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        ip_version=ip_version,
        ttl=ttl,
        tcp_flags=tcp_flags,
        info=info,
        payload_len=len(payload_bytes),
        payload_ascii=payload_to_ascii(payload_bytes),
        payload_hex=payload_bytes[:256].hex(),
        details=details,
    )


def _extract_http_headers(payload: bytes) -> dict[str, str]:
    """Extract basic HTTP headers from a cleartext HTTP payload."""
    headers: dict[str, str] = {}
    head = payload.split(b"\r\n\r\n", 1)[0]
    lines = head.split(b"\r\n")[1:]
    for line in lines[:12]:
        if b":" in line:
            key, val = line.split(b":", 1)
            headers[key.decode("ascii", errors="ignore").strip()] = val.decode(
                "ascii", errors="ignore"
            ).strip()
    return headers


def capture_live_scapy(
    *,
    interface: str | None = None,
    bpf_filter: str | None = None,
    count: int = 0,
    timeout: float | None = None,
    save_pcap: str | None = None,
    callback: Callable[[PacketRecord, bytes], None] | None = None,
) -> list[PacketRecord]:
    """Capture live network packets using Scapy."""
    records: list[PacketRecord] = []
    captured_packets = []
    counter = 0

    def _on_packet(pkt) -> None:
        nonlocal counter
        counter += 1
        rec = parse_scapy_packet(pkt, index=counter)
        records.append(rec)
        if save_pcap:
            captured_packets.append(pkt)
        if callback:
            payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
            callback(rec, payload)

    sniff_kwargs: dict[str, object] = {
        "prn": _on_packet,
        "store": False,
    }
    if interface:
        sniff_kwargs["iface"] = interface
    if bpf_filter:
        sniff_kwargs["filter"] = bpf_filter
    if count > 0:
        sniff_kwargs["count"] = count
    if timeout is not None:
        sniff_kwargs["timeout"] = timeout

    sniff(**sniff_kwargs)

    if save_pcap and captured_packets:
        Path(save_pcap).parent.mkdir(parents=True, exist_ok=True)
        wrpcap(save_pcap, captured_packets)

    return records


def analyze_pcap(
    pcap_path: str | Path,
    *,
    count: int = 0,
    protocol_filter: str | None = None,
    callback: Callable[[PacketRecord, bytes], None] | None = None,
) -> list[PacketRecord]:
    """Read and dissect packets from an existing PCAP/PCAPNG file."""
    packets = rdpcap(str(pcap_path))
    records: list[PacketRecord] = []
    proto_norm = protocol_filter.upper() if protocol_filter else None

    for pkt in packets:
        rec = parse_scapy_packet(pkt, index=len(records) + 1)
        if proto_norm and rec.protocol.upper() != proto_norm and rec.transport.upper() != proto_norm:
            continue
        records.append(rec)
        if callback:
            payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""
            callback(rec, payload)
        if count > 0 and len(records) >= count:
            break

    return records
