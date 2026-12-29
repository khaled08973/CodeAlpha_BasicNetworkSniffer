#!/usr/bin/env python3
"""Generate a realistic multi-protocol sample PCAP for testing & demonstrations."""

from __future__ import annotations

import time
from pathlib import Path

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
    wrpcap,
)


def build_sample_packets() -> list:
    """Create a curated sequence of Ethernet frames across common network protocols."""
    base_ts = time.time() - 30.0
    client_mac = "00:11:22:33:44:55"
    gateway_mac = "aa:bb:cc:dd:ee:01"
    server_mac = "66:77:88:99:aa:bb"
    scanner_mac = "de:ad:be:ef:00:01"

    packets = [
        # 1-2. ARP resolution
        Ether(src=client_mac, dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc=client_mac, psrc="192.168.1.25", pdst="192.168.1.1"),
        Ether(src=gateway_mac, dst=client_mac)
        / ARP(op=2, hwsrc=gateway_mac, psrc="192.168.1.1", hwdst=client_mac, pdst="192.168.1.25"),
        # 3-4. DNS query & response
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src="192.168.1.25", dst="8.8.8.8", ttl=64)
        / UDP(sport=53120, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="portal.codealpha.local")),
        Ether(src=gateway_mac, dst=client_mac)
        / IP(src="8.8.8.8", dst="192.168.1.25", ttl=56)
        / UDP(sport=53, dport=53120)
        / DNS(
            qr=1,
            aa=1,
            qd=DNSQR(qname="portal.codealpha.local"),
            an=DNSRR(rrname="portal.codealpha.local", rdata="10.0.10.50"),
        ),
        # 5-7. TCP 3-way handshake
        Ether(src=client_mac, dst=server_mac)
        / IP(src="192.168.1.25", dst="10.0.10.50", ttl=64)
        / TCP(sport=49200, dport=80, flags="S", seq=1000),
        Ether(src=server_mac, dst=client_mac)
        / IP(src="10.0.10.50", dst="192.168.1.25", ttl=64)
        / TCP(sport=80, dport=49200, flags="SA", seq=5000, ack=1001),
        Ether(src=client_mac, dst=server_mac)
        / IP(src="192.168.1.25", dst="10.0.10.50", ttl=64)
        / TCP(sport=49200, dport=80, flags="A", seq=1001, ack=5001),
        # 8-9. HTTP GET & 200 OK
        Ether(src=client_mac, dst=server_mac)
        / IP(src="192.168.1.25", dst="10.0.10.50", ttl=64)
        / TCP(sport=49200, dport=80, flags="PA", seq=1001, ack=5001)
        / Raw(
            load=(
                b"GET /dashboard HTTP/1.1\r\n"
                b"Host: portal.codealpha.local\r\n"
                b"User-Agent: Mozilla/5.0\r\n"
                b"Accept: text/html\r\n\r\n"
            )
        ),
        Ether(src=server_mac, dst=client_mac)
        / IP(src="10.0.10.50", dst="192.168.1.25", ttl=64)
        / TCP(sport=80, dport=49200, flags="PA", seq=5001, ack=1110)
        / Raw(
            load=(
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Length: 42\r\n\r\n"
                b"<html><body><h1>Welcome</h1></body></html>"
            )
        ),
        # 10. Cleartext HTTP POST login (demonstrates payload inspection & security warning)
        Ether(src=client_mac, dst=server_mac)
        / IP(src="192.168.1.25", dst="10.0.10.50", ttl=64)
        / TCP(sport=49201, dport=80, flags="PA", seq=2001, ack=6001)
        / Raw(
            load=(
                b"POST /login HTTP/1.1\r\n"
                b"Host: portal.codealpha.local\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                b"username=intern_demo&password=DemoOnlyNotReal123"
            )
        ),
        # 11-12. ICMP Echo Request & Reply
        Ether(src=client_mac, dst=gateway_mac)
        / IP(src="192.168.1.25", dst="1.1.1.1", ttl=64)
        / ICMP(type=8, code=0)
        / Raw(load=b"codealpha-ping-probe-01"),
        Ether(src=gateway_mac, dst=client_mac)
        / IP(src="1.1.1.1", dst="192.168.1.25", ttl=58)
        / ICMP(type=0, code=0)
        / Raw(load=b"codealpha-ping-probe-01"),
        # 13. SSH Banner exchange
        Ether(src=server_mac, dst=client_mac)
        / IP(src="10.0.10.50", dst="192.168.1.25", ttl=64)
        / TCP(sport=22, dport=51234, flags="PA", seq=700, ack=800)
        / Raw(load=b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"),
        # 14. TLS ClientHello-like record on 443
        Ether(src=client_mac, dst=server_mac)
        / IP(src="192.168.1.25", dst="10.0.10.50", ttl=64)
        / TCP(sport=52010, dport=443, flags="PA", seq=900, ack=100)
        / Raw(load=b"\x16\x03\x01\x00\x20" + b"\x01\x00\x00\x1c" + b"\x03\x03" + bytes(range(26))),
        # 15. IPv6 UDP traffic
        Ether(src=client_mac, dst=server_mac)
        / IPv6(src="fe80::10", dst="fe80::20", hlim=64)
        / UDP(sport=55000, dport=5353)
        / Raw(load=b"mDNS-probe-ipv6"),
    ]

    # 16-20. Simulated SYN port scan from suspicious host 192.168.1.99
    for port in (21, 22, 23, 80, 445):
        packets.append(
            Ether(src=scanner_mac, dst=server_mac)
            / IP(src="192.168.1.99", dst="10.0.10.50", ttl=54)
            / TCP(sport=60000 + port, dport=port, flags="S", seq=12345 + port)
        )

    for idx, pkt in enumerate(packets):
        pkt.time = base_ts + idx * 0.25

    return packets


def main() -> None:
    out_path = Path(__file__).resolve().parent.parent / "samples" / "sample_traffic.pcap"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    packets = build_sample_packets()
    wrpcap(str(out_path), packets)
    print(f"[+] Generated {len(packets)} packets in {out_path}")


if __name__ == "__main__":
    main()
