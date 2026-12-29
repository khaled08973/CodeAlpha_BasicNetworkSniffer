"""Unit and integration tests for CodeAlpha Basic Network Sniffer."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, Ether, Raw, wrpcap  # type: ignore

from sniffer.formatter import export_csv, export_json, format_packet_verbose, format_summary_report
from sniffer.models import TrafficStats
from sniffer.raw_parser import parse_ethernet_frame
from sniffer.scapy_engine import analyze_pcap, parse_scapy_packet
from sniffer_cli import main as cli_main


def test_raw_parser_decodes_ipv4_http_tcp():
    pkt = (
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.10", dst="10.0.0.5", ttl=64)
        / TCP(sport=54321, dport=80, flags="PA", seq=10, ack=20)
        / Raw(load=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    rec = parse_ethernet_frame(bytes(pkt), index=1)
    assert rec.protocol == "HTTP"
    assert rec.transport == "TCP"
    assert rec.src_ip == "192.168.1.10"
    assert rec.dst_ip == "10.0.0.5"
    assert rec.src_port == 54321
    assert rec.dst_port == 80
    assert rec.ttl == 64
    assert "P" in rec.tcp_flags and "A" in rec.tcp_flags
    assert "GET /index.html" in rec.info


def test_raw_parser_decodes_dns_arp_icmp_ipv6():
    dns_pkt = (
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=44444, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="codealpha.tech"))
    )
    dns_rec = parse_ethernet_frame(bytes(dns_pkt), index=1)
    assert dns_rec.protocol == "DNS"
    assert "codealpha.tech" in dns_rec.info

    arp_pkt = Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff") / ARP(
        op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.1.10", pdst="192.168.1.1"
    )
    arp_rec = parse_ethernet_frame(bytes(arp_pkt), index=2)
    assert arp_rec.protocol == "ARP"
    assert "Who has 192.168.1.1" in arp_rec.info

    icmp_pkt = (
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
        / IP(src="192.168.1.10", dst="1.1.1.1")
        / ICMP(type=8, code=0)
        / Raw(load=b"pingdata")
    )
    icmp_rec = parse_ethernet_frame(bytes(icmp_pkt), index=3)
    assert icmp_rec.protocol == "ICMP"
    assert "Echo Request" in icmp_rec.info

    ipv6_pkt = (
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:ff")
        / IPv6(src="fe80::1", dst="fe80::2")
        / UDP(sport=5000, dport=6000)
        / Raw(load=b"hello-v6")
    )
    ipv6_rec = parse_ethernet_frame(bytes(ipv6_pkt), index=4)
    assert ipv6_rec.ip_version == 6
    assert ipv6_rec.src_ip == "fe80::1"
    assert ipv6_rec.protocol == "UDP"


def test_stats_detects_syn_scan_and_cleartext_creds():
    stats = TrafficStats()
    for idx, port in enumerate((21, 22, 80, 443), start=1):
        pkt = Ether() / IP(src="10.10.10.99", dst="10.10.10.1") / TCP(sport=50000 + idx, dport=port, flags="S")
        stats.update(parse_scapy_packet(pkt, idx))

    http_pkt = (
        Ether()
        / IP(src="10.10.10.5", dst="10.10.10.1")
        / TCP(sport=40000, dport=80, flags="PA")
        / Raw(load=b"POST /login HTTP/1.1\r\nHost: app\r\n\r\nuser=a&password=secret")
    )
    stats.update(parse_scapy_packet(http_pkt, 5))

    assert stats.total_packets == 5
    assert any("SYN port scan" in o for o in stats.observations)
    assert any("Cleartext credential" in o for o in stats.observations)


def test_pcap_analysis_cli_and_exports(tmp_path: Path):
    pcap_path = tmp_path / "test.pcap"
    json_out = tmp_path / "out.json"
    csv_out = tmp_path / "out.csv"

    pkts = [
        Ether() / IP(src="192.168.0.2", dst="8.8.8.8") / UDP(sport=51000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.org")),
        Ether() / IP(src="192.168.0.2", dst="1.1.1.1") / ICMP(type=8, code=0) / Raw(load=b"abc"),
    ]
    wrpcap(str(pcap_path), pkts)

    exit_code = cli_main(
        [
            "--pcap",
            str(pcap_path),
            "--verbose",
            "--no-color",
            "--export-json",
            str(json_out),
            "--export-csv",
            str(csv_out),
        ]
    )
    assert exit_code == 0
    assert json_out.exists()
    assert csv_out.exists()

    parsed_json = json.loads(json_out.read_text(encoding="utf-8"))
    assert parsed_json["summary"]["total_packets"] == 2
    assert len(parsed_json["packets"]) == 2

    with csv_out.open(encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 2
    assert {r["protocol"] for r in rows} == {"DNS", "ICMP"}

    # Verify protocol filter
    filtered = analyze_pcap(pcap_path, protocol_filter="DNS")
    assert len(filtered) == 1
    assert filtered[0].protocol == "DNS"
    assert "Payload" in format_packet_verbose(filtered[0], b"demo", use_color=False)
    stats = TrafficStats()
    stats.update(filtered[0])
    assert "Protocol Distribution" in format_summary_report(stats, use_color=False)
    assert export_json(filtered, stats, tmp_path / "f.json").exists()
    assert export_csv(filtered, tmp_path / "f.csv").exists()
