#!/usr/bin/env python3
"""CodeAlpha Task 1: Basic Network Sniffer CLI.

Supports live packet capture (via Scapy or pure standard-library raw sockets)
as well as offline PCAP analysis, BPF/protocol filtering, payload hex dumps,
and JSON/CSV/PCAP export.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from sniffer.formatter import (
    export_csv,
    export_json,
    format_packet_line,
    format_packet_verbose,
    format_summary_report,
)
from sniffer.models import PacketRecord, TrafficStats
from sniffer.raw_parser import capture_raw_socket
from sniffer.scapy_engine import analyze_pcap, capture_live_scapy


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sniffer_cli.py",
        description=(
            "CodeAlpha Basic Network Sniffer — Capture and analyze live network "
            "traffic or inspect offline PCAP files."
        ),
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--pcap",
        type=str,
        help="Analyze packets from an existing .pcap/.pcapng file (no root required).",
    )
    source.add_argument(
        "--mode",
        choices=["scapy", "socket"],
        default="scapy",
        help="Live capture backend: 'scapy' (default, supports BPF filters) or 'socket' (raw stdlib socket).",
    )

    parser.add_argument("-i", "--interface", type=str, default=None, help="Network interface (e.g., eth0, wlan0).")
    parser.add_argument("-f", "--filter", dest="bpf_filter", type=str, default=None, help="BPF capture filter (scapy live mode, e.g., 'tcp port 80 or icmp').")
    parser.add_argument("-p", "--protocol", type=str, default=None, help="Filter analyzed packets by protocol (e.g., HTTP, DNS, TCP, ICMP, ARP).")
    parser.add_argument("-c", "--count", type=int, default=0, help="Maximum packets to capture/analyze (0 = unlimited).")
    parser.add_argument("-t", "--timeout", type=float, default=None, help="Stop live capture after N seconds.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Display detailed layer breakdown and hex/ASCII payload dump.")
    parser.add_argument("--summary-only", action="store_true", help="Suppress per-packet output and print only the summary report.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors.")
    parser.add_argument("--save-pcap", type=str, default=None, help="Save live Scapy capture to a .pcap file.")
    parser.add_argument("--export-json", type=str, default=None, help="Export parsed packets and summary to JSON.")
    parser.add_argument("--export-csv", type=str, default=None, help="Export parsed packets to CSV.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    use_color = (not args.no_color) and sys.stdout.isatty()
    stats = TrafficStats()

    def on_packet(rec: PacketRecord, raw_payload: bytes) -> None:
        stats.update(rec)
        if args.summary_only:
            return
        if args.verbose:
            print(format_packet_verbose(rec, raw_payload, use_color=use_color))
        else:
            print(format_packet_line(rec, use_color=use_color))

    try:
        if args.pcap:
            pcap_file = Path(args.pcap)
            if not pcap_file.exists():
                print(f"[ERROR] PCAP file not found: {pcap_file}", file=sys.stderr)
                return 2
            print(f"[*] Analyzing PCAP file: {pcap_file}")
            records = analyze_pcap(
                pcap_file,
                count=args.count,
                protocol_filter=args.protocol,
                callback=on_packet,
            )
        elif args.mode == "socket":
            print(
                f"[*] Starting raw socket capture (interface={args.interface or 'all'}, "
                f"count={args.count or 'unlimited'})... Press Ctrl+C to stop."
            )
            records = capture_raw_socket(
                interface=args.interface,
                count=args.count,
                timeout=args.timeout,
                callback=on_packet,
            )
        else:
            print(
                f"[*] Starting Scapy capture (interface={args.interface or 'default'}, "
                f"filter={args.bpf_filter or 'none'}, count={args.count or 'unlimited'})... "
                "Press Ctrl+C to stop."
            )
            records = capture_live_scapy(
                interface=args.interface,
                bpf_filter=args.bpf_filter,
                count=args.count,
                timeout=args.timeout,
                save_pcap=args.save_pcap,
                callback=on_packet,
            )
    except PermissionError:
        print(
            "[ERROR] Live packet capture requires elevated privileges.\n"
            "        Run with 'sudo python3 sniffer_cli.py ...' on Linux/macOS,\n"
            "        or run as Administrator on Windows.\n"
            "        Tip: Test offline without root using '--pcap samples/sample_traffic.pcap'.",
            file=sys.stderr,
        )
        return 1
    except KeyboardInterrupt:
        print("\n[*] Capture interrupted by user.")
        records = []

    print(format_summary_report(stats, use_color=use_color))

    if args.export_json:
        out = export_json(records, stats, args.export_json)
        print(f"[+] Exported JSON report to: {out}")
    if args.export_csv:
        out = export_csv(records, args.export_csv)
        print(f"[+] Exported CSV log to: {out}")
    if args.save_pcap and not args.pcap:
        print(f"[+] Saved captured packets to: {args.save_pcap}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
