# CodeAlpha_BasicNetworkSniffer

**CodeAlpha Cyber Security Internship — Task 1: Basic Network Sniffer**

- **Intern:** Khaled Essam Mohamed Elfeshawy
- **Student ID:** `CA/DF1/444537`
- **Domain:** Cyber Security

## Overview

A modular Python packet capture and network traffic analysis tool that inspects packets across the OSI stack (Ethernet, ARP, IPv4, IPv6, TCP, UDP, ICMP, DNS/mDNS, HTTP, TLS/HTTPS, and SSH). It implements **two capture & dissection backends**:

1. **Scapy Engine (`--mode scapy`)**: Supports live capture with BPF filters, offline `.pcap` inspection, and `.pcap` export.
2. **Pure Standard-Library Raw Socket Engine (`--mode socket`)**: Uses only Python's built-in `socket` and `struct` modules to unpack raw Ethernet II, ARP, IPv4, IPv6, TCP, UDP, ICMP, and DNS headers directly from binary wire frames.

## Key Features

- **Multi-Protocol Dissection**: Ethernet MACs, IPv4/IPv6 addresses, TTL/Hop Limit, TCP flags (`S`, `SA`, `A`, `PA`, `F`, `R`), UDP lengths, ICMP types, ARP queries/replies, DNS queries/answers, HTTP request/response lines & headers, SSH banners, and TLS handshakes.
- **Hex & ASCII Payload Inspection**: Wireshark-style side-by-side hex and printable ASCII dump in `--verbose` mode.
- **Real-Time Traffic Statistics & Security Observations**: Summarizes protocol distribution, top source IPs, top destination ports, and automatically flags potential TCP SYN port scans and cleartext HTTP credential transmissions.
- **Flexible Export Formats**: Save captures to `.pcap`, structured `.json`, or spreadsheet-ready `.csv`.
- **Offline Demo PCAP Included**: Test and demonstrate all features without root privileges using `samples/sample_traffic.pcap`.

## Project Structure

```text
CodeAlpha_BasicNetworkSniffer/
├── sniffer/
│   ├── __init__.py
│   ├── models.py          # PacketRecord data model, hexdump, TrafficStats & heuristics
│   ├── raw_parser.py      # Pure stdlib socket + struct binary packet parser & live capture
│   ├── scapy_engine.py    # Scapy live capture & offline PCAP dissection engine
│   └── formatter.py       # Colored CLI output, verbose view, summary report, JSON/CSV export
├── scripts/
│   └── generate_sample_pcap.py  # Generates realistic multi-protocol sample PCAP
├── samples/
│   └── sample_traffic.pcap      # Pre-generated sample capture (ARP, DNS, TCP, HTTP, ICMP, SSH, TLS, IPv6, SYN scan)
├── tests/
│   └── test_sniffer.py          # Unit and integration tests
├── sniffer_cli.py               # Main CLI entry point
└── requirements.txt
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

### 1. Analyze the Included Sample PCAP (No Root Required)

```bash
# Compact packet view + traffic summary
python3 sniffer_cli.py --pcap samples/sample_traffic.pcap

# Verbose view with Ethernet/IP/TCP headers and hex+ASCII payload dump
python3 sniffer_cli.py --pcap samples/sample_traffic.pcap --verbose

# Filter by protocol and export JSON/CSV reports
python3 sniffer_cli.py --pcap samples/sample_traffic.pcap --protocol HTTP --export-json exports/http.json --export-csv exports/http.csv
```

### 2. Live Packet Capture (Requires `sudo` / Administrator)

```bash
# Capture 25 packets on eth0 using Scapy with a BPF filter and save to PCAP
sudo python3 sniffer_cli.py --mode scapy -i eth0 -f "tcp port 80 or dns or icmp" -c 25 --save-pcap exports/live.pcap

# Capture 20 packets using Python's pure raw socket engine
sudo python3 sniffer_cli.py --mode socket -i eth0 -c 20 --verbose
```

### 3. Run Automated Tests

```bash
pytest -v
```

## Sample Output

```text
[*] Analyzing PCAP file: samples/sample_traffic.pcap
#1    14:48:02.730  ARP     192.168.1.25           -> 192.168.1.1               42B  Who has 192.168.1.1? Tell 192.168.1.25
#3    14:48:03.230  DNS     192.168.1.25:53120     -> 8.8.8.8:53                82B  DNS Query: portal.codealpha.local
#5    14:48:03.730  TCP     192.168.1.25:49200     -> 10.0.10.50:80             54B  [S] Seq=1000 Ack=0 Win=8192 Len=0
#8    14:48:04.480  HTTP    192.168.1.25:49200     -> 10.0.10.50:80            155B  GET /dashboard HTTP/1.1 (Host: portal.codealpha.local)
#10   14:48:04.980  HTTP    192.168.1.25:49201     -> 10.0.10.50:80            205B  POST /login HTTP/1.1 (Host: portal.codealpha.local)
#11   14:48:05.230  ICMP    192.168.1.25           -> 1.1.1.1                   65B  Echo Request (type=8, code=0)
#13   14:48:05.730  SSH     10.0.10.50:22          -> 192.168.1.25:51234        94B  SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13
#14   14:48:05.980  TLS     192.168.1.25:52010     -> 10.0.10.50:443            91B  TLS Handshake Record

Security Observations:
  [!] Cleartext credential material detected in HTTP packet #10 (192.168.1.25 -> 10.0.10.50)
  [!] Potential TCP SYN port scan from 192.168.1.99 targeting 4+ ports
```

## Ethical & Legal Disclaimer

This tool is developed strictly for educational purposes, network troubleshooting, and authorized security monitoring. Only capture traffic on networks and systems you own or have explicit written permission to inspect.
