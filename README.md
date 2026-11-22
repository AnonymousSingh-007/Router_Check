# Router Check

Automated router security auditing from the command line. Discovers your gateway, fingerprints firmware, checks for known vulnerabilities, and generates hardening recommendations.

> **Status:** Phase 1 – Core Scanner (discovery + banner grab)

## Quick start

```bash
pip install -e .
router-check scan          # auto-detect gateway and scan subnet
router-check scan 192.168.1.1   # target a specific IP
router-check scan --json   # machine-readable output
```

## What Phase 1 does

### Gateway auto-detection

The scanner walks a fallback chain until it finds the default gateway. Each step that fails is logged so you know exactly where detection broke down:

| # | Strategy | How it works | Why it can fail |
|---|----------|-------------|-----------------|
| 1 | **OS route table** | Parses `ipconfig` (Win) or `ip route` (Linux) | Multiple adapters / VPN active |
| 2 | **netifaces** | Cross-platform lib for gateway info | Optional dependency, may not be installed |
| 3 | **ARP cache** | Reads `arp -a` and picks `.1` / `.254` entries | Cache empty right after boot |
| 4 | **Common guesses** | Tries connecting to 192.168.1.1, .0.1, 10.0.0.1 on 80/443 | Non-standard gateway IP |

If every strategy fails the tool exits with a clear error and asks you to provide the IP manually.

### Host discovery

Hosts on the gateway's /24 subnet are found via:

1. **ARP scan** (scapy, needs admin/raw sockets) – preferred because it works even when Windows drops ICMP pings.
2. **ARP cache read** – no elevation needed; parses whatever the OS already knows.

Routers and many IoT devices respond to ARP even when they block ICMP, making ARP the most reliable method on typical home/office networks.

### HTTP banner grab

For every discovered host the scanner probes ports **80, 443, 8080, 8443** looking for an HTTP admin panel. It records:

- **Server header** – often reveals the web server and firmware version (e.g. `micro_httpd`, `lighttpd/1.4.59`)
- **Page title** – login pages frequently include the vendor/model name

## Project structure

```
router_check/
├── router_check/
│   ├── cli.py                  # Typer CLI
│   ├── discovery/
│   │   ├── discover.py         # Gateway + host discovery
│   │   └── fingerprint.py      # Firmware/vendor/version ID (phase 2)
│   ├── checks/                 # Security checks (phase 2)
│   ├── hardening/              # Remediation engine (phase 3)
│   ├── report/                 # Scoring + reports (phase 3)
│   └── drift/                  # Scheduled re-scan (phase 4)
├── data/                       # Credential DB, CVE snapshots, fingerprint maps
├── tests/
└── pyproject.toml
```

## Requirements

- Python ≥ 3.10
- Core: `typer`, `rich`, `httpx`
- Optional: `scapy` (ARP scan needs admin), `netifaces` (extra gateway detection), `paramiko` (SSH push)

## Roadmap

- [x] Phase 1 – Core scanner: gateway detection, host enumeration, HTTP banners
- [ ] Phase 2 – Security checks: default creds, open ports, UPnP, Wi-Fi, CVE lookup
- [ ] Phase 3 – Hardening: risk scoring, playbook, OpenWrt config push
- [ ] Phase 4 – Drift monitoring: scheduled re-scan with diff alerts

## License

MIT
