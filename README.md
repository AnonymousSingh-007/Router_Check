# Router Check

![Python](https://img.shields.io/badge/python-%3E%3D3.10-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Status](https://img.shields.io/badge/status-Phase%201%20–%20Core%20Scanner-orange)

Automated router security auditing from the command line. Discovers your gateway, fingerprints firmware, checks for known vulnerabilities, and generates hardening recommendations.

---

## Features (Phase 1)

- **Gateway auto-detection** with 4-strategy fallback chain and clear error reporting
- **ARP-based host discovery** — works even when Windows drops ICMP pings
- **Async HTTP banner grab** — concurrent probing across all hosts via `asyncio`
- **OUI vendor lookup** — offline MAC-to-vendor mapping (110+ router/AP/IoT vendors, zero deps)
- **Host deduplication** — merges duplicate IPs from overlapping sources, keeps richest data
- **`--timeout` flag** — single knob that controls every network probe

---

## Installation

```bash
# Clone and install in editable mode
git clone <repo-url> && cd Router_Check
pip install -e .
```

### Optional dependencies

| Package | What it enables |
|---------|----------------|
| `scapy` | Full ARP sweep (needs admin / raw sockets) |
| `netifaces` | Extra gateway detection strategy |
| `paramiko` | SSH push for OpenWrt hardening (Phase 3) |

```bash
pip install scapy netifaces   # optional, not required for basic scanning
```

---

## Usage

### Quick start

```bash
router-check scan                # auto-detect gateway, scan subnet
```

### Target a specific router

```bash
router-check scan 192.168.1.1
```

### Adjust the timeout

Every network probe (ARP, HTTP banner, hostname resolution) respects `--timeout`:

```bash
router-check scan --timeout 5     # fast scan, 5 s per probe
router-check scan -t 30           # slow network, give probes 30 s
router-check scan -t 3            # quick sweep, skip unresponsive hosts fast
```

### JSON output

Pipe-friendly machine-readable output for scripting:

```bash
router-check scan --json
router-check scan --json | jq '.[].ip'
router-check scan --json > results.json
```

### Verbose / debug mode

See which detection strategy succeeded, which failed, and why:

```bash
router-check scan -v
router-check scan --verbose --timeout 15
```

---

## CLI Reference

```
router-check scan [TARGET] [OPTIONS]
```

| Argument / Flag | Type | Default | Description |
|----------------|------|---------|-------------|
| `TARGET` | `str` | `auto` | Router IP address, or `auto` to discover gateway |
| `--timeout`, `-t` | `float` | `10.0` | Timeout in seconds for each network probe (min: 1) |
| `--json` | `flag` | off | Output raw JSON instead of Rich table |
| `--verbose`, `-v` | `flag` | off | Show debug-level logs on stderr |

---

## How it works

### Gateway auto-detection

The scanner walks a fallback chain until it finds the default gateway. Each step that fails is logged so you know exactly where detection broke down:

| # | Strategy | How it works | Why it can fail |
|---|----------|-------------|-----------------|
| 1 | **OS route table** | Parses `ipconfig` / `route print` (Win) or `ip route` (Linux) | Multiple adapters, VPN active |
| 2 | **netifaces** | Cross-platform lib for gateway info | Optional dep, may not be installed |
| 3 | **ARP cache** | Reads `arp -a` / `arp -n`, picks `.1` / `.254` entries | Cache empty right after boot |
| 4 | **Common guesses** | TCP-connects to 192.168.1.1, .0.1, 10.0.0.1 on 80/443 | Non-standard gateway IP |

If **all strategies fail**, the tool exits with a clear error listing every failed step and asks you to provide the IP manually.

### Host discovery

| Method | Needs admin? | How it works |
|--------|:------------:|-------------|
| **ARP scan** (scapy) | Yes | Broadcasts ARP who-has for every /24 address. Works when Windows blocks ICMP. |
| **ARP cache read** | No | Parses whatever the OS already knows from `arp -a`. No packets sent. |

### Deduplication

When both methods run (or the same host appears from multiple ARP entries), hosts are **merged by IP** — the record with more data wins each field (MAC, hostname, vendor, banner).

### Async HTTP banner grab

After host enumeration, all hosts are probed **concurrently** via `asyncio` + `httpx.AsyncClient` on ports 80, 443, 8080, 8443. This means scanning 20 hosts takes roughly the same wall time as scanning 1.

Captured per host:
- **Server header** — reveals web server / firmware version (e.g. `micro_httpd`, `lighttpd/1.4.59`)
- **Page `<title>`** — login pages often include vendor/model name

### OUI vendor lookup

Every discovered MAC address is matched against a bundled OUI table (110+ entries covering TP-Link, Netgear, D-Link, Ubiquiti, ASUS, Cisco, Belkin, Google/Nest, Eero, FRITZ!Box, Raspberry Pi, and more). Zero external dependencies or network calls.

---

## Project structure

```
router_check/
├── router_check/
│   ├── __init__.py
│   ├── cli.py                  # Typer CLI entrypoint
│   ├── discovery/
│   │   ├── discover.py         # Gateway + host discovery + async banner grab
│   │   ├── fingerprint.py      # Firmware/vendor/version ID (phase 2)
│   │   └── oui.py              # Offline MAC → vendor lookup
│   ├── checks/                 # Security checks (phase 2)
│   ├── hardening/              # Remediation engine (phase 3)
│   ├── report/                 # Scoring + reports (phase 3)
│   └── drift/                  # Scheduled re-scan (phase 4)
├── data/                       # Credential DB, CVE snapshots, fingerprint maps
├── tests/
├── pyproject.toml
└── README.md
```

## Requirements

- Python ≥ 3.10
- Core: `typer`, `rich`, `httpx` (installed automatically)
- Optional: `scapy`, `netifaces`, `paramiko`

## Roadmap

- [x] Phase 1 – Core scanner: gateway detection, host enumeration, async banners, OUI, dedup
- [ ] Phase 2 – Security checks: default creds, open ports, UPnP, Wi-Fi, CVE lookup
- [ ] Phase 3 – Hardening: risk scoring, playbook, OpenWrt config push
- [ ] Phase 4 – Drift monitoring: scheduled re-scan with diff alerts

## License

MIT
