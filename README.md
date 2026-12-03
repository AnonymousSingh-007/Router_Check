# Router Check

![Python](https://img.shields.io/badge/python-%3E%3D3.10-blue?logo=python&logoColor=white)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Status](https://img.shields.io/badge/status-Phase%201%20Complete-brightgreen)
![Checks](https://img.shields.io/badge/checks-7%20modules-blueviolet)
![CVEs](https://img.shields.io/badge/CVE%20database-30%20entries-red)
![Zero%20Deps](https://img.shields.io/badge/core%20deps-3%20only-informational)

**Automated router security auditing from your terminal.** Discovers your gateway, fingerprints firmware, port-scans every host, checks UPnP exposure, tests default credentials, matches known CVEs, scores risk 0-100, and tells you exactly what to fix.

```
     ____             _               ____ _               _
    |  _ \ ___  _   _| |_ ___ _ __  / ___| |__   ___  ___| | __
    | |_) / _ \| | | | __/ _ \ '__|| |   | '_ \ / _ \/ __| |/ /
    |  _ < (_) | |_| | ||  __/ |   | |___| | | |  __/ (__|   <
    |_| \_\___/ \__,_|\__\___|_|    \____|_| |_|\___|\___|_|\_\
```

---

## What It Does (The Full Pipeline)

When you run `router-check scan`, this is what happens automatically:

```
 1. Discover gateway     -->  4-strategy fallback chain
 2. Enumerate hosts      -->  ARP / TCP sweep / ping sweep
 3. Grab HTTP banners    -->  Server headers + page titles
 4. Fingerprint devices  -->  40-rule regex engine + firmware extraction
 5. Port scan all hosts  -->  10 ports, risk-classified per port
 6. UPnP/IGD check       -->  SSDP multicast, SOAP queries
 7. Credential testing   -->  Vendor-specific + universal defaults
 8. CVE matching         -->  Offline DB, range-aware version comparison
 9. Risk scoring         -->  0-100 per host, correlated findings
10. Write report.json    -->  Machine-readable output
11. Hardening summary    -->  Plain-English fixes, 10 words or less
```

Every step runs async where possible. Scanning 20 hosts takes roughly the same time as scanning 1.

---

## Quick Start

### Install

```bash
git clone <repo-url> && cd Router_Check
pip install -e .
```

### First Run (recommended)

```bash
# Download the full IEEE OUI vendor database (32,000+ entries)
router-check update-oui

# Run the full audit
router-check scan
```

### Minimal Run (no setup needed)

```bash
# Works out of the box — uses built-in fallback OUI table (170 entries)
router-check scan
```

---

## Commands

Router Check has **6 commands** you can run right now, plus 3 stubs for future phases.

### `scan` - The Full Audit (Start Here)

Runs the entire pipeline: discovery, fingerprinting, port scan, UPnP, credentials, CVE matching, risk scoring.

```bash
# Auto-detect gateway, scan entire subnet
router-check scan

# Target a specific router
router-check scan 192.168.1.1

# Fast scan (3s timeout per probe)
router-check scan -t 3

# Slow/unreliable network (30s timeout)
router-check scan --timeout 30

# Machine-readable JSON output (structured report with scores + CVEs)
router-check scan --json

# Debug mode: see every strategy, every probe, every failure
router-check scan --verbose

# Combine flags
router-check scan 10.0.0.1 -t 5 -v --json
```

| Flag | Short | Type | Default | What it does |
|------|-------|------|---------|-------------|
| `TARGET` | - | string | `auto` | IP address or `auto` to discover gateway |
| `--timeout` | `-t` | float | `10.0` | Seconds per network probe (min: 1) |
| `--verbose` | `-v` | flag | off | Debug logs on stderr |
| `--json` | - | flag | off | Output structured JSON report instead of tables |

**Output:** Rich terminal tables + `report.json` written to current directory.

---

### `portscan` - Scan One Host

Port scan a single IP without running the full pipeline.

```bash
# Basic scan
router-check portscan 192.168.1.1

# Mark it as a gateway (upgrades risk on alt-HTTP ports like 8080)
router-check portscan 192.168.1.1 --gateway

# Quick scan with JSON output
router-check portscan 192.168.1.1 -t 3 --json

# Debug mode
router-check portscan 192.168.1.1 -v
```

| Flag | Short | Type | Default | What it does |
|------|-------|------|---------|-------------|
| `TARGET` | - | string | **required** | IP address to scan |
| `--timeout` | `-t` | float | `5.0` | Seconds per port probe (min: 1) |
| `--gateway` | `-g` | flag | off | Classify as gateway (upgrades risk on 8080/8443) |
| `--verbose` | `-v` | flag | off | Debug logs |
| `--json` | - | flag | off | JSON output |

**Ports scanned:** 21 (FTP), 22 (SSH), 23 (Telnet), 80 (HTTP), 443 (HTTPS), 7547 (TR-069), 8080 (HTTP-Alt), 8443 (HTTPS-Alt), 9000 (Mgmt), 10000 (Webmin)

---

### `upnp` - Check UPnP Exposure

Send SSDP M-SEARCH multicast and query IGD for port mappings and WAN exposure.

```bash
# Check default gateway
router-check upnp

# Check specific gateway
router-check upnp 192.168.0.1

# Longer timeout for slow routers
router-check upnp 192.168.1.1 -t 10

# JSON output
router-check upnp --json
```

| Flag | Short | Type | Default | What it does |
|------|-------|------|---------|-------------|
| `TARGET` | - | string | `192.168.1.1` | Gateway IP to check |
| `--timeout` | `-t` | float | `5.0` | SSDP + SOAP timeout (min: 1) |
| `--verbose` | `-v` | flag | off | Debug logs |
| `--json` | - | flag | off | JSON output |

---

### `creds` - Test Default Credentials

Test HTTP admin and SSH credentials against a host. Rate-limited to 1 attempt/sec to avoid lockout.

```bash
# Test HTTP creds on default port 80
router-check creds 192.168.1.1

# Test on a different HTTP port
router-check creds 192.168.1.1 --port 8080

# Also test SSH
router-check creds 192.168.1.1 --ssh

# Target vendor-specific creds first (faster, more accurate)
router-check creds 192.168.1.1 --vendor "TP-Link"

# Combine everything
router-check creds 192.168.1.1 -p 443 --ssh --vendor "ASUS" -t 5 --json
```

| Flag | Short | Type | Default | What it does |
|------|-------|------|---------|-------------|
| `TARGET` | - | string | **required** | IP address to test |
| `--port` | `-p` | int | `80` | HTTP admin port |
| `--ssh` | - | flag | off | Also test SSH on port 22 |
| `--vendor` | - | string | none | Vendor name for targeted cred list |
| `--timeout` | `-t` | float | `3.0` | HTTP request timeout (min: 1) |
| `--verbose` | `-v` | flag | off | Debug logs |
| `--json` | - | flag | off | JSON output |

**Supported vendors for `--vendor`:** TP-Link, Netgear, D-Link, ASUS, Linksys, Cisco, Huawei, ZTE, Tenda, AVM FRITZ!Box, Belkin, Ubiquiti UniFi, MikroTik RouterOS, OpenWrt, pfSense, OPNsense, DD-WRT, Boa Web Server, GoAhead, RomPager

**Security:** Working passwords are **never** stored or logged. Output only records `weak_cred_found: true` and the username.

---

### `update-oui` - Download IEEE Vendor Database

Downloads the full IEEE OUI registry (~32,000 entries) and saves it as `data/oui.json`. Without this, the scanner uses a built-in fallback table of 170 router-vendor prefixes.

```bash
# Download and build the full OUI database
router-check update-oui
```

No flags. Run once after install, then again whenever you want fresh vendor data.

**How it works:**
1. Downloads `oui.txt` from `standards-oui.ieee.org` (~4 MB)
2. Parses all OUI entries (hex prefix -> vendor name)
3. Writes `data/oui.json` for fast future lookups
4. If download fails (no internet, proxy), scanner continues with built-in fallback -- never aborts

---

### Stubs (Future Phases)

```bash
router-check report --format terminal    # Generate report from last scan
router-check harden --push               # Apply hardening fixes via SSH
router-check monitor --interval 3600     # Schedule recurring scans
```

---

## OUI Vendor Lookup (Three-Tier)

The scanner resolves MAC addresses to vendor names using a three-tier system:

| Tier | Source | Entries | When used |
|------|--------|---------|-----------|
| 1 | `data/oui.json` | ~32,000 | After running `update-oui` |
| 2 | Built-in fallback | 170 | Out of the box, or if oui.json is missing/corrupt |
| 3 | None | 0 | Unknown prefix -- vendor stays blank |

**Why it matters:** Vendor identity drives everything downstream. The credential tester loads vendor-specific passwords first. The CVE engine matches by vendor slug. The hardening module (Phase 2) will select vendor-specific remediation.

**Vendor slugs:** Every lookup returns both a display name ("TP-Link") and a normalized slug ("tp-link"). The slug is the key used by all downstream modules. Slug normalization handles IEEE's verbose names (e.g. "TP-Link Corporation Limited" -> "tp-link").

```bash
# Your router shows: MAC 44:95:3B:26:8E:80
# OUI resolves to:   name="TP-Link", slug="tp-link"
# Creds module uses:  TP-Link-specific passwords first
# CVE module uses:    slug "tp-link" to match CVE database
```

---

## CVE Matching

The scanner automatically checks every discovered host against an offline CVE database (`data/cve_db.json`).

### How It Works

1. After fingerprinting, the scanner knows each host's **vendor slug** and **firmware version tuple**
2. The CVE engine matches entries by vendor slug, with fallback to fingerprint string matching
3. Version comparison is **range-aware** using tuple comparison:
   - Firmware `(0, 94, 13)` matches a CVE with `min=(0,94,0)` and `max=(0,94,14)`
   - Firmware `(7, 10, 0)` does NOT match a CVE with `max=(6,49,7)`
4. When firmware version is unknown, the engine returns vendor-generic CVEs flagged as **"version unconfirmed -- may apply"**

### What's In the Database

30 real CVEs covering the most common home router vendors:

| Vendor | CVEs | Example |
|--------|:----:|---------|
| Boa Web Server | 3 | CVE-2017-9833 (path traversal, CVSS 7.5) |
| TP-Link | 3 | CVE-2023-1389 (Archer AX21 RCE, CVSS 8.8) |
| ASUS | 3 | CVE-2024-3080 (auth bypass, CVSS 9.8) |
| Netgear | 3 | CVE-2021-45388 (pre-auth buffer overflow, CVSS 9.8) |
| D-Link | 3 | CVE-2024-6045 (hidden backdoor, CVSS 8.8) |
| MikroTik | 3 | CVE-2023-30799 (FOISted priv-esc, CVSS 9.1) |
| OpenWrt | 2 | CVE-2020-7982 (opkg SHA-256 bypass, CVSS 8.1) |
| Ubiquiti | 2 | CVE-2021-44228 (Log4Shell, CVSS 10.0) |
| Huawei | 2 | CVE-2017-17215 (Mirai-exploited RCE, CVSS 8.8) |
| ZTE | 2 | CVE-2023-25610 (unauthenticated RCE, CVSS 9.8) |
| Linksys | 1 | CVE-2022-38841 (command injection, CVSS 8.8) |
| Tenda | 1 | CVE-2023-30013 (stack overflow RCE, CVSS 9.8) |
| AVM FRITZ!Box | 1 | CVE-2023-28702 (command injection, CVSS 7.2) |
| Belkin | 1 | CVE-2019-17094 (UPnP buffer overflow, CVSS 8.8) |

Each CVE entry includes: `cve_id`, `vendor`, `affected_versions_min/max`, `cvss_v3`, `description`, `patch_available`, `remediation`, `epss` (exploit probability score).

### CVE Findings in the Report

CVE findings appear alongside port/UPnP/credential findings in the risk report:

```
--- Risk Report ---
Score: 95/100  192.168.1.1 (gateway) [TP-Link]
 CRITICAL  CVE-2022-34305 (CVSS 9.8)  Boa-based devices targeted by Zerobot botnet (version unconfirmed -- may apply)
 CRITICAL  Default HTTP admin credential  Default HTTP credential works (user: admin)
 HIGH      CVE-2017-9833 (CVSS 7.5)      Boa unauthenticated read of /etc/passwd via path traversal
 HIGH      CVE-2023-1389 (CVSS 8.8)      TP-Link Archer AX21 command injection (version unconfirmed -- may apply)
 MEDIUM    CVE-2009-4496 (CVSS 5.3)      Boa directory traversal exposing sensitive files
```

**Version-confirmed** findings have validated firmware ranges. **Version-unconfirmed** findings match the vendor but couldn't be pinned to a specific firmware -- they say "may apply" so you can investigate.

### CVEs in JSON Output

```bash
# List all CVE findings across all hosts
router-check scan --json | jq '.hosts[].findings[] | select(.check == "cve")'

# Get only version-confirmed CVEs
router-check scan --json | jq '.hosts[].findings[] | select(.check == "cve") | select(.detail | contains("unconfirmed") | not)'

# Count CVEs per host
router-check scan --json | jq '.hosts[] | {ip, cves: [.findings[] | select(.check == "cve")] | length}'
```

---

## Risk Scoring

Every host gets a score from **0** (clean) to **100** (on fire).

### How Points Work

| Severity | Points | Example |
|----------|--------|---------|
| CRITICAL | 30 | Telnet open, default admin creds, WAN-exposed UPnP, CVSS 9.0+ CVE |
| HIGH | 15 | FTP open, active UPnP mappings, HTTP admin open, CVSS 7.0+ CVE |
| MEDIUM | 5 | SSH open, UPnP enabled (no mappings), alt-HTTP open, CVSS 4.0+ CVE |
| LOW | 0 | HTTPS open (expected), low-severity CVE |
| INFO | 0 | Service detected, no risk |

**Cap:** 100 max. Even if math says 150, the score stops at 100.

### Correlation (No Overclaiming)

The engine **does not double-count** related findings:

- "Default HTTP cred works" + "Port 80 open" on the same host? The cred finding already implies the port is open. Port 80 finding is marked **correlated** and scores 0 points.
- Same for SSH: "Default SSH cred works" subsumes "Port 22 open."

This means the risk score reflects **independent attack surfaces**, not a stack of overlapping alerts.

### Score Guide

| Score | Meaning | Action |
|-------|---------|--------|
| **0** | Clean | No findings. Keep monitoring. |
| **1-14** | Low risk | Informational findings only. Review at your pace. |
| **15-29** | Moderate | At least one HIGH finding. Address within a week. |
| **30-49** | Elevated | CRITICAL finding present. Fix within 24 hours. |
| **50-74** | High | Multiple critical issues. Fix immediately. |
| **75-100** | Severe | Your router is compromised or trivially exploitable. Fix now. |

### Hardening Recommendations

Every CRITICAL and HIGH finding gets a plain-English fix (10 words or less):

| Finding | Fix |
|---------|-----|
| Port 23 (Telnet) open | Disable Telnet, use SSH instead |
| Port 7547 (TR-069) open | Firewall TR-069 or ask ISP to disable |
| Default HTTP admin cred | Change the default HTTP admin password |
| UPnP exposed to WAN | Disable UPnP immediately, it is WAN-reachable |
| Active UPnP port mappings | Review and remove unneeded UPnP port mappings |
| CVE-2023-1389 (TP-Link RCE) | Update firmware to latest version from TP-Link |
| CVE-2022-34305 (Boa botnet) | Replace device running Boa or isolate it |
| CVE-2024-3080 (ASUS bypass) | Update firmware and disable remote management |

---

## Output Formats

### Terminal (default)

Rich tables with color-coded severity. The scan prints:

1. **Discovered Hosts** table (IP, MAC, vendor, hostname, fingerprint, firmware)
2. **Port Scan** tables per host (port, service, risk, banner)
3. **UPnP Check** results (status, external IP, port mappings)
4. **Credential Check** results (HTTP/SSH weak cred found or not)
5. **Risk Report** per host (score, findings sorted by severity, including CVEs)
6. **Hardening Recommendations** for all CRITICAL/HIGH findings

### JSON (`--json`)

Structured report with summary and per-host breakdown:

```json
{
  "summary": {
    "hosts_scanned": 5,
    "worst_score": 95,
    "total_critical": 4,
    "total_high": 6
  },
  "hosts": [
    {
      "ip": "192.168.1.1",
      "is_gateway": true,
      "fingerprint_vendor": "Boa Web Server",
      "firmware_raw": "0.94.13",
      "score": 95,
      "findings": [
        {
          "severity": "CRITICAL",
          "check": "cve",
          "title": "CVE-2022-34305 (CVSS 9.8)",
          "detail": "Boa-based devices targeted by Zerobot botnet (version unconfirmed -- may apply)",
          "hardening": "Replace device running Boa or isolate it from the internet"
        },
        {
          "severity": "CRITICAL",
          "check": "creds",
          "title": "Default HTTP admin credential",
          "detail": "Default HTTP credential works (user: admin)",
          "hardening": "Change the default HTTP admin password"
        },
        {
          "severity": "HIGH",
          "check": "cve",
          "title": "CVE-2017-9833 (CVSS 7.5)",
          "detail": "Boa unauthenticated read of /etc/passwd via path traversal",
          "hardening": "Replace Boa-based firmware or block WAN access to HTTP port"
        }
      ]
    }
  ]
}
```

### report.json (auto-written)

Every `scan` run writes `report.json` to the current directory with the same structure as `--json`. Use it for dashboards, CI pipelines, or diffing between scans.

---

## How Each Module Works

### Gateway Auto-Detection (4-Strategy Fallback)

The scanner tries strategies in order. Each failure is logged so you know exactly where detection broke down:

| # | Strategy | How | Fails when |
|---|----------|-----|------------|
| 1 | **OS route table** | Parses `ipconfig`/`route print` (Win) or `ip route` (Linux) | Multiple adapters, VPN active |
| 2 | **ARP cache** | Reads `arp -a`, picks `.1`/`.254` entries | Cache empty after boot |
| 3 | **Common guesses** | TCP-connects to 192.168.1.1, .0.1, 10.0.0.1 | Non-standard gateway IP |
| 4 | **netifaces** | Cross-platform lib for gateway info | Optional dep not installed |

If **all strategies fail**, the tool exits with a clear list of every failed step.

### Host Discovery (Escalating Chain)

| Method | Admin? | How | Fallback trigger |
|--------|:------:|-----|-----------------|
| **ARP scan** (scapy) | Yes | Broadcast ARP who-has for /24 | - |
| **ARP cache read** | No | Parses `arp -a` output | Always runs |
| **TCP sweep** | No | Connect to 80/443/22/23/53/8080 on /24 | Fewer than 3 hosts found |
| **Ping sweep** | No | OS `ping` command | Still fewer than 3 hosts |

Hosts from all methods are **deduplicated by IP** -- the record with the richest data wins each field.

### Fingerprinting Engine

40 regex rules in `data/fingerprints.json` covering:

**Router firmware:** OpenWrt, RouterOS/MikroTik, UniFi, TP-Link, ASUS, Netgear, D-Link, Cisco, Linksys, FRITZ!Box, Huawei, ZTE, Tenda, Belkin, pfSense, OPNsense, DD-WRT, Tomato

**Embedded web servers:** Boa, GoAhead, Mini HTTPD, lighttpd, RomPager

**Two-round matching:**
1. Check HTTP Server header, page title, and body against all rules
2. If no match: probe vendor-specific paths/ports, then re-check

**Firmware version extraction:** 7 regex patterns that normalize versions to comparable tuples (e.g. `"1.2.3"` becomes `(1, 2, 3)`).

### Port Scanner

Native async TCP scanner -- no nmap needed.

| Port | Service | Base Risk | Gateway Risk |
|------|---------|-----------|-------------|
| 21 | FTP | HIGH | HIGH |
| 22 | SSH | MEDIUM | MEDIUM |
| 23 | Telnet | CRITICAL | CRITICAL |
| 80 | HTTP | HIGH | HIGH |
| 443 | HTTPS | LOW | LOW |
| 7547 | TR-069 | CRITICAL | CRITICAL |
| 8080 | HTTP-Alt | MEDIUM | HIGH |
| 8443 | HTTPS-Alt | LOW | HIGH |
| 9000 | Mgmt | HIGH | HIGH |
| 10000 | Webmin | HIGH | HIGH |

Banner grabbing with protocol-specific probes (HTTP HEAD for web ports, TLS negotiation for 443/8443).

### UPnP/IGD Checker

1. Sends SSDP M-SEARCH multicast to `239.255.255.250:1900`
2. Parses LOCATION header, fetches IGD XML descriptor
3. Finds WANIPConnection / WANPPPConnection control URLs
4. SOAP queries: `GetExternalIPAddress`, `GetGenericPortMappingEntry` (up to 256 entries)

| Risk | Condition |
|------|-----------|
| CRITICAL | UPnP is reachable from WAN |
| HIGH | Active port mappings found |
| MEDIUM | UPnP enabled, no active mappings |
| INFO | UPnP not detected |

### Credential Tester

Loads `data/default_creds.json` (20 vendor profiles + 7 universal fallbacks). Per host:

1. Vendor-specific creds first (matched by OUI vendor name or fingerprint), then universal fallbacks
2. Deduplicated, capped at 10 attempts per host
3. HTTP: tries Basic Auth, then form-based login (4 endpoint + 4 field-name combos)
4. SSH: via paramiko (optional dep), only when port 22 confirmed open
5. **Rate-limited: 1 attempt per second** (avoids ASUS/Netgear lockout at 5 rapid failures)
6. Vendor matching is fuzzy -- "TP-Link Corporation Limited" (from full IEEE OUI) still matches the "TP-Link" key

### CVE Engine

Loads `data/cve_db.json` (30 entries across 14 vendors). Per host:

1. Matches by **vendor slug** (from OUI lookup, e.g. "tp-link")
2. Falls back to **fingerprint string** matching (e.g. "Boa Web Server" matches vendor "boa")
3. If firmware version is known, does **range-aware tuple comparison**:
   - `(6, 48, 3)` matches a CVE with min=`6.0` and max=`6.48.4` -> **confirmed**
   - `(7, 10, 0)` does NOT match a CVE with max=`6.49.7` -> **excluded**
4. If firmware version is unknown, returns all vendor CVEs as **"version unconfirmed -- may apply"**
5. Each finding carries CVSS score, EPSS probability, patch status, and one-sentence remediation

---

## Example Runs

### Full scan with CVE results

```bash
$ router-check scan -t 3

Discovered Hosts
+--------------+-------------------+---------+----------+----+----------------+----------+-----------+
| IP           | MAC               | Vendor  | Hostname | GW | Fingerprint    | Firmware | Method    |
+--------------+-------------------+---------+----------+----+----------------+----------+-----------+
| 192.168.1.1  | 44:95:3b:26:8e:80 | TP-Link | -        | Y  | Boa Web Server | 0.94.13  | arp-cache |
| 192.168.1.4  | 5c:35:48:f9:9e:33 | -       | -        |    | -              | -        | arp-cache |
+--------------+-------------------+---------+----------+----+----------------+----------+-----------+
2 host(s) found.

--- Risk Report ---
Hosts scanned: 2  |  Worst score: 95/100  |  CRITICAL: 3  HIGH: 4

Score: 95/100  192.168.1.1 (gateway) [Boa Web Server]
 CRITICAL  CVE-2022-34305 (CVSS 9.8)       Boa-based devices targeted by Zerobot botnet (version unconfirmed -- may apply)
 CRITICAL  Default HTTP admin credential    Default HTTP credential works (user: admin)
 HIGH      CVE-2023-1389 (CVSS 8.8)        TP-Link Archer AX21 command injection (version unconfirmed -- may apply)
 HIGH      CVE-2017-9833 (CVSS 7.5)        Boa unauthenticated read of /etc/passwd via path traversal
 HIGH      Port 80/HTTP open               HTTP admin without TLS (correlated)
 MEDIUM    CVE-2009-4496 (CVSS 5.3)        Boa directory traversal exposing sensitive files

--- Hardening Recommendations ---
 CRITICAL 192.168.1.1: CVE-2022-34305 (CVSS 9.8) -> Replace device running Boa or isolate it from the internet
 CRITICAL 192.168.1.1: Default HTTP admin credential -> Change the default HTTP admin password
 HIGH     192.168.1.1: CVE-2023-1389 (CVSS 8.8) -> Update firmware to latest version from TP-Link support site
 HIGH     192.168.1.1: CVE-2017-9833 (CVSS 7.5) -> Replace Boa-based firmware or block WAN access to HTTP port

Report written to O:\Confidential\Router_Check\report.json
```

### Pipe JSON to jq

```bash
# Get all hosts with score >= 50
router-check scan --json | jq '.hosts[] | select(.score >= 50) | {ip, score}'

# List all CRITICAL findings
router-check scan --json | jq '.hosts[].findings[] | select(.severity == "CRITICAL")'

# Just the summary
router-check scan --json | jq '.summary'

# CVE findings only
router-check scan --json | jq '.hosts[].findings[] | select(.check == "cve")'

# Version-confirmed CVEs only (exclude "may apply")
router-check scan --json | jq '.hosts[].findings[] | select(.check == "cve") | select(.detail | contains("unconfirmed") | not)'

# Count CVEs per host
router-check scan --json | jq '.hosts[] | {ip, cves: [.findings[] | select(.check == "cve")] | length}'

# All findings with hardening steps
router-check scan --json | jq '.hosts[].findings[] | select(.hardening != "") | {severity, title, hardening}'
```

### Test one host's credentials

```bash
$ router-check creds 192.168.1.1 --vendor "TP-Link" --ssh

Credential Check: 192.168.1.1
  Risk:           CRITICAL
  HTTP weak cred: YES (user: admin)
  SSH weak cred:  no (3 attempts)
```

### Check UPnP exposure

```bash
$ router-check upnp 192.168.1.1

UPnP Check: 192.168.1.1
  Status:      HIGH
  UPnP:        enabled
  IGD:         found (WANIPConnection)
  External IP: 203.0.113.42
  Note:        3 active UPnP port mappings found
```

### Update the OUI database

```bash
$ router-check update-oui
OUI database updated: O:\Confidential\Router_Check\data\oui.json
```

---

## Project Structure

```
Router_Check/
+-- router_check/
|   +-- __init__.py              # Version
|   +-- __main__.py              # python -m router_check support
|   +-- cli.py                   # Typer CLI - all commands live here
|   +-- discovery/
|   |   +-- discover.py          # Gateway detection + host enumeration
|   |   +-- fingerprint.py       # 40-rule regex fingerprinting engine
|   |   +-- oui.py               # Three-tier OUI lookup (IEEE + fallback)
|   +-- checks/
|   |   +-- ports.py             # Async TCP port scanner + risk classification
|   |   +-- upnp.py              # SSDP + IGD SOAP queries
|   |   +-- creds.py             # HTTP/SSH default credential testing
|   |   +-- cve.py               # Offline CVE matching with version ranges
|   +-- report/
|   |   +-- risk.py              # Scoring engine, correlation, hardening stubs
|   |   +-- render.py            # Rich terminal rendering (future)
|   +-- hardening/               # Remediation engine (Phase 2)
|   +-- drift/                   # Scheduled re-scan (Phase 3)
+-- data/
|   +-- fingerprints.json        # 40 fingerprint rules + 7 version patterns
|   +-- default_creds.json       # 20 vendor profiles + 7 universal fallbacks
|   +-- cve_db.json              # 30 CVEs across 14 vendors with version ranges
|   +-- oui.json                 # Full IEEE OUI registry (after update-oui)
+-- tests/
+-- pyproject.toml
+-- README.md
```

---

## Requirements

| Package | Version | Required? | What it does |
|---------|---------|:---------:|-------------|
| `typer` | >= 0.9 | Yes | CLI framework |
| `rich` | >= 13.0 | Yes | Terminal tables and colors |
| `httpx` | >= 0.25 | Yes | Async HTTP client |
| `scapy` | >= 2.5 | No | Full ARP sweep (needs admin) |
| `netifaces` | >= 0.11 | No | Extra gateway detection strategy |
| `paramiko` | >= 3.0 | No | SSH credential testing |

```bash
# Core only (3 deps)
pip install -e .

# Everything
pip install -e ".[full]"
```

---

## Roadmap

- [x] Phase 1 - Core scanner
  - [x] Gateway auto-detection (4-strategy fallback)
  - [x] Host enumeration (ARP + TCP sweep + ping sweep)
  - [x] HTTP banner grabbing + fingerprinting (40 rules)
  - [x] Firmware version extraction
  - [x] Port scanning (10 ports, risk-classified)
  - [x] UPnP/IGD exposure checking
  - [x] Default credential testing (20 vendors)
  - [x] Offline CVE matching (30 CVEs, 14 vendors, version-range-aware)
  - [x] Three-tier OUI vendor lookup (IEEE + fallback + slug system)
  - [x] Risk scoring (0-100, correlated, capped)
  - [x] Hardening recommendations
  - [x] JSON + terminal output + report.json
- [ ] Phase 2 - Extended checks: Wi-Fi audit, DNS rebinding, live CVE feed
- [ ] Phase 3 - Hardening: OpenWrt config push via SSH, playbook generation
- [ ] Phase 4 - Drift monitoring: scheduled re-scan with diff alerts

---

## License

MIT
