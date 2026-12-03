"""
Gateway and host discovery with multi-strategy fallback.

Gateway detection (stops at first success):
  1. OS routing table  – ipconfig/route print (Win) or ip route (Linux)
  2. ARP cache heuristic – pick .1 or .254 from arp -a
  3. Common-guess       – TCP connect to 192.168.1.1, 192.168.0.1, etc.
  4. netifaces          – last resort, optional dep

Host enumeration (runs all that work, merges results):
  1. ARP scan           – scapy broadcast, needs admin
  2. ARP cache read     – parse OS cache, no admin
  3. Async TCP sweep    – connect to common ports on /24, no admin
  4. Async ping sweep   – ICMP echo, may be blocked but routers often respond

All network I/O after enumeration is async (hostname resolution + HTTP
banner grab run concurrently via asyncio).
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import platform
import re
import socket

import subprocess
from dataclasses import dataclass, field
from typing import Optional

import httpx

from router_check.discovery.fingerprint import (
    BODY_SNIPPET_BYTES, Fingerprint, HttpEvidence, fingerprint_host,
)
from router_check.discovery.oui import lookup as oui_lookup


def _oui_fields(mac: str | None) -> tuple[str | None, str | None]:
    """Return (vendor_name, vendor_slug) from a MAC, or (None, None)."""
    result = oui_lookup(mac)
    if result is None:
        return None, None
    return result.name, result.slug

logger = logging.getLogger(__name__)

COMMON_GATEWAY_GUESSES = ["192.168.1.1", "192.168.0.1", "10.0.0.1", "10.1.1.1"]
ROUTER_HTTP_PORTS = [80, 443, 8080, 8443]
# Ports likely open on networked devices — used for TCP sweep discovery
TCP_DISCOVERY_PORTS = [80, 443, 22, 23, 53, 8080]
DEFAULT_TIMEOUT = 10.0
# Cap concurrency so we don't exhaust file descriptors on /24 sweep
MAX_CONCURRENT_PROBES = 50


@dataclass
class DiscoveredHost:
    ip: str
    mac: Optional[str] = None
    vendor: Optional[str] = None
    vendor_slug: Optional[str] = None
    hostname: Optional[str] = None
    is_gateway: bool = False
    http_banner: Optional[str] = None
    http_title: Optional[str] = None
    banner_port: Optional[int] = None
    body_snippet: str = ""
    fingerprint_vendor: Optional[str] = None
    fingerprint_model: Optional[str] = None
    firmware_raw: Optional[str] = None
    firmware_version: Optional[tuple[int, ...]] = None
    fingerprint_evidence: list[str] = field(default_factory=list)
    discovery_method: str = "unknown"
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Utility
# ---------------------------------------------------------------------------

def _is_unicast(ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
        return not (addr.is_multicast or addr.is_reserved
                    or addr.is_unspecified or ip.endswith(".255"))
    except ValueError:
        return False


def _subnet_for(ip: str) -> ipaddress.IPv4Network:
    """
    Determine the local subnet.  Tries netifaces first to read the real
    mask; falls back to assuming /24.
    """
    try:
        import netifaces  # type: ignore[import-untyped]
        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface).get(netifaces.AF_INET, [])
            for a in addrs:
                if a.get("addr") == ip or _same_subnet_quick(a.get("addr", ""), ip):
                    mask = a.get("netmask", "255.255.255.0")
                    try:
                        return ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
                    except ValueError:
                        pass
    except ImportError:
        pass
    except Exception as exc:
        logger.debug("netifaces subnet detection failed: %s", exc)

    try:
        return ipaddress.IPv4Network(f"{ip}/24", strict=False)
    except ValueError:
        return ipaddress.IPv4Network("192.168.1.0/24")


def _same_subnet_quick(a: str, b: str) -> bool:
    """True if two IPs share the first 3 octets (rough /24 check)."""
    return a.rsplit(".", 1)[0] == b.rsplit(".", 1)[0]


# ---------------------------------------------------------------------------
# Gateway detection strategies
# ---------------------------------------------------------------------------

def _gateway_from_route_table() -> Optional[str]:
    system = platform.system().lower()
    try:
        if system == "windows":
            # ipconfig is fastest and most common
            out = subprocess.check_output(
                ["ipconfig"], text=True, timeout=10, stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines():
                if "Default Gateway" in line:
                    match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                    if match:
                        return match.group(1)

            # route print handles multiple adapters better
            out = subprocess.check_output(
                ["route", "print", "0.0.0.0"], text=True, timeout=10,
                stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[0] == "0.0.0.0":
                    candidate = parts[2]
                    try:
                        ipaddress.IPv4Address(candidate)
                        return candidate
                    except ValueError:
                        continue
        else:
            out = subprocess.check_output(
                ["ip", "route", "show", "default"], text=True, timeout=10,
                stderr=subprocess.DEVNULL,
            )
            match = re.search(r"default via (\S+)", out)
            if match:
                return match.group(1)
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        logger.debug("route-table strategy failed: %s", exc)
    return None


def _gateway_from_arp_cache() -> Optional[str]:
    system = platform.system().lower()
    try:
        cmd = ["arp", "-a"] if system == "windows" else ["arp", "-n"]
        out = subprocess.check_output(
            cmd, text=True, timeout=10, stderr=subprocess.DEVNULL,
        )
        ips: list[str] = re.findall(r"(\d{1,3}(?:\.\d{1,3}){3})", out)
        for ip in ips:
            if ip.endswith(".1") or ip.endswith(".254"):
                return ip
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        logger.debug("ARP-cache gateway strategy failed: %s", exc)
    return None


def _gateway_from_common_guesses() -> Optional[str]:
    for ip in COMMON_GATEWAY_GUESSES:
        for port in (80, 443):
            try:
                with socket.create_connection((ip, port), timeout=2):
                    return ip
            except OSError:
                continue
    return None


def _gateway_from_netifaces() -> Optional[str]:
    try:
        import netifaces  # type: ignore[import-untyped]
        gateways = netifaces.gateways()
        default = gateways.get("default", {})
        if 2 in default:
            return default[2][0]
    except ImportError:
        logger.debug("netifaces not installed - skipping strategy")
    except Exception as exc:
        logger.debug("netifaces strategy failed: %s", exc)
    return None


_GATEWAY_STRATEGIES: list[tuple[str, callable, bool]] = [
    ("os-route-table", _gateway_from_route_table, False),
    ("arp-cache", _gateway_from_arp_cache, False),
    ("common-guess", _gateway_from_common_guesses, True),
    ("netifaces", _gateway_from_netifaces, False),
]


def detect_gateway() -> DiscoveredHost:
    """Walk strategies until one finds a gateway. Failed steps recorded in .errors."""
    errors: list[str] = []
    ip: Optional[str] = None
    method = "unknown"

    for name, fn, is_guess in _GATEWAY_STRATEGIES:
        result = fn()
        if result:
            ip = result
            method = f"{'guess:' if is_guess else ''}{name}"
            logger.info("Gateway found via %s: %s", name, ip)
            break
        msg = f"{name}: no result"
        errors.append(msg)
        logger.info("Strategy '%s' did not find a gateway", name)

    if ip is None:
        return DiscoveredHost(
            ip="unknown", is_gateway=True, discovery_method="none",
            errors=errors + ["All strategies exhausted - provide gateway IP manually"],
        )

    return DiscoveredHost(
        ip=ip, is_gateway=True, discovery_method=method, errors=errors,
    )


# ---------------------------------------------------------------------------
# Host enumeration — multiple strategies, all results merged
# ---------------------------------------------------------------------------

def _hosts_via_scapy_arp(subnet: ipaddress.IPv4Network, gateway_ip: str,
                         timeout: float) -> list[DiscoveredHost]:
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import-untyped]
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(subnet))
        answered, _ = srp(pkt, timeout=timeout, verbose=False)
        hosts: list[DiscoveredHost] = []
        for _, recv in answered:
            ip = recv[ARP].psrc
            mac = recv[ARP].hwsrc
            if not _is_unicast(ip):
                continue
            vname, vslug = _oui_fields(mac)
            hosts.append(DiscoveredHost(
                ip=ip, mac=mac, vendor=vname, vendor_slug=vslug,
                is_gateway=(ip == gateway_ip), discovery_method="arp-scan",
            ))
        logger.info("scapy ARP scan: %d host(s)", len(hosts))
        return hosts
    except ImportError:
        logger.debug("scapy not installed - skipping ARP scan")
    except PermissionError:
        logger.debug("No raw-socket permission for ARP scan")
    except Exception as exc:
        logger.debug("scapy ARP scan failed: %s", exc)
    return []


def _hosts_via_arp_cache(gateway_ip: str) -> list[DiscoveredHost]:
    system = platform.system().lower()
    hosts: list[DiscoveredHost] = []
    try:
        cmd = ["arp", "-a"] if system == "windows" else ["arp", "-n"]
        out = subprocess.check_output(
            cmd, text=True, timeout=10, stderr=subprocess.DEVNULL,
        )
        if system == "windows":
            for line in out.splitlines():
                match = re.match(
                    r"\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([\da-fA-F-]{17})", line,
                )
                if match:
                    ip, mac = match.group(1), match.group(2).replace("-", ":")
                    if not _is_unicast(ip):
                        continue
                    vname, vslug = _oui_fields(mac)
                    hosts.append(DiscoveredHost(
                        ip=ip, mac=mac, vendor=vname, vendor_slug=vslug,
                        is_gateway=(ip == gateway_ip), discovery_method="arp-cache",
                    ))
        else:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 3:
                    try:
                        ipaddress.IPv4Address(parts[0])
                    except ValueError:
                        continue
                    if not _is_unicast(parts[0]):
                        continue
                    mac = parts[2] if parts[2] != "(incomplete)" else None
                    vname, vslug = _oui_fields(mac)
                    hosts.append(DiscoveredHost(
                        ip=parts[0], mac=mac, vendor=vname, vendor_slug=vslug,
                        is_gateway=(parts[0] == gateway_ip),
                        discovery_method="arp-cache",
                    ))
        logger.info("ARP cache: %d host(s)", len(hosts))
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        logger.debug("ARP cache read failed: %s", exc)
    return hosts


async def _tcp_connect_probe(
    sem: asyncio.Semaphore, ip: str, ports: list[int], timeout: float,
) -> Optional[str]:
    """Try to TCP-connect to any port on ip. Return ip on success."""
    async with sem:
        for port in ports:
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=timeout,
                )
                writer.close()
                await writer.wait_closed()
                return ip
            except (OSError, asyncio.TimeoutError):
                continue
    return None


async def _hosts_via_tcp_sweep(
    subnet: ipaddress.IPv4Network, gateway_ip: str, timeout: float,
) -> list[DiscoveredHost]:
    """
    Async TCP connect sweep — no admin needed, no special deps.
    Tries a few common ports on every /24 address. Slower than ARP
    but works everywhere.
    """
    sem = asyncio.Semaphore(MAX_CONCURRENT_PROBES)
    per_host_timeout = min(timeout / 4, 1.5)
    tasks = []
    for addr in subnet.hosts():
        ip = str(addr)
        tasks.append(_tcp_connect_probe(sem, ip, TCP_DISCOVERY_PORTS, per_host_timeout))

    results = await asyncio.gather(*tasks, return_exceptions=True)
    hosts: list[DiscoveredHost] = []
    for r in results:
        if isinstance(r, str):
            hosts.append(DiscoveredHost(
                ip=r, is_gateway=(r == gateway_ip),
                discovery_method="tcp-sweep",
            ))
    logger.info("TCP sweep: %d host(s)", len(hosts))
    return hosts


async def _ping_one(sem: asyncio.Semaphore, ip: str, timeout: float) -> Optional[str]:
    """Single async ICMP ping via OS ping command."""
    async with sem:
        system = platform.system().lower()
        if system == "windows":
            cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(int(timeout)), ip]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=timeout + 2)
            if proc.returncode == 0:
                return ip
        except (asyncio.TimeoutError, OSError):
            pass
    return None


async def _hosts_via_ping_sweep(
    subnet: ipaddress.IPv4Network, gateway_ip: str, timeout: float,
) -> list[DiscoveredHost]:
    """
    ICMP ping sweep. Many Windows hosts drop pings, but routers and
    network gear typically respond.  Runs as a last-resort fallback.
    """
    sem = asyncio.Semaphore(MAX_CONCURRENT_PROBES)
    per_host_timeout = min(timeout / 4, 1.5)
    tasks = [_ping_one(sem, str(addr), per_host_timeout) for addr in subnet.hosts()]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    hosts: list[DiscoveredHost] = []
    for r in results:
        if isinstance(r, str):
            hosts.append(DiscoveredHost(
                ip=r, is_gateway=(r == gateway_ip),
                discovery_method="ping-sweep",
            ))
    logger.info("Ping sweep: %d host(s)", len(hosts))
    return hosts


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def _deduplicate(hosts: list[DiscoveredHost]) -> list[DiscoveredHost]:
    """Merge duplicates by IP — richer record wins each field."""
    seen: dict[str, DiscoveredHost] = {}
    for h in hosts:
        if h.ip in seen:
            existing = seen[h.ip]
            existing.mac = existing.mac or h.mac
            existing.vendor = existing.vendor or h.vendor
            existing.vendor_slug = existing.vendor_slug or h.vendor_slug
            existing.hostname = existing.hostname or h.hostname
            existing.is_gateway = existing.is_gateway or h.is_gateway
            existing.http_banner = existing.http_banner or h.http_banner
            existing.http_title = existing.http_title or h.http_title
            existing.banner_port = existing.banner_port or h.banner_port
            existing.body_snippet = existing.body_snippet or h.body_snippet
            existing.fingerprint_vendor = existing.fingerprint_vendor or h.fingerprint_vendor
            existing.fingerprint_model = existing.fingerprint_model or h.fingerprint_model
            existing.firmware_raw = existing.firmware_raw or h.firmware_raw
            existing.firmware_version = existing.firmware_version or h.firmware_version
            if h.fingerprint_evidence:
                existing.fingerprint_evidence.extend(h.fingerprint_evidence)
            # prefer the more specific method
            if existing.discovery_method in ("tcp-sweep", "ping-sweep") \
                    and h.discovery_method in ("arp-scan", "arp-cache"):
                existing.discovery_method = h.discovery_method
        else:
            seen[h.ip] = h
    return list(seen.values())


# ---------------------------------------------------------------------------
# Async hostname + banner helpers
# ---------------------------------------------------------------------------

async def _resolve_hostname_async(
    host: DiscoveredHost, timeout: float,
) -> None:
    loop = asyncio.get_running_loop()
    try:
        hostname, _, _ = await asyncio.wait_for(
            loop.run_in_executor(None, socket.gethostbyaddr, host.ip),
            timeout=timeout,
        )
        host.hostname = hostname
    except (socket.herror, socket.gaierror, OSError, asyncio.TimeoutError):
        pass


async def _grab_banner_and_fingerprint(
    client: httpx.AsyncClient, host: DiscoveredHost,
) -> None:
    """
    For each host: try HTTP(S) ports, capture Server header + first
    ~600 bytes of body, extract title, then run fingerprinting.
    """
    for port in ROUTER_HTTP_PORTS:
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{host.ip}:{port}/"
        try:
            resp = await client.get(url)
            server = resp.headers.get("server")
            body = resp.text[:BODY_SNIPPET_BYTES]
            title_match = re.search(
                r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL,
            )
            title = title_match.group(1).strip() if title_match else None

            host.http_banner = server
            host.http_title = title
            host.banner_port = port
            host.body_snippet = body
            logger.info(
                "HTTP banner from %s:%d - Server: %s, Title: %s",
                host.ip, port, server, title,
            )

            # Build evidence and fingerprint
            evidence = HttpEvidence(
                server_header=server,
                title=title,
                body_snippet=body,
                status_code=resp.status_code,
                headers=dict(resp.headers),
                port=port,
            )
            fp = await fingerprint_host(client, host.ip, evidence)
            host.fingerprint_vendor = fp.vendor
            host.fingerprint_model = fp.model
            host.firmware_raw = fp.firmware_raw
            host.firmware_version = fp.firmware_version
            host.fingerprint_evidence = fp.matched_by
            return
        except Exception:
            continue


async def _grab_all_banners(
    hosts: list[DiscoveredHost], timeout: float,
) -> None:
    async with httpx.AsyncClient(
        verify=False, timeout=timeout, follow_redirects=True,
    ) as client:
        await asyncio.gather(
            *(_grab_banner_and_fingerprint(client, h) for h in hosts),
            return_exceptions=True,
        )


# ---------------------------------------------------------------------------
# High-level pipeline
# ---------------------------------------------------------------------------

async def _run_discovery_async(
    target: str, timeout: float,
) -> list[DiscoveredHost]:
    if target == "auto":
        gateway = detect_gateway()
    else:
        gateway = DiscoveredHost(
            ip=target, is_gateway=True, discovery_method="user-provided",
        )

    if gateway.ip == "unknown":
        return [gateway]

    subnet = _subnet_for(gateway.ip)
    logger.info("Scanning subnet %s (gateway %s)", subnet, gateway.ip)

    # --- Phase 1: sync enumeration (ARP) ---
    all_hosts: list[DiscoveredHost] = []
    all_hosts.extend(_hosts_via_scapy_arp(subnet, gateway.ip, timeout))
    all_hosts.extend(_hosts_via_arp_cache(gateway.ip))

    # --- Phase 2: async enumeration (TCP + ping) if ARP found few ---
    unique_ips = {h.ip for h in all_hosts}
    if len(unique_ips) < 3:
        logger.info(
            "ARP found only %d host(s) - running TCP sweep as fallback",
            len(unique_ips),
        )
        tcp_hosts = await _hosts_via_tcp_sweep(subnet, gateway.ip, timeout)
        all_hosts.extend(tcp_hosts)

    unique_ips = {h.ip for h in all_hosts}
    if len(unique_ips) < 3:
        logger.info(
            "Still only %d host(s) - running ping sweep as last resort",
            len(unique_ips),
        )
        ping_hosts = await _hosts_via_ping_sweep(subnet, gateway.ip, timeout)
        all_hosts.extend(ping_hosts)

    # Always ensure the gateway is present
    if not any(h.ip == gateway.ip for h in all_hosts):
        all_hosts.insert(0, gateway)

    all_hosts = _deduplicate(all_hosts)

    # Mark the gateway
    for h in all_hosts:
        if h.ip == gateway.ip:
            h.is_gateway = True

    # --- Phase 3: async enrichment (hostname + banner concurrently) ---
    dns_timeout = min(timeout, 2.0)
    resolve_tasks = [_resolve_hostname_async(h, dns_timeout) for h in all_hosts]
    await asyncio.gather(
        asyncio.gather(*resolve_tasks, return_exceptions=True),
        _grab_all_banners(all_hosts, timeout=timeout),
    )

    all_hosts.sort(key=lambda h: (not h.is_gateway, ipaddress.IPv4Address(h.ip)))
    return all_hosts


def run_discovery(
    target: str = "auto", *, timeout: float = DEFAULT_TIMEOUT,
) -> list[DiscoveredHost]:
    """
    Full discovery pipeline (sync entry point):
      1. Detect gateway (route table -> ARP cache -> TCP guess -> netifaces)
      2. Enumerate hosts (ARP scan -> ARP cache -> TCP sweep -> ping sweep)
      3. Deduplicate by IP, merge fields
      4. Async enrichment: hostname resolution + HTTP banner grab
      5. OUI vendor lookup on every MAC
    """
    return asyncio.run(_run_discovery_async(target, timeout))
