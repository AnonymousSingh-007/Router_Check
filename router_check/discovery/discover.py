"""
Gateway and host discovery with multi-strategy fallback.

Strategy order (stops at first success):
  1. OS routing table  – `ip route` / `ipconfig` parse
  2. Netifaces         – cross-platform default-gateway lib
  3. ARP cache scan    – fall back to brute-read of local ARP cache
  4. Common-guess      – 192.168.1.1, 192.168.0.1, 10.0.0.1

Each strategy that fails logs the reason so the user knows exactly
why auto-detect fell through to a guess.

The network sweep (banner grab + host enum) is fully async via asyncio
and httpx.AsyncClient so dozens of hosts are probed concurrently.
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

from router_check.discovery.oui import lookup as oui_lookup

logger = logging.getLogger(__name__)

COMMON_GATEWAY_GUESSES = ["192.168.1.1", "192.168.0.1", "10.0.0.1", "10.1.1.1"]
ROUTER_HTTP_PORTS = [80, 443, 8080, 8443]
DEFAULT_TIMEOUT = 10.0


@dataclass
class DiscoveredHost:
    ip: str
    mac: Optional[str] = None
    vendor: Optional[str] = None
    hostname: Optional[str] = None
    is_gateway: bool = False
    http_banner: Optional[str] = None
    http_title: Optional[str] = None
    banner_port: Optional[int] = None
    discovery_method: str = "unknown"
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Gateway detection strategies
# ---------------------------------------------------------------------------

def _gateway_from_route_table() -> Optional[str]:
    """Parse OS routing table for the default gateway."""
    system = platform.system().lower()
    try:
        if system == "windows":
            out = subprocess.check_output(
                ["ipconfig"], text=True, timeout=10, stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines():
                if "Default Gateway" in line:
                    match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", line)
                    if match:
                        return match.group(1)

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


def _gateway_from_netifaces() -> Optional[str]:
    """Use netifaces to find the default gateway (optional dep)."""
    try:
        import netifaces  # type: ignore[import-untyped]
        gateways = netifaces.gateways()
        default = gateways.get("default", {})
        if 2 in default:
            return default[2][0]
    except ImportError:
        logger.debug("netifaces not installed – skipping strategy")
    except Exception as exc:
        logger.debug("netifaces strategy failed: %s", exc)
    return None


def _gateway_from_arp_cache() -> Optional[str]:
    """Scan the local ARP cache for a plausible gateway."""
    system = platform.system().lower()
    try:
        if system == "windows":
            out = subprocess.check_output(
                ["arp", "-a"], text=True, timeout=10, stderr=subprocess.DEVNULL,
            )
        else:
            out = subprocess.check_output(
                ["arp", "-n"], text=True, timeout=10, stderr=subprocess.DEVNULL,
            )
        ips: list[str] = re.findall(r"(\d{1,3}(?:\.\d{1,3}){3})", out)
        for ip in ips:
            if ip.endswith(".1") or ip.endswith(".254"):
                return ip
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        logger.debug("ARP-cache strategy failed: %s", exc)
    return None


def _gateway_from_common_guesses() -> Optional[str]:
    """Try connecting to common gateway IPs on port 80 or 443."""
    for ip in COMMON_GATEWAY_GUESSES:
        for port in (80, 443):
            try:
                with socket.create_connection((ip, port), timeout=2):
                    return ip
            except OSError:
                continue
    return None


_STRATEGIES: list[tuple[str, callable, bool]] = [
    ("os-route-table", _gateway_from_route_table, False),
    ("netifaces", _gateway_from_netifaces, False),
    ("arp-cache", _gateway_from_arp_cache, False),
    ("common-guess", _gateway_from_common_guesses, True),
]


def detect_gateway() -> DiscoveredHost:
    """Walk strategies until one finds a gateway. Failed steps are recorded in .errors."""
    errors: list[str] = []
    ip: Optional[str] = None
    method = "unknown"

    for name, fn, is_guess in _STRATEGIES:
        result = fn()
        if result:
            ip = result
            method = f"{'guess:' if is_guess else ''}{name}"
            logger.info("Gateway found via %s: %s", name, ip)
            break
        errors.append(f"{name}: no result")
        logger.info("Strategy '%s' did not find a gateway", name)

    if ip is None:
        return DiscoveredHost(
            ip="unknown", is_gateway=True, discovery_method="none",
            errors=errors + ["All strategies exhausted – provide gateway IP manually"],
        )

    host = DiscoveredHost(ip=ip, is_gateway=True, discovery_method=method, errors=errors)
    _resolve_hostname(host)
    return host


# ---------------------------------------------------------------------------
# Host enumeration (ARP-based, works even when ICMP is blocked)
# ---------------------------------------------------------------------------

def _subnet_for(ip: str) -> ipaddress.IPv4Network:
    try:
        return ipaddress.IPv4Network(f"{ip}/24", strict=False)
    except ValueError:
        return ipaddress.IPv4Network("192.168.1.0/24")


def enumerate_hosts(gateway_ip: str, *, timeout: float = 5.0) -> list[DiscoveredHost]:
    """
    Discover live hosts on the gateway's /24 subnet.
    Prefers ARP scan (works when Windows drops ICMP), falls back to ARP cache.
    """
    subnet = _subnet_for(gateway_ip)

    # Strategy 1: scapy ARP scan (needs raw sockets / admin)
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
            h = DiscoveredHost(
                ip=ip, mac=mac, vendor=oui_lookup(mac),
                is_gateway=(ip == gateway_ip), discovery_method="arp-scan",
            )
            hosts.append(h)
        if hosts:
            logger.info("ARP scan found %d host(s)", len(hosts))
            return hosts
    except ImportError:
        logger.debug("scapy not available – falling back to ARP cache read")
    except PermissionError:
        logger.debug("No raw-socket permission – falling back to ARP cache read")
    except Exception as exc:
        logger.debug("ARP scan failed: %s", exc)

    # Strategy 2: parse OS ARP cache
    hosts = _hosts_from_arp_cache(gateway_ip)
    if hosts:
        logger.info("ARP cache yielded %d host(s)", len(hosts))
    else:
        logger.warning("No hosts discovered – ARP cache empty or unreadable")
    return hosts


def _hosts_from_arp_cache(gateway_ip: str) -> list[DiscoveredHost]:
    system = platform.system().lower()
    hosts: list[DiscoveredHost] = []
    try:
        if system == "windows":
            out = subprocess.check_output(
                ["arp", "-a"], text=True, timeout=10, stderr=subprocess.DEVNULL,
            )
            for line in out.splitlines():
                match = re.match(
                    r"\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([\da-fA-F-]{17})", line,
                )
                if match:
                    ip, mac = match.group(1), match.group(2).replace("-", ":")
                    if not _is_unicast(ip):
                        continue
                    h = DiscoveredHost(
                        ip=ip, mac=mac, vendor=oui_lookup(mac),
                        is_gateway=(ip == gateway_ip), discovery_method="arp-cache",
                    )
                    hosts.append(h)
        else:
            out = subprocess.check_output(
                ["arp", "-n"], text=True, timeout=10, stderr=subprocess.DEVNULL,
            )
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
                    h = DiscoveredHost(
                        ip=parts[0], mac=mac, vendor=oui_lookup(mac),
                        is_gateway=(parts[0] == gateway_ip), discovery_method="arp-cache",
                    )
                    hosts.append(h)
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        logger.debug("Failed to read ARP cache: %s", exc)
    return hosts


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _resolve_hostname(host: DiscoveredHost) -> None:
    try:
        hostname, _, _ = socket.gethostbyaddr(host.ip)
        host.hostname = hostname
    except (socket.herror, socket.gaierror, OSError):
        pass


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


def _is_unicast(ip: str) -> bool:
    """Filter out broadcast, multicast, and 0.0.0.0 addresses."""
    try:
        addr = ipaddress.IPv4Address(ip)
        return not (addr.is_multicast or addr.is_reserved
                    or addr.is_unspecified or ip.endswith(".255"))
    except ValueError:
        return False


def _deduplicate(hosts: list[DiscoveredHost]) -> list[DiscoveredHost]:
    """
    Merge duplicates by IP. If the same IP appears from multiple sources
    (e.g. ARP scan + ARP cache), keep the richer record.
    """
    seen: dict[str, DiscoveredHost] = {}
    for h in hosts:
        if h.ip in seen:
            existing = seen[h.ip]
            existing.mac = existing.mac or h.mac
            existing.vendor = existing.vendor or h.vendor
            existing.hostname = existing.hostname or h.hostname
            existing.is_gateway = existing.is_gateway or h.is_gateway
            existing.http_banner = existing.http_banner or h.http_banner
            existing.http_title = existing.http_title or h.http_title
            existing.banner_port = existing.banner_port or h.banner_port
        else:
            seen[h.ip] = h
    return list(seen.values())


# ---------------------------------------------------------------------------
# Async banner grab
# ---------------------------------------------------------------------------

async def _grab_banner_for_host(
    client: httpx.AsyncClient, host: DiscoveredHost,
) -> None:
    """Probe common HTTP(S) ports on a single host. First hit wins."""
    for port in ROUTER_HTTP_PORTS:
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{host.ip}:{port}/"
        try:
            resp = await client.get(url)
            server = resp.headers.get("server")
            title_match = re.search(
                r"<title[^>]*>(.*?)</title>", resp.text, re.IGNORECASE | re.DOTALL,
            )
            host.http_banner = server
            host.http_title = title_match.group(1).strip() if title_match else None
            host.banner_port = port
            logger.info(
                "HTTP banner from %s:%d – Server: %s, Title: %s",
                host.ip, port, server, host.http_title,
            )
            return
        except Exception:
            continue


async def _grab_all_banners(
    hosts: list[DiscoveredHost], timeout: float,
) -> None:
    """Concurrently grab HTTP banners for all hosts."""
    async with httpx.AsyncClient(
        verify=False, timeout=timeout, follow_redirects=True,
    ) as client:
        await asyncio.gather(
            *(_grab_banner_for_host(client, h) for h in hosts),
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

    hosts = enumerate_hosts(gateway.ip, timeout=timeout)

    if not any(h.ip == gateway.ip for h in hosts):
        hosts.insert(0, gateway)
    else:
        for h in hosts:
            if h.ip == gateway.ip:
                h.is_gateway = True
                break

    hosts = _deduplicate(hosts)

    # Resolve hostnames + grab banners concurrently
    resolve_tasks = [_resolve_hostname_async(h, timeout=min(timeout, 2.0)) for h in hosts]
    await asyncio.gather(
        asyncio.gather(*resolve_tasks, return_exceptions=True),
        _grab_all_banners(hosts, timeout=timeout),
    )

    hosts.sort(key=lambda h: (not h.is_gateway, ipaddress.IPv4Address(h.ip)))
    return hosts


def run_discovery(
    target: str = "auto", *, timeout: float = DEFAULT_TIMEOUT,
) -> list[DiscoveredHost]:
    """
    Full discovery pipeline (sync wrapper around async internals):
      1. Detect (or accept) the gateway
      2. Enumerate hosts on the subnet
      3. De-duplicate by IP (merge fields from richer record)
      4. Concurrently grab HTTP banners via asyncio
      5. OUI vendor lookup on every MAC
    """
    return asyncio.run(_run_discovery_async(target, timeout))
