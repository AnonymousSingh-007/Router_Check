"""
Gateway and host discovery with multi-strategy fallback.

Strategy order (stops at first success):
  1. OS routing table  – `ip route` / `ipconfig` parse
  2. Netifaces         – cross-platform default-gateway lib
  3. DHCP lease files   – /var/lib/dhcp on Linux
  4. ARP table scan     – fall back to brute-read of local ARP cache
  5. Common-guess       – 192.168.1.1, 192.168.0.1, 10.0.0.1

Each strategy that fails logs the reason so the user knows exactly
why auto-detect fell through to a guess.
"""

from __future__ import annotations

import ipaddress
import logging
import platform
import re
import socket
import subprocess
from dataclasses import dataclass, field
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

COMMON_GATEWAY_GUESSES = ["192.168.1.1", "192.168.0.1", "10.0.0.1", "10.1.1.1"]
ROUTER_HTTP_PORTS = [80, 443, 8080, 8443]
BANNER_TIMEOUT = 4.0


@dataclass
class DiscoveredHost:
    ip: str
    mac: Optional[str] = None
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

            # Second attempt: `route print` is more reliable when multiple adapters exist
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
            # "default via 192.168.1.1 dev eth0 ..."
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
        # AF_INET = 2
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


# Ordered list – each entry is (name, callable, is_guess)
_STRATEGIES: list[tuple[str, callable, bool]] = [
    ("os-route-table", _gateway_from_route_table, False),
    ("netifaces", _gateway_from_netifaces, False),
    ("arp-cache", _gateway_from_arp_cache, False),
    ("common-guess", _gateway_from_common_guesses, True),
]


def detect_gateway() -> DiscoveredHost:
    """
    Walk through every strategy until one returns a gateway IP.
    Returns a DiscoveredHost with `.errors` listing every strategy that failed.
    """
    errors: list[str] = []
    method = "unknown"
    ip: Optional[str] = None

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
        host = DiscoveredHost(
            ip="unknown",
            is_gateway=True,
            discovery_method="none",
            errors=errors + ["All strategies exhausted – provide gateway IP manually"],
        )
        return host

    host = DiscoveredHost(ip=ip, is_gateway=True, discovery_method=method, errors=errors)
    _resolve_hostname(host)
    return host


# ---------------------------------------------------------------------------
# Host enumeration (ARP-based, works even when ICMP is blocked)
# ---------------------------------------------------------------------------

def _subnet_for(ip: str) -> ipaddress.IPv4Network:
    """Assume /24 around the given IP unless we can read the real mask."""
    try:
        net = ipaddress.IPv4Network(f"{ip}/24", strict=False)
        return net
    except ValueError:
        return ipaddress.IPv4Network("192.168.1.0/24")


def enumerate_hosts(gateway_ip: str, *, timeout: float = 5.0) -> list[DiscoveredHost]:
    """
    Discover live hosts on the gateway's /24 subnet.

    Prefers ARP scanning (works on Windows where ICMP is usually blocked).
    Falls back to reading the existing ARP cache if raw sockets aren't available.
    """
    hosts: list[DiscoveredHost] = []
    subnet = _subnet_for(gateway_ip)

    # Strategy 1: scapy ARP scan (needs raw sockets / admin)
    try:
        from scapy.all import ARP, Ether, srp  # type: ignore[import-untyped]
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=str(subnet))
        answered, _ = srp(pkt, timeout=timeout, verbose=False)
        for _, recv in answered:
            ip = recv[ARP].psrc
            mac = recv[ARP].hwsrc
            h = DiscoveredHost(
                ip=ip, mac=mac, is_gateway=(ip == gateway_ip),
                discovery_method="arp-scan",
            )
            _resolve_hostname(h)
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

    # Strategy 2: parse OS ARP cache (no admin needed)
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
                    h = DiscoveredHost(
                        ip=ip, mac=mac, is_gateway=(ip == gateway_ip),
                        discovery_method="arp-cache",
                    )
                    _resolve_hostname(h)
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
                    h = DiscoveredHost(
                        ip=parts[0], mac=parts[2] if parts[2] != "(incomplete)" else None,
                        is_gateway=(parts[0] == gateway_ip),
                        discovery_method="arp-cache",
                    )
                    _resolve_hostname(h)
                    hosts.append(h)
    except (subprocess.SubprocessError, FileNotFoundError, OSError) as exc:
        logger.debug("Failed to read ARP cache: %s", exc)
    return hosts


# ---------------------------------------------------------------------------
# Hostname + HTTP banner helpers
# ---------------------------------------------------------------------------

def _resolve_hostname(host: DiscoveredHost) -> None:
    try:
        hostname, _, _ = socket.gethostbyaddr(host.ip)
        host.hostname = hostname
    except (socket.herror, socket.gaierror, OSError):
        pass


def grab_http_banner(host: DiscoveredHost) -> None:
    """
    Try common HTTP(S) ports and store the Server header + <title>.
    Routers almost always expose an HTTP admin panel whose banner
    leaks vendor/model info.
    """
    for port in ROUTER_HTTP_PORTS:
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{host.ip}:{port}/"
        try:
            with httpx.Client(verify=False, timeout=BANNER_TIMEOUT, follow_redirects=True) as client:
                resp = client.get(url)
            server = resp.headers.get("server")
            title_match = re.search(r"<title[^>]*>(.*?)</title>", resp.text, re.IGNORECASE | re.DOTALL)
            host.http_banner = server
            host.http_title = title_match.group(1).strip() if title_match else None
            host.banner_port = port
            logger.info("HTTP banner from %s:%d – Server: %s, Title: %s",
                        host.ip, port, server, host.http_title)
            return  # first successful port wins
        except Exception:
            continue


# ---------------------------------------------------------------------------
# High-level convenience
# ---------------------------------------------------------------------------

def run_discovery(target: str = "auto") -> list[DiscoveredHost]:
    """
    Full discovery pipeline:
      1. Detect (or accept) the gateway
      2. Enumerate hosts on the subnet
      3. Grab HTTP banners from each host
    Returns all discovered hosts, gateway first.
    """
    if target == "auto":
        gateway = detect_gateway()
    else:
        gateway = DiscoveredHost(ip=target, is_gateway=True, discovery_method="user-provided")

    if gateway.ip == "unknown":
        return [gateway]

    hosts = enumerate_hosts(gateway.ip)
    # Ensure the gateway itself is in the list
    if not any(h.ip == gateway.ip for h in hosts):
        hosts.insert(0, gateway)
    else:
        for h in hosts:
            if h.ip == gateway.ip:
                h.is_gateway = True
                break

    for h in hosts:
        grab_http_banner(h)

    # Sort: gateway first, then by IP
    hosts.sort(key=lambda h: (not h.is_gateway, ipaddress.IPv4Address(h.ip)))
    return hosts
