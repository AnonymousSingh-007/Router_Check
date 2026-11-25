"""
Async TCP port scanner with service banner grab and risk classification.

No nmap dependency — uses raw asyncio TCP connects.  For each open port
the scanner reads the first bytes of the service banner (the data the
server sends unprompted, or in response to a protocol-specific probe).

Port list and risk ratings:
  21  FTP        HIGH
  22  SSH        MEDIUM
  23  Telnet     CRITICAL
  80  HTTP       HIGH (unencrypted admin)
  443 HTTPS      LOW
  7547 TR-069    CRITICAL (ISP remote management)
  8080 HTTP-Alt  HIGH (if gateway)
  8443 HTTPS-Alt MEDIUM (if gateway)
  9000 Mgmt     HIGH
  10000 Webmin   HIGH
"""

from __future__ import annotations

import asyncio
import logging
import ssl
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

logger = logging.getLogger(__name__)

MAX_BANNER_BYTES = 512
MAX_CONCURRENT = 30


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

class Risk(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


@dataclass
class PortResult:
    port: int
    service: str
    open: bool = False
    banner: Optional[str] = None
    risk: Risk = Risk.INFO
    note: str = ""


@dataclass
class PortScanResult:
    ip: str
    is_gateway: bool
    ports: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.open]

    @property
    def critical(self) -> list[PortResult]:
        return [p for p in self.ports if p.open and p.risk == Risk.CRITICAL]

    @property
    def high(self) -> list[PortResult]:
        return [p for p in self.ports if p.open and p.risk == Risk.HIGH]


# ---------------------------------------------------------------------------
# Port definitions
# ---------------------------------------------------------------------------

SCAN_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    443: "HTTPS",
    7547: "TR-069",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    9000: "Mgmt",
    10000: "Webmin",
}

# Base risk when the port is open (before gateway context)
_BASE_RISK: dict[int, Risk] = {
    21: Risk.HIGH,
    22: Risk.MEDIUM,
    23: Risk.CRITICAL,
    80: Risk.HIGH,
    443: Risk.LOW,
    7547: Risk.CRITICAL,
    8080: Risk.MEDIUM,
    8443: Risk.LOW,
    9000: Risk.HIGH,
    10000: Risk.HIGH,
}

_NOTES: dict[int, str] = {
    23: "Telnet transmits credentials in plaintext - always disable",
    7547: "ISP remote management (TR-069/CWMP) - often exploitable, should be firewalled",
    21: "FTP transmits credentials in plaintext - replace with SFTP/SCP",
    80: "Unencrypted HTTP admin interface exposed",
    9000: "Management port open - verify this is intentional",
    10000: "Webmin management interface exposed",
}

# Protocol-specific probes: bytes to send after connect to coax a banner
_PROBES: dict[int, bytes] = {
    80: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    443: b"",  # TLS handled separately
    7547: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    8080: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    8443: b"",
    9000: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
    10000: b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n",
}


# ---------------------------------------------------------------------------
# Risk classification
# ---------------------------------------------------------------------------

def _classify_risk(port: int, is_gateway: bool) -> Risk:
    base = _BASE_RISK.get(port, Risk.INFO)
    # Upgrade alt-HTTP ports to HIGH if this is the gateway
    if is_gateway and port in (8080, 8443) and base.value < Risk.HIGH.value:
        return Risk.HIGH
    return base


def _note_for(port: int, is_gateway: bool) -> str:
    note = _NOTES.get(port, "")
    if is_gateway and port in (8080, 8443):
        note = (note + " " if note else "") + "Admin interface on gateway exposed to LAN"
    return note


# ---------------------------------------------------------------------------
# Banner grabbing
# ---------------------------------------------------------------------------

async def _grab_banner(
    ip: str, port: int, timeout: float,
) -> Optional[str]:
    """
    Connect to ip:port, optionally send a probe, read the first bytes
    of the response.  Returns the decoded banner or None.
    """
    try:
        if port in (443, 8443):
            banner = await _grab_tls_banner(ip, port, timeout)
            return banner

        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout,
        )
        try:
            probe = _PROBES.get(port)
            if probe:
                writer.write(probe.replace(b"target", ip.encode()))
                await writer.drain()

            # Some services send a banner immediately (FTP, SSH, Telnet)
            # Others need us to send first (HTTP).  Try reading with timeout.
            data = await asyncio.wait_for(
                reader.read(MAX_BANNER_BYTES), timeout=timeout,
            )
            return _clean_banner(data)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
    except (asyncio.TimeoutError, OSError):
        return None


async def _grab_tls_banner(
    ip: str, port: int, timeout: float,
) -> Optional[str]:
    """TLS connect, send HTTP HEAD, read response."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ctx), timeout=timeout,
        )
        try:
            writer.write(f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
            await writer.drain()
            data = await asyncio.wait_for(
                reader.read(MAX_BANNER_BYTES), timeout=timeout,
            )
            return _clean_banner(data)
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
    except (asyncio.TimeoutError, OSError, ssl.SSLError):
        return None


def _clean_banner(data: bytes) -> Optional[str]:
    if not data:
        return None
    try:
        text = data.decode("utf-8", errors="replace").strip()
    except Exception:
        text = data.hex()[:128]
    # Collapse whitespace runs and cap length
    text = " ".join(text.split())
    return text[:256] if text else None


# ---------------------------------------------------------------------------
# Single-port probe
# ---------------------------------------------------------------------------

async def _probe_port(
    sem: asyncio.Semaphore,
    ip: str,
    port: int,
    is_gateway: bool,
    timeout: float,
) -> PortResult:
    service = SCAN_PORTS.get(port, f"port-{port}")
    result = PortResult(
        port=port,
        service=service,
        risk=_classify_risk(port, is_gateway),
        note=_note_for(port, is_gateway),
    )
    async with sem:
        try:
            if port in (443, 8443):
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port, ssl=ctx), timeout=timeout,
                )
            else:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(ip, port), timeout=timeout,
                )
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass
            result.open = True
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            return result

    # Port is open — grab banner in a separate step so the semaphore
    # isn't held during the slower banner read
    if result.open:
        result.banner = await _grab_banner(ip, port, timeout)
        logger.info(
            "OPEN %s:%d (%s) [%s] banner=%s",
            ip, port, service, result.risk.value,
            (result.banner or "-")[:80],
        )

    return result


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def scan_ports_async(
    ip: str,
    *,
    is_gateway: bool = False,
    timeout: float = 5.0,
    ports: Optional[list[int]] = None,
) -> PortScanResult:
    """
    Scan the target IP on all configured ports concurrently.

    Args:
        ip: Target IP address.
        is_gateway: If True, alt-HTTP ports get upgraded risk.
        timeout: Per-port connect + banner timeout in seconds.
        ports: Override port list (default: SCAN_PORTS keys).

    Returns:
        PortScanResult with findings for every port.
    """
    scan_list = ports or list(SCAN_PORTS.keys())
    sem = asyncio.Semaphore(MAX_CONCURRENT)
    tasks = [
        _probe_port(sem, ip, port, is_gateway, timeout)
        for port in scan_list
    ]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    port_results: list[PortResult] = []
    for r in results:
        if isinstance(r, PortResult):
            port_results.append(r)
        elif isinstance(r, Exception):
            logger.debug("Port probe exception: %s", r)

    return PortScanResult(ip=ip, is_gateway=is_gateway, ports=port_results)


def scan_ports(
    ip: str,
    *,
    is_gateway: bool = False,
    timeout: float = 5.0,
    ports: Optional[list[int]] = None,
) -> PortScanResult:
    """Sync wrapper around scan_ports_async."""
    return asyncio.run(scan_ports_async(
        ip, is_gateway=is_gateway, timeout=timeout, ports=ports,
    ))
