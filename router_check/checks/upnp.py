"""
UPnP/IGD exposure check.

1. SSDP M-SEARCH multicast to discover UPnP devices
2. Fetch and parse IGD description XML
3. Query GetExternalIPAddress — proves UPnP IGD is active
4. Enumerate port mappings via GetGenericPortMappingEntry
5. Risk classification:
     CRITICAL  UPnP responding on a WAN-reachable IP
     HIGH      Active port mappings exist
     MEDIUM    UPnP enabled but no mappings
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

SSDP_ADDR = "239.255.255.250"
SSDP_PORT = 1900
SSDP_MX = 3

MSEARCH = (
    "M-SEARCH * HTTP/1.1\r\n"
    "HOST: 239.255.255.250:1900\r\n"
    "MAN: \"ssdp:discover\"\r\n"
    "MX: {mx}\r\n"
    "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n"
    "\r\n"
)

# IGD service types we care about, in preference order
_IGD_SERVICE_TYPES = [
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
]

_NS = {
    "d": "urn:schemas-upnp-org:device-1-0",
    "s": "urn:schemas-upnp-org:service-1-0",
}


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

@dataclass
class PortMapping:
    remote_host: str
    external_port: int
    protocol: str
    internal_port: int
    internal_client: str
    enabled: bool
    description: str
    lease_duration: int = 0


@dataclass
class UPnPResult:
    ip: str
    upnp_enabled: bool = False
    igd_found: bool = False
    external_ip: Optional[str] = None
    control_url: Optional[str] = None
    service_type: Optional[str] = None
    port_mappings: list[PortMapping] = field(default_factory=list)
    wan_exposed: bool = False
    risk: str = "INFO"
    note: str = ""
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# SSDP discovery
# ---------------------------------------------------------------------------

async def _ssdp_discover(timeout: float) -> list[tuple[str, str]]:
    """
    Send SSDP M-SEARCH and collect (source_ip, location_url) pairs.
    Uses raw UDP socket — works without admin on all platforms.
    """
    loop = asyncio.get_running_loop()
    results: list[tuple[str, str]] = []

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.settimeout(0)
    # Allow multicast on all interfaces
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)

    msg = MSEARCH.format(mx=SSDP_MX).encode()
    try:
        sock.sendto(msg, (SSDP_ADDR, SSDP_PORT))
    except OSError as exc:
        logger.debug("SSDP sendto failed: %s", exc)
        sock.close()
        return results

    deadline = loop.time() + min(timeout, SSDP_MX + 2)
    while loop.time() < deadline:
        try:
            data, addr = await asyncio.wait_for(
                loop.run_in_executor(None, lambda: sock.recvfrom(4096)),
                timeout=max(deadline - loop.time(), 0.1),
            )
            text = data.decode("utf-8", errors="replace")
            loc_match = re.search(r"LOCATION:\s*(\S+)", text, re.IGNORECASE)
            if loc_match:
                location = loc_match.group(1)
                source_ip = addr[0]
                results.append((source_ip, location))
                logger.info("SSDP response from %s: %s", source_ip, location)
        except (asyncio.TimeoutError, OSError):
            break

    sock.close()
    return results


# ---------------------------------------------------------------------------
# IGD XML parsing
# ---------------------------------------------------------------------------

async def _fetch_igd_description(
    client: httpx.AsyncClient, location: str,
) -> Optional[ET.Element]:
    try:
        resp = await client.get(location)
        return ET.fromstring(resp.text)
    except Exception as exc:
        logger.debug("Failed to fetch IGD XML from %s: %s", location, exc)
        return None


def _find_control_url(root: ET.Element, base_url: str) -> Optional[tuple[str, str]]:
    """
    Walk the IGD XML to find the WANIPConnection or WANPPPConnection
    control URL.  Returns (service_type, absolute_control_url) or None.
    """
    for svc_type in _IGD_SERVICE_TYPES:
        for service in root.iter("{urn:schemas-upnp-org:device-1-0}service"):
            st_el = service.find("{urn:schemas-upnp-org:device-1-0}serviceType")
            cu_el = service.find("{urn:schemas-upnp-org:device-1-0}controlURL")
            if st_el is not None and cu_el is not None:
                if st_el.text and svc_type in st_el.text:
                    url = cu_el.text or ""
                    if not url.startswith("http"):
                        # Relative URL — resolve against base
                        from urllib.parse import urljoin
                        url = urljoin(base_url, url)
                    return svc_type, url
    return None


# ---------------------------------------------------------------------------
# SOAP action helpers
# ---------------------------------------------------------------------------

def _soap_envelope(service_type: str, action: str, args: str = "") -> str:
    return (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"'
        ' s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">'
        "<s:Body>"
        f'<u:{action} xmlns:u="{service_type}">'
        f"{args}"
        f"</u:{action}>"
        "</s:Body>"
        "</s:Envelope>"
    )


async def _soap_action(
    client: httpx.AsyncClient,
    control_url: str,
    service_type: str,
    action: str,
    args: str = "",
) -> Optional[str]:
    body = _soap_envelope(service_type, action, args)
    headers = {
        "Content-Type": 'text/xml; charset="utf-8"',
        "SOAPAction": f'"{service_type}#{action}"',
    }
    try:
        resp = await client.post(control_url, content=body, headers=headers)
        return resp.text
    except Exception as exc:
        logger.debug("SOAP %s failed: %s", action, exc)
        return None


# ---------------------------------------------------------------------------
# IGD queries
# ---------------------------------------------------------------------------

async def _get_external_ip(
    client: httpx.AsyncClient,
    control_url: str,
    service_type: str,
) -> Optional[str]:
    resp_text = await _soap_action(
        client, control_url, service_type, "GetExternalIPAddress",
    )
    if not resp_text:
        return None
    match = re.search(r"<NewExternalIPAddress>([^<]+)</NewExternalIPAddress>", resp_text)
    return match.group(1) if match else None


async def _get_port_mappings(
    client: httpx.AsyncClient,
    control_url: str,
    service_type: str,
) -> list[PortMapping]:
    """Iterate GetGenericPortMappingEntry until the router returns an error."""
    mappings: list[PortMapping] = []
    for idx in range(256):
        args = f"<NewPortMappingIndex>{idx}</NewPortMappingIndex>"
        resp_text = await _soap_action(
            client, control_url, service_type,
            "GetGenericPortMappingEntry", args,
        )
        if not resp_text or "errorCode" in resp_text:
            break

        def _extract(tag: str) -> str:
            m = re.search(f"<{tag}>([^<]*)</{tag}>", resp_text)
            return m.group(1) if m else ""

        try:
            mappings.append(PortMapping(
                remote_host=_extract("NewRemoteHost"),
                external_port=int(_extract("NewExternalPort") or 0),
                protocol=_extract("NewProtocol"),
                internal_port=int(_extract("NewInternalPort") or 0),
                internal_client=_extract("NewInternalClient"),
                enabled=_extract("NewEnabled") == "1",
                description=_extract("NewPortMappingDescription"),
                lease_duration=int(_extract("NewLeaseDuration") or 0),
            ))
        except (ValueError, TypeError) as exc:
            logger.debug("Failed to parse mapping entry %d: %s", idx, exc)
            continue

    return mappings


def _is_wan_ip(ip: str) -> bool:
    """True if the IP is public (not RFC1918 / link-local / loopback)."""
    try:
        addr = ipaddress.IPv4Address(ip)
        return not (addr.is_private or addr.is_loopback or addr.is_link_local
                    or addr.is_reserved or addr.is_unspecified)
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Risk classification
# ---------------------------------------------------------------------------

def _classify(result: UPnPResult) -> None:
    if not result.upnp_enabled:
        result.risk = "INFO"
        result.note = "UPnP not detected"
        return

    if result.wan_exposed:
        result.risk = "CRITICAL"
        result.note = "UPnP responding on WAN-reachable IP - known mass-exploitation vector"
        return

    if result.port_mappings:
        active = [m for m in result.port_mappings if m.enabled]
        if active:
            ports_str = ", ".join(
                f"{m.external_port}/{m.protocol}" for m in active[:10]
            )
            result.risk = "HIGH"
            result.note = f"Active UPnP port mappings: {ports_str}"
            return

    result.risk = "MEDIUM"
    result.note = "UPnP IGD enabled with no active mappings - still a risk surface"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def check_upnp_async(
    ip: str, *, timeout: float = 5.0,
) -> UPnPResult:
    """
    Full UPnP/IGD check:
      1. SSDP M-SEARCH
      2. Fetch + parse IGD XML
      3. GetExternalIPAddress
      4. Enumerate port mappings
      5. Risk classification
    """
    result = UPnPResult(ip=ip)

    # Step 1: SSDP discovery
    ssdp_results = await _ssdp_discover(timeout)
    if not ssdp_results:
        _classify(result)
        return result

    result.upnp_enabled = True

    # Check if any SSDP source is a WAN IP
    for source_ip, _ in ssdp_results:
        if _is_wan_ip(source_ip):
            result.wan_exposed = True
            logger.warning("UPnP responding from WAN IP %s", source_ip)

    # Step 2-4: pick the first location that yields an IGD
    async with httpx.AsyncClient(
        verify=False, timeout=timeout, follow_redirects=True,
    ) as client:
        for source_ip, location in ssdp_results:
            root = await _fetch_igd_description(client, location)
            if root is None:
                result.errors.append(f"Could not fetch {location}")
                continue

            ctrl = _find_control_url(root, location)
            if ctrl is None:
                result.errors.append(f"No IGD service in {location}")
                continue

            service_type, control_url = ctrl
            result.igd_found = True
            result.control_url = control_url
            result.service_type = service_type
            logger.info("IGD found: %s at %s", service_type, control_url)

            # GetExternalIPAddress
            ext_ip = await _get_external_ip(client, control_url, service_type)
            if ext_ip:
                result.external_ip = ext_ip
                logger.info("External IP via UPnP: %s", ext_ip)
                if _is_wan_ip(ext_ip):
                    result.wan_exposed = True

            # Enumerate port mappings
            result.port_mappings = await _get_port_mappings(
                client, control_url, service_type,
            )
            if result.port_mappings:
                logger.info("Found %d UPnP port mapping(s)", len(result.port_mappings))

            break  # first working IGD is enough

    _classify(result)
    return result


def check_upnp(ip: str, *, timeout: float = 5.0) -> UPnPResult:
    """Sync wrapper."""
    return asyncio.run(check_upnp_async(ip, timeout=timeout))
