"""
OUI (Organizationally Unique Identifier) lookup.

Three-tier resolution:
  1. data/oui.json  -- full IEEE registry, built by `router-check update-oui`
  2. _FALLBACK_OUI  -- hardcoded top-50 router-vendor prefixes (always available)
  3. None           -- unknown vendor, never crashes

Public API:
  lookup(mac) -> OuiResult | None
  OuiResult has .name (display) and .slug (lowercase key for downstream modules)
  download_and_build_oui_json() -- fetches IEEE file, writes data/oui.json
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
_OUI_JSON = _DATA_DIR / "oui.json"

IEEE_OUI_URL = "https://standards-oui.ieee.org/oui/oui.txt"


# ---------------------------------------------------------------------------
# Slug generation
# ---------------------------------------------------------------------------

_SLUG_OVERRIDES: dict[str, str] = {
    "ASUSTek Computer": "asus",
    "ASUSTek": "asus",
    "ASUS": "asus",
    "AVM GmbH": "avm-fritzbox",
    "AVM (FRITZ!Box)": "avm-fritzbox",
    "Cisco-Linksys": "linksys",
    "Cisco Systems": "cisco",
    "Cisco": "cisco",
    "Amazon (Eero)": "eero",
    "Google (Nest)": "google-nest",
    "Apple (AirPort)": "apple",
    "Raspberry Pi": "raspberry-pi",
    "TP-Link": "tp-link",
    "TP-LINK TECHNOLOGIES": "tp-link",
    "TP-Link Corporation Limited": "tp-link",
    "Tp-Link Technologies Co.,Ltd.": "tp-link",
    "D-Link": "d-link",
    "D-Link Corporation": "d-link",
    "D-Link International": "d-link",
    "Netgear": "netgear",
    "NETGEAR": "netgear",
    "Ubiquiti": "ubiquiti",
    "Ubiquiti Inc": "ubiquiti",
    "Ubiquiti Networks Inc.": "ubiquiti",
    "Belkin": "belkin",
    "Belkin International": "belkin",
    "Belkin International Inc.": "belkin",
    "Huawei": "huawei",
    "HUAWEI TECHNOLOGIES": "huawei",
    "Huawei Technologies Co.,Ltd": "huawei",
    "ZTE": "zte",
    "ZTE Corporation": "zte",
    "MikroTik": "mikrotik",
    "MikroTikls SIA": "mikrotik",
    "Routerboard.com": "mikrotik",
    "Tenda": "tenda",
    "Shenzhen Tenda Technology": "tenda",
    "TRENDnet": "trendnet",
    "Samsung": "samsung",
    "Samsung Electronics": "samsung",
    "Intel": "intel",
    "Intel Corporate": "intel",
    "Western Digital": "western-digital",
    "Thomson Telecom": "thomson",
    "Sagemcom Broadband SAS": "sagemcom",
}


def _make_slug(name: str) -> str:
    override = _SLUG_OVERRIDES.get(name)
    if override:
        return override
    for key, slug in _SLUG_OVERRIDES.items():
        if key.lower() in name.lower() or name.lower() in key.lower():
            return slug
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OuiResult:
    name: str
    slug: str


# ---------------------------------------------------------------------------
# Hardcoded fallback -- top 50 router-vendor OUI prefixes
# ---------------------------------------------------------------------------

_FALLBACK_OUI: dict[str, str] = {
    # TP-Link
    "0C:80:63": "TP-Link", "14:CC:20": "TP-Link", "18:D6:C7": "TP-Link",
    "30:B5:C2": "TP-Link", "44:95:3B": "TP-Link", "50:C7:BF": "TP-Link",
    "5C:63:BF": "TP-Link", "64:66:B3": "TP-Link", "70:4F:57": "TP-Link",
    "7C:8B:CA": "TP-Link", "84:16:F9": "TP-Link", "98:DA:C4": "TP-Link",
    "A4:2B:B0": "TP-Link", "AC:84:C6": "TP-Link", "B0:4E:26": "TP-Link",
    "C0:4A:00": "TP-Link", "C4:6E:1F": "TP-Link", "D8:07:B6": "TP-Link",
    "D8:47:32": "TP-Link", "E8:DE:27": "TP-Link", "EC:08:6B": "TP-Link",
    "F4:EC:38": "TP-Link", "F4:F2:6D": "TP-Link", "F8:1A:67": "TP-Link",
    "60:32:B1": "TP-Link", "64:70:02": "TP-Link", "6C:5A:B0": "TP-Link",
    "78:44:76": "TP-Link", "90:F6:52": "TP-Link", "B0:95:75": "TP-Link",
    "C0:25:E9": "TP-Link", "D4:6E:0E": "TP-Link",
    # Netgear
    "00:1F:33": "Netgear", "00:26:F2": "Netgear", "04:A1:51": "Netgear",
    "08:BD:43": "Netgear", "10:0C:6B": "Netgear", "10:DA:43": "Netgear",
    "14:59:C0": "Netgear", "1C:3B:F3": "Netgear", "20:0C:C8": "Netgear",
    "28:80:88": "Netgear", "2C:30:33": "Netgear", "3C:37:86": "Netgear",
    "40:5D:82": "Netgear", "6C:B0:CE": "Netgear", "84:1B:5E": "Netgear",
    "8C:3B:AD": "Netgear", "94:B8:6D": "Netgear", "A0:04:60": "Netgear",
    "A0:63:91": "Netgear", "B0:7F:B9": "Netgear", "C0:3F:0E": "Netgear",
    "C4:3D:C7": "Netgear", "CC:40:D0": "Netgear", "E0:46:9A": "Netgear",
    "E4:F4:C6": "Netgear",
    # D-Link
    "00:1E:58": "D-Link", "00:24:01": "D-Link", "10:27:F5": "D-Link",
    "18:0F:76": "D-Link", "1C:7E:E5": "D-Link", "28:10:7B": "D-Link",
    "38:94:ED": "D-Link", "48:EE:0C": "D-Link", "60:63:4C": "D-Link",
    "74:DA:38": "D-Link", "84:C9:B2": "D-Link", "C4:12:F5": "D-Link",
    "DC:EF:09": "D-Link", "EC:22:80": "D-Link",
    # ASUS
    "04:92:26": "ASUS", "1C:87:2C": "ASUS", "2C:FD:A1": "ASUS",
    "34:97:F6": "ASUS", "38:2C:4A": "ASUS", "38:D5:47": "ASUS",
    "40:16:7E": "ASUS", "50:46:5D": "ASUS", "54:04:A6": "ASUS",
    "74:D0:2B": "ASUS", "A8:5E:45": "ASUS", "AC:9E:17": "ASUS",
    "B0:6E:BF": "ASUS", "BC:EE:7B": "ASUS", "9C:5C:8E": "ASUS",
    # Cisco / Linksys
    "00:22:6B": "Cisco-Linksys", "00:23:69": "Cisco-Linksys",
    "00:25:9C": "Cisco-Linksys", "58:6D:8F": "Cisco-Linksys",
    "C8:D7:19": "Cisco-Linksys",
    "88:71:B1": "Cisco", "00:1B:0D": "Cisco", "00:26:0B": "Cisco",
    "F4:CF:E2": "Cisco",
    # Ubiquiti
    "08:36:C9": "Ubiquiti", "24:A4:3C": "Ubiquiti", "44:94:FC": "Ubiquiti",
    "68:72:51": "Ubiquiti", "74:AC:B9": "Ubiquiti", "78:8A:20": "Ubiquiti",
    "80:2A:A8": "Ubiquiti", "B4:FB:E4": "Ubiquiti", "D0:21:F9": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti", "FC:EC:DA": "Ubiquiti",
    # Belkin
    "14:91:82": "Belkin", "58:EF:68": "Belkin", "60:38:E0": "Belkin",
    "94:10:3E": "Belkin", "B4:75:0E": "Belkin", "C0:56:27": "Belkin",
    # AVM (FRITZ!Box)
    "24:65:11": "AVM (FRITZ!Box)", "3C:A6:2F": "AVM (FRITZ!Box)",
    "B0:F2:08": "AVM (FRITZ!Box)", "C8:0E:14": "AVM (FRITZ!Box)",
    "DC:39:6F": "AVM (FRITZ!Box)",
    # Huawei
    "00:E0:FC": "Huawei", "00:46:4B": "Huawei", "20:F3:A3": "Huawei",
    "48:46:FB": "Huawei", "4C:B1:6C": "Huawei", "70:72:3C": "Huawei",
    "88:66:A5": "Huawei", "AC:CF:85": "Huawei", "CC:A2:23": "Huawei",
    "E0:24:7F": "Huawei",
    # ZTE
    "00:19:CB": "ZTE", "00:1E:73": "ZTE", "34:4B:50": "ZTE",
    "54:22:F8": "ZTE", "9C:D2:4B": "ZTE",
    # MikroTik
    "00:0C:42": "MikroTik", "2C:C8:1B": "MikroTik", "48:8F:5A": "MikroTik",
    "4C:5E:0C": "MikroTik", "64:D1:54": "MikroTik", "6C:3B:6B": "MikroTik",
    "B8:69:F4": "MikroTik", "CC:2D:E0": "MikroTik", "D4:01:C3": "MikroTik",
    "E4:8D:8C": "MikroTik",
    # Tenda
    "C8:3A:35": "Tenda", "E8:65:D4": "Tenda",
    # Google / Nest
    "10:FE:ED": "Google (Nest)", "24:05:0F": "Google (Nest)",
    "18:B4:30": "Google (Nest)", "54:60:09": "Google (Nest)",
    "F4:F5:D8": "Google (Nest)",
    # Amazon (Eero)
    "0C:47:C9": "Amazon (Eero)", "6A:D7:9A": "Amazon (Eero)",
    "50:DC:E7": "Amazon (Eero)",
    # Other
    "00:26:44": "Thomson Telecom", "90:72:40": "Apple (AirPort)",
    "B8:27:EB": "Raspberry Pi", "DC:A6:32": "Raspberry Pi",
    "D8:EB:97": "TRENDnet", "10:13:31": "Samsung", "E8:48:B8": "Samsung",
    "18:E8:29": "Intel", "00:90:A9": "Western Digital",
}


# ---------------------------------------------------------------------------
# IEEE OUI file parsing and download
# ---------------------------------------------------------------------------

def _parse_ieee_oui_txt(text: str) -> dict[str, str]:
    """
    Parse the IEEE oui.txt format.
    Lines of interest look like:
      44-95-3B   (hex)\t\tTP-Link Corporation Limited
    """
    oui_map: dict[str, str] = {}
    pattern = re.compile(
        r"^\s*([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$"
    )
    for line in text.splitlines():
        m = pattern.match(line)
        if m:
            prefix = m.group(1).upper().replace("-", ":")
            name = m.group(2).strip()
            oui_map[prefix] = name
    return oui_map


def download_and_build_oui_json() -> Path:
    """
    Download IEEE OUI registry and write data/oui.json.
    Returns the path written. Raises on network/parse failure.
    """
    import urllib.request

    logger.info("Downloading IEEE OUI registry from %s ...", IEEE_OUI_URL)
    req = urllib.request.Request(IEEE_OUI_URL, headers={"User-Agent": "router-check"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8", errors="replace")

    oui_map = _parse_ieee_oui_txt(raw)
    if len(oui_map) < 1000:
        raise ValueError(
            f"Parsed only {len(oui_map)} entries -- file may be corrupt or format changed"
        )

    _DATA_DIR.mkdir(parents=True, exist_ok=True)
    _OUI_JSON.write_text(json.dumps(oui_map, indent=0, sort_keys=True), encoding="utf-8")
    logger.info("Wrote %d OUI entries to %s", len(oui_map), _OUI_JSON)
    return _OUI_JSON


# ---------------------------------------------------------------------------
# Lookup table loading (lazy, cached)
# ---------------------------------------------------------------------------

_loaded_oui: Optional[dict[str, str]] = None


def _get_oui_map() -> dict[str, str]:
    """Load the best available OUI map: oui.json > fallback."""
    global _loaded_oui
    if _loaded_oui is not None:
        return _loaded_oui

    if _OUI_JSON.is_file():
        try:
            data = json.loads(_OUI_JSON.read_text(encoding="utf-8"))
            if isinstance(data, dict) and len(data) > 100:
                _loaded_oui = {k.upper(): v for k, v in data.items()}
                logger.debug("Loaded %d OUI entries from %s", len(_loaded_oui), _OUI_JSON)
                return _loaded_oui
            else:
                logger.warning("oui.json looks corrupt (%d entries), using fallback", len(data))
        except (json.JSONDecodeError, OSError) as exc:
            logger.warning("Could not read oui.json: %s -- using fallback", exc)

    _loaded_oui = _FALLBACK_OUI
    logger.debug("Using hardcoded fallback OUI table (%d entries)", len(_loaded_oui))
    return _loaded_oui


def _normalize_prefix(mac: str) -> str:
    """Normalize any MAC format to uppercase colon-separated first 3 octets."""
    cleaned = mac.upper().replace("-", ":").replace(".", ":")
    # Handle formats like AABBCC, AA:BB:CC, AA-BB-CC, AABB.CCDD.EEFF
    cleaned = re.sub(r"[^0-9A-F]", "", cleaned)
    if len(cleaned) < 6:
        return ""
    return f"{cleaned[0:2]}:{cleaned[2:4]}:{cleaned[4:6]}"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def lookup(mac: str | None) -> OuiResult | None:
    """
    Look up a MAC address and return OuiResult(name, slug), or None.
    Accepts any format: colons, dashes, dots, no separator, mixed case.
    Never raises.
    """
    if not mac:
        return None
    try:
        prefix = _normalize_prefix(mac)
        if not prefix:
            return None
        oui_map = _get_oui_map()
        name = oui_map.get(prefix)
        if name is None:
            logger.debug("OUI prefix %s not found", prefix)
            return None
        return OuiResult(name=name, slug=_make_slug(name))
    except Exception as exc:
        logger.warning("OUI lookup failed for %r: %s", mac, exc)
        return None
