"""
Offline OUI (Organizationally Unique Identifier) lookup.

Maps the first 3 octets of a MAC address to a vendor name.
Zero external dependencies -- just a bundled dict.

Two-tier lookup:
  1. OUI_MAP (hardcoded, ~170 prefixes covering top router/AP/IoT vendors)
  2. If not found, return None so callers can fall back to fingerprint_vendor
"""

from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

OUI_MAP: dict[str, str] = {
    # --- TP-Link ---
    "0C:80:63": "TP-Link",
    "14:CC:20": "TP-Link",
    "18:D6:C7": "TP-Link",
    "30:B5:C2": "TP-Link",
    "44:95:3B": "TP-Link",
    "50:C7:BF": "TP-Link",
    "5C:63:BF": "TP-Link",
    "60:32:B1": "TP-Link",
    "64:66:B3": "TP-Link",
    "64:70:02": "TP-Link",
    "6C:5A:B0": "TP-Link",
    "70:4F:57": "TP-Link",
    "78:44:76": "TP-Link",
    "7C:8B:CA": "TP-Link",
    "84:16:F9": "TP-Link",
    "90:F6:52": "TP-Link",
    "98:DA:C4": "TP-Link",
    "A4:2B:B0": "TP-Link",
    "AC:84:C6": "TP-Link",
    "B0:4E:26": "TP-Link",
    "B0:95:75": "TP-Link",
    "C0:25:E9": "TP-Link",
    "C0:4A:00": "TP-Link",
    "C4:6E:1F": "TP-Link",
    "D4:6E:0E": "TP-Link",
    "D8:07:B6": "TP-Link",
    "D8:47:32": "TP-Link",
    "E8:DE:27": "TP-Link",
    "EC:08:6B": "TP-Link",
    "F4:EC:38": "TP-Link",
    "F4:F2:6D": "TP-Link",
    "F8:1A:67": "TP-Link",
    # --- Netgear ---
    "00:1F:33": "Netgear",
    "00:26:F2": "Netgear",
    "04:A1:51": "Netgear",
    "08:BD:43": "Netgear",
    "10:0C:6B": "Netgear",
    "10:DA:43": "Netgear",
    "14:59:C0": "Netgear",
    "1C:3B:F3": "Netgear",
    "20:0C:C8": "Netgear",
    "20:E5:2A": "Netgear",
    "28:80:88": "Netgear",
    "2C:30:33": "Netgear",
    "2C:B0:5D": "Netgear",
    "3C:37:86": "Netgear",
    "40:5D:82": "Netgear",
    "4C:60:DE": "Netgear",
    "50:6A:03": "Netgear",
    "6C:B0:CE": "Netgear",
    "84:1B:5E": "Netgear",
    "8C:3B:AD": "Netgear",
    "94:B8:6D": "Netgear",
    "A0:04:60": "Netgear",
    "A0:21:B7": "Netgear",
    "A0:40:A0": "Netgear",
    "A0:63:91": "Netgear",
    "B0:7F:B9": "Netgear",
    "C0:3F:0E": "Netgear",
    "C4:3D:C7": "Netgear",
    "CC:40:D0": "Netgear",
    "E0:46:9A": "Netgear",
    "E4:F4:C6": "Netgear",
    # --- D-Link ---
    "00:1E:58": "D-Link",
    "00:24:01": "D-Link",
    "10:27:F5": "D-Link",
    "18:0F:76": "D-Link",
    "1C:7E:E5": "D-Link",
    "28:10:7B": "D-Link",
    "34:08:04": "D-Link",
    "38:94:ED": "D-Link",
    "48:EE:0C": "D-Link",
    "60:63:4C": "D-Link",
    "74:DA:38": "D-Link",
    "78:54:2E": "D-Link",
    "84:C9:B2": "D-Link",
    "9C:D6:43": "D-Link",
    "B8:A3:86": "D-Link",
    "C4:12:F5": "D-Link",
    "CC:B2:55": "D-Link",
    "DC:EF:09": "D-Link",
    "EC:22:80": "D-Link",
    "F0:7D:68": "D-Link",
    # --- ASUS ---
    "04:92:26": "ASUS",
    "1C:87:2C": "ASUS",
    "2C:FD:A1": "ASUS",
    "34:97:F6": "ASUS",
    "38:2C:4A": "ASUS",
    "38:D5:47": "ASUS",
    "40:16:7E": "ASUS",
    "50:46:5D": "ASUS",
    "54:04:A6": "ASUS",
    "60:45:CB": "ASUS",
    "74:D0:2B": "ASUS",
    "A8:5E:45": "ASUS",
    "AC:9E:17": "ASUS",
    "B0:6E:BF": "ASUS",
    "BC:EE:7B": "ASUS",
    "9C:5C:8E": "ASUS",
    # --- Cisco / Linksys ---
    "00:22:6B": "Cisco-Linksys",
    "00:23:69": "Cisco-Linksys",
    "00:25:9C": "Cisco-Linksys",
    "58:6D:8F": "Cisco-Linksys",
    "C8:D7:19": "Cisco-Linksys",
    "88:71:B1": "Cisco",
    "00:1B:0D": "Cisco",
    "00:26:0B": "Cisco",
    "F4:CF:E2": "Cisco",
    # --- Ubiquiti ---
    "08:36:C9": "Ubiquiti",
    "24:A4:3C": "Ubiquiti",
    "44:94:FC": "Ubiquiti",
    "68:72:51": "Ubiquiti",
    "74:AC:B9": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "80:2A:A8": "Ubiquiti",
    "B4:FB:E4": "Ubiquiti",
    "D0:21:F9": "Ubiquiti",
    "F0:9F:C2": "Ubiquiti",
    "FC:EC:DA": "Ubiquiti",
    # --- Belkin ---
    "14:91:82": "Belkin",
    "58:EF:68": "Belkin",
    "60:38:E0": "Belkin",
    "94:10:3E": "Belkin",
    "B4:75:0E": "Belkin",
    "C0:56:27": "Belkin",
    "EC:1A:59": "Belkin",
    # --- AVM (FRITZ!Box) ---
    "24:65:11": "AVM (FRITZ!Box)",
    "3C:A6:2F": "AVM (FRITZ!Box)",
    "B0:F2:08": "AVM (FRITZ!Box)",
    "C8:0E:14": "AVM (FRITZ!Box)",
    "DC:39:6F": "AVM (FRITZ!Box)",
    # --- Huawei ---
    "00:E0:FC": "Huawei",
    "00:46:4B": "Huawei",
    "20:F3:A3": "Huawei",
    "48:46:FB": "Huawei",
    "4C:B1:6C": "Huawei",
    "70:72:3C": "Huawei",
    "88:66:A5": "Huawei",
    "AC:CF:85": "Huawei",
    "CC:A2:23": "Huawei",
    "E0:24:7F": "Huawei",
    # --- ZTE ---
    "00:19:CB": "ZTE",
    "00:1E:73": "ZTE",
    "34:4B:50": "ZTE",
    "54:22:F8": "ZTE",
    "9C:D2:4B": "ZTE",
    # --- MikroTik ---
    "00:0C:42": "MikroTik",
    "2C:C8:1B": "MikroTik",
    "48:8F:5A": "MikroTik",
    "4C:5E:0C": "MikroTik",
    "64:D1:54": "MikroTik",
    "6C:3B:6B": "MikroTik",
    "B8:69:F4": "MikroTik",
    "CC:2D:E0": "MikroTik",
    "D4:01:C3": "MikroTik",
    "E4:8D:8C": "MikroTik",
    # --- Tenda ---
    "C8:3A:35": "Tenda",
    "E8:65:D4": "Tenda",
    # --- Google / Nest ---
    "10:FE:ED": "Google (Nest)",
    "24:05:0F": "Google (Nest)",
    "18:B4:30": "Google (Nest)",
    "54:60:09": "Google (Nest)",
    "F4:F5:D8": "Google (Nest)",
    # --- Amazon (Eero) ---
    "0C:47:C9": "Amazon (Eero)",
    "6A:D7:9A": "Amazon (Eero)",
    "50:DC:E7": "Amazon (Eero)",
    # --- Other ---
    "00:1A:2B": "Ayecom Technology",
    "00:26:44": "Thomson Telecom",
    "00:90:A9": "Western Digital",
    "10:13:31": "Samsung",
    "18:E8:29": "Intel",
    "90:72:40": "Apple (AirPort)",
    "B8:27:EB": "Raspberry Pi",
    "D8:EB:97": "TRENDnet",
    "E8:48:B8": "Samsung",
    "DC:A6:32": "Raspberry Pi",
}


def lookup(mac: str | None) -> str | None:
    """Return vendor name for a MAC address, or None if unknown."""
    if not mac:
        return None
    try:
        prefix = mac.upper().replace("-", ":")[0:8]
        result = OUI_MAP.get(prefix)
        if result is None:
            logger.debug("OUI prefix %s not in lookup table", prefix)
        return result
    except Exception as exc:
        logger.warning("OUI lookup failed for %r: %s", mac, exc)
        return None
