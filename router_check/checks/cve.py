"""
Offline CVE lookup against a local snapshot database.

Accepts (vendor_slug, firmware_tuple, fingerprint_string) and returns
a list of CVEFinding dataclasses.  Version matching is range-aware
using tuple comparison.  When the firmware version is unknown, returns
vendor-generic CVEs flagged as "version unconfirmed".
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
_CVE_DB = _DATA_DIR / "cve_db.json"
_db_cache: Optional[list[dict]] = None


@dataclass
class CVEFinding:
    cve_id: str
    vendor: str
    cvss_v3: float
    description: str
    patch_available: bool
    remediation: str
    epss: float = 0.0
    version_confirmed: bool = True
    affected_min: Optional[str] = None
    affected_max: Optional[str] = None

    @property
    def severity(self) -> str:
        if self.cvss_v3 >= 9.0:
            return "CRITICAL"
        if self.cvss_v3 >= 7.0:
            return "HIGH"
        if self.cvss_v3 >= 4.0:
            return "MEDIUM"
        return "LOW"


def _load_db() -> list[dict]:
    global _db_cache
    if _db_cache is not None:
        return _db_cache
    try:
        with open(_CVE_DB, encoding="utf-8") as f:
            _db_cache = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        logger.warning("Could not load cve_db.json: %s", exc)
        _db_cache = []
    return _db_cache


def _parse_version(v) -> tuple[int, ...] | None:
    if v is None:
        return None
    if isinstance(v, list):
        return tuple(v)
    if isinstance(v, str):
        try:
            return tuple(int(x) for x in v.split("."))
        except ValueError:
            return None
    return None


def _version_in_range(
    fw: tuple[int, ...],
    v_min: tuple[int, ...] | None,
    v_max: tuple[int, ...] | None,
) -> bool:
    if v_min is not None and fw < v_min:
        return False
    if v_max is not None and fw > v_max:
        return False
    return True


def _vendor_matches(entry_vendor: str, vendor_slug: str | None, fingerprint: str | None) -> bool:
    if not entry_vendor:
        return False
    ev = entry_vendor.lower()
    if vendor_slug and ev == vendor_slug:
        return True
    if fingerprint:
        fp_lower = fingerprint.lower()
        if ev in fp_lower or fp_lower in ev:
            return True
    return False


def check_cve(
    vendor_slug: str | None = None,
    firmware_version: tuple[int, ...] | None = None,
    fingerprint_string: str | None = None,
) -> list[CVEFinding]:
    """
    Look up CVEs matching the given vendor/version/fingerprint.
    Returns findings sorted by CVSS descending.
    """
    db = _load_db()
    if not db:
        return []

    if not vendor_slug and not fingerprint_string:
        return []

    findings: list[CVEFinding] = []

    for entry in db:
        if not _vendor_matches(entry.get("vendor", ""), vendor_slug, fingerprint_string):
            continue

        v_min = _parse_version(entry.get("affected_versions_min"))
        v_max = _parse_version(entry.get("affected_versions_max"))

        if firmware_version is not None:
            if v_min is None and v_max is None:
                version_confirmed = False
            elif _version_in_range(firmware_version, v_min, v_max):
                version_confirmed = True
            else:
                continue
        else:
            version_confirmed = False

        findings.append(CVEFinding(
            cve_id=entry["cve_id"],
            vendor=entry.get("vendor", ""),
            cvss_v3=float(entry.get("cvss_v3", 0.0)),
            description=entry.get("description", ""),
            patch_available=bool(entry.get("patch_available", False)),
            remediation=entry.get("remediation", ""),
            epss=float(entry.get("epss", 0.0)),
            version_confirmed=version_confirmed,
            affected_min=entry.get("affected_versions_min"),
            affected_max=entry.get("affected_versions_max"),
        ))

    findings.sort(key=lambda f: -f.cvss_v3)
    return findings
