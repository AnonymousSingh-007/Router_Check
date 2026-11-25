"""
Firmware/vendor/version fingerprinting from HTTP responses.

Uses a local JSON ruleset (data/fingerprints.json) with regex patterns
matched against Server header, page title, and body snippet.  Vendor-
specific probes (extra paths, vendor-only ports) run only when the
initial match is inconclusive.

Unknown devices are logged but never abort the scan.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

BODY_SNIPPET_BYTES = 600

# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

@dataclass
class Fingerprint:
    vendor: Optional[str] = None
    model: Optional[str] = None
    firmware_raw: Optional[str] = None
    firmware_version: Optional[tuple[int, ...]] = None
    matched_by: list[str] = field(default_factory=list)


@dataclass
class HttpEvidence:
    """Raw HTTP data collected from a host for fingerprinting."""
    server_header: Optional[str] = None
    title: Optional[str] = None
    body_snippet: str = ""
    status_code: Optional[int] = None
    headers: dict[str, str] = field(default_factory=dict)
    port: int = 80
    extra_paths: dict[str, str] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Rule loading
# ---------------------------------------------------------------------------

_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
_rules_cache: Optional[dict] = None


def _load_rules() -> dict:
    global _rules_cache
    if _rules_cache is not None:
        return _rules_cache
    fp = _DATA_DIR / "fingerprints.json"
    try:
        with open(fp, encoding="utf-8") as f:
            _rules_cache = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        logger.warning("Could not load fingerprints.json: %s", exc)
        _rules_cache = {"rules": [], "version_patterns": []}
    return _rules_cache


# ---------------------------------------------------------------------------
# Core matching
# ---------------------------------------------------------------------------

def _match_field(pattern: str, value: Optional[str]) -> Optional[re.Match]:
    if not value:
        return None
    try:
        return re.search(pattern, value)
    except re.error as exc:
        logger.debug("Bad regex in fingerprints.json: %s - %s", pattern, exc)
        return None


def _match_rules(evidence: HttpEvidence) -> Optional[tuple[str, str]]:
    """
    Walk the rule list; return (vendor, matched_by_description) on first hit.
    """
    rules = _load_rules().get("rules", [])
    for rule in rules:
        vendor = rule.get("vendor", "unknown")
        pattern = rule.get("pattern", "")
        match_in = rule.get("match_in", "body")

        if match_in == "header":
            m = _match_field(pattern, evidence.server_header)
            if m:
                return vendor, f"header:Server matched /{pattern}/ -> '{m.group()}'"
        elif match_in == "title":
            m = _match_field(pattern, evidence.title)
            if m:
                return vendor, f"title matched /{pattern}/ -> '{m.group()}'"
        elif match_in == "body":
            m = _match_field(pattern, evidence.body_snippet)
            if m:
                return vendor, f"body matched /{pattern}/ -> '{m.group()}'"

            # Also check extra path responses
            for path, body in evidence.extra_paths.items():
                m = _match_field(pattern, body)
                if m:
                    return vendor, f"body@{path} matched /{pattern}/ -> '{m.group()}'"

    return None


def _extract_version(evidence: HttpEvidence) -> Optional[str]:
    """
    Scan header + body for firmware version strings.
    Returns the raw version string (e.g. "1.2.3") or None.
    """
    version_patterns = _load_rules().get("version_patterns", [])
    # Search server header first (often has server/version), then body
    sources = [
        ("header", evidence.server_header or ""),
        ("body", evidence.body_snippet),
    ]
    for path_body in evidence.extra_paths.values():
        sources.append(("extra-path", path_body))

    for source_name, text in sources:
        for pat in version_patterns:
            m = _match_field(pat, text)
            if m:
                raw = m.group(1)
                logger.debug("Version '%s' found in %s via /%s/", raw, source_name, pat)
                return raw
    return None


def _normalize_version(raw: str) -> Optional[tuple[int, ...]]:
    """Parse '1.2.3' or '19.07.4' into (1, 2, 3) or (19, 7, 4)."""
    parts = raw.split(".")
    try:
        return tuple(int(p) for p in parts)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Vendor-specific probes (async)
# ---------------------------------------------------------------------------

def _get_extra_probes(evidence: HttpEvidence) -> list[tuple[str, int]]:
    """
    Return (path, port) pairs for vendor-specific probes based on what
    rules mention paths/ports that haven't been checked yet.
    """
    rules = _load_rules().get("rules", [])
    probes: list[tuple[str, int]] = []
    seen_paths = set(evidence.extra_paths.keys())

    for rule in rules:
        for path in rule.get("paths", []):
            if path not in seen_paths:
                probes.append((path, evidence.port))
                seen_paths.add(path)
        vendor_port = rule.get("port")
        if vendor_port and vendor_port != evidence.port:
            probes.append(("/", vendor_port))

    return probes


async def _probe_extra_paths(
    client: httpx.AsyncClient, ip: str, probes: list[tuple[str, int]],
) -> dict[str, str]:
    """Fetch extra paths/ports, return {path_or_port: body_snippet}."""
    results: dict[str, str] = {}
    for path, port in probes:
        scheme = "https" if port in (443, 8443) else "http"
        url = f"{scheme}://{ip}:{port}{path}"
        key = f"{path}" if port == 80 else f":{port}{path}"
        try:
            resp = await client.get(url)
            results[key] = resp.text[:BODY_SNIPPET_BYTES]
        except Exception:
            pass
    return results


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def fingerprint_host(
    client: httpx.AsyncClient,
    ip: str,
    evidence: HttpEvidence,
) -> Fingerprint:
    """
    Identify vendor + firmware version from HTTP evidence.

    1. Try matching rules against header/title/body from the initial grab
    2. If no match, run vendor-specific probes and try again
    3. Extract firmware version from all collected evidence
    4. If still unknown, log the raw evidence and continue

    Never raises — unknown devices get Fingerprint(vendor=None).
    """
    fp = Fingerprint()

    # --- Round 1: match against what we already have ---
    result = _match_rules(evidence)
    if result:
        fp.vendor, reason = result
        fp.matched_by.append(reason)
        logger.info("Fingerprint [%s]: %s (%s)", ip, fp.vendor, reason)
    else:
        # --- Round 2: probe vendor-specific paths/ports ---
        probes = _get_extra_probes(evidence)
        if probes:
            logger.debug("No initial match for %s - probing %d extra paths", ip, len(probes))
            extra = await _probe_extra_paths(client, ip, probes)
            evidence.extra_paths.update(extra)
            result = _match_rules(evidence)
            if result:
                fp.vendor, reason = result
                fp.matched_by.append(reason)
                logger.info("Fingerprint [%s] (via probe): %s (%s)", ip, fp.vendor, reason)

    # --- Version extraction ---
    raw_ver = _extract_version(evidence)
    if raw_ver:
        fp.firmware_raw = raw_ver
        fp.firmware_version = _normalize_version(raw_ver)
        fp.matched_by.append(f"version: {raw_ver}")
        logger.info("Firmware [%s]: %s -> %s", ip, raw_ver, fp.firmware_version)

    # --- Unknown device logging ---
    if not fp.vendor:
        logger.info(
            "Unknown device [%s] - Server: %r, Title: %r, Body(first 200): %r",
            ip,
            evidence.server_header,
            evidence.title,
            evidence.body_snippet[:200],
        )

    return fp
