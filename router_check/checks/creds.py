"""
Default / weak credential testing against HTTP admin and SSH.

Security notes:
  - Working passwords are NEVER stored or logged in plaintext.
    Output records only the username and a boolean flag.
  - Rate-limited to 1 attempt per second per host to avoid lockout
    (ASUS/Netgear lock after ~5 rapid failures).
  - SSH testing only runs when port 22 is confirmed open.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import httpx

logger = logging.getLogger(__name__)

_DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data"
_creds_cache: Optional[dict] = None

ATTEMPT_DELAY = 1.0  # seconds between attempts per host
HTTP_TIMEOUT = 3.0
SSH_TIMEOUT = 5.0
# Stop after this many attempts to stay well under lockout thresholds
MAX_ATTEMPTS_PER_HOST = 10

# Paths that typically require auth — if we get 200 here, we're logged in
_POST_AUTH_PATHS = [
    "/",
    "/index.html",
    "/status.html",
    "/Main_Login.asp",
    "/cgi-bin/luci",
    "/userRpm/StatusRpm.htm",
    "/info.html",
]

# Patterns in response body/URL that indicate we're still on the login page
_LOGIN_INDICATORS = [
    "login", "log in", "sign in", "password", "authenticate",
    "unauthorized", "401",
]


# ---------------------------------------------------------------------------
# Credential loading
# ---------------------------------------------------------------------------

def _load_creds() -> dict:
    global _creds_cache
    if _creds_cache is not None:
        return _creds_cache
    fp = _DATA_DIR / "default_creds.json"
    try:
        with open(fp, encoding="utf-8") as f:
            _creds_cache = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as exc:
        logger.warning("Could not load default_creds.json: %s", exc)
        _creds_cache = {"universal": [], "vendors": {}}
    return _creds_cache


def _get_cred_list(vendor: Optional[str]) -> list[dict[str, str]]:
    """
    Build a de-duplicated credential list: vendor-specific first,
    then universal fallbacks.
    """
    data = _load_creds()
    creds: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    if vendor:
        vendors_db = data.get("vendors", {})
        matched_creds = vendors_db.get(vendor, [])
        if not matched_creds:
            v_lower = vendor.lower()
            for db_key, db_val in vendors_db.items():
                if db_key.lower() in v_lower or v_lower in db_key.lower():
                    matched_creds = db_val
                    break
        for v_creds in matched_creds:
            key = (v_creds["user"], v_creds["pass"])
            if key not in seen:
                creds.append(v_creds)
                seen.add(key)

    for u_creds in data.get("universal", []):
        key = (u_creds["user"], u_creds["pass"])
        if key not in seen:
            creds.append(u_creds)
            seen.add(key)

    return creds[:MAX_ATTEMPTS_PER_HOST]


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

@dataclass
class CredResult:
    ip: str
    http_weak_cred_found: bool = False
    http_username: Optional[str] = None
    http_attempts: int = 0
    ssh_weak_cred_found: bool = False
    ssh_username: Optional[str] = None
    ssh_attempts: int = 0
    risk: str = "INFO"
    note: str = ""
    errors: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# HTTP credential testing
# ---------------------------------------------------------------------------

def _looks_like_login_page(text: str, url: str) -> bool:
    """Heuristic: does the response body/URL look like a login page?"""
    lower = text.lower()
    url_lower = url.lower()
    for indicator in _LOGIN_INDICATORS:
        if indicator in lower or indicator in url_lower:
            return True
    return False


async def _try_http_basic_auth(
    client: httpx.AsyncClient,
    ip: str,
    port: int,
    user: str,
    password: str,
) -> bool:
    """Try HTTP Basic Auth — returns True if login succeeded."""
    scheme = "https" if port in (443, 8443) else "http"
    base = f"{scheme}://{ip}:{port}"
    try:
        resp = await client.get(base + "/", auth=(user, password))
        # 401/403 = auth failed
        if resp.status_code in (401, 403):
            return False
        # 200 on the base URL — check if it's the actual admin page
        if resp.status_code == 200:
            if not _looks_like_login_page(resp.text[:2000], str(resp.url)):
                return True
    except Exception:
        pass
    return False


async def _try_http_form_auth(
    client: httpx.AsyncClient,
    ip: str,
    port: int,
    user: str,
    password: str,
) -> bool:
    """
    Try common form-based login patterns.
    Many routers use POST to a login endpoint with username/password fields.
    """
    scheme = "https" if port in (443, 8443) else "http"
    base = f"{scheme}://{ip}:{port}"

    form_endpoints = ["/login.cgi", "/cgi-bin/login", "/goform/login", "/login"]
    form_fields_variants = [
        {"username": user, "password": password},
        {"user": user, "pass": password},
        {"login_username": user, "login_password": password},
        {"admin_username": user, "admin_password": password},
    ]

    for endpoint in form_endpoints:
        for fields in form_fields_variants:
            try:
                resp = await client.post(
                    base + endpoint, data=fields, follow_redirects=True,
                )
                if resp.status_code == 200:
                    if not _looks_like_login_page(resp.text[:2000], str(resp.url)):
                        return True
            except Exception:
                continue

    return False


async def _test_http_creds(
    ip: str,
    port: int,
    vendor: Optional[str],
    timeout: float,
) -> tuple[bool, Optional[str], int]:
    """
    Test HTTP credentials. Returns (found, username, attempt_count).
    Rate-limited to 1 attempt/sec.
    """
    creds = _get_cred_list(vendor)
    if not creds:
        return False, None, 0

    async with httpx.AsyncClient(
        verify=False, timeout=timeout, follow_redirects=True,
    ) as client:
        for i, cred in enumerate(creds):
            user, password = cred["user"], cred["pass"]
            logger.debug("HTTP cred attempt %d/%d on %s: user=%s",
                         i + 1, len(creds), ip, user)

            if await _try_http_basic_auth(client, ip, port, user, password):
                logger.warning("HTTP weak credential found on %s (user: %s)", ip, user)
                return True, user, i + 1

            if await _try_http_form_auth(client, ip, port, user, password):
                logger.warning("HTTP weak credential (form) found on %s (user: %s)", ip, user)
                return True, user, i + 1

            # Rate limit
            if i < len(creds) - 1:
                await asyncio.sleep(ATTEMPT_DELAY)

    return False, None, len(creds)


# ---------------------------------------------------------------------------
# SSH credential testing
# ---------------------------------------------------------------------------

async def _test_ssh_creds(
    ip: str,
    vendor: Optional[str],
) -> tuple[bool, Optional[str], int]:
    """
    Test SSH credentials via paramiko. Returns (found, username, attempt_count).
    Only called when port 22 is known open.
    """
    try:
        import paramiko  # type: ignore[import-untyped]
    except ImportError:
        logger.debug("paramiko not installed - skipping SSH cred test")
        return False, None, 0

    creds = _get_cred_list(vendor)
    if not creds:
        return False, None, 0

    loop = asyncio.get_running_loop()

    for i, cred in enumerate(creds):
        user, password = cred["user"], cred["pass"]
        logger.debug("SSH cred attempt %d/%d on %s: user=%s",
                     i + 1, len(creds), ip, user)

        def _try_ssh():
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            try:
                client.connect(
                    ip, port=22, username=user, password=password,
                    timeout=SSH_TIMEOUT, look_for_keys=False,
                    allow_agent=False,
                )
                client.close()
                return True
            except paramiko.AuthenticationException:
                return False
            except Exception:
                return False
            finally:
                client.close()

        try:
            success = await asyncio.wait_for(
                loop.run_in_executor(None, _try_ssh),
                timeout=SSH_TIMEOUT + 2,
            )
            if success:
                logger.warning("SSH weak credential found on %s (user: %s)", ip, user)
                return True, user, i + 1
        except asyncio.TimeoutError:
            pass

        # Rate limit
        if i < len(creds) - 1:
            await asyncio.sleep(ATTEMPT_DELAY)

    return False, None, len(creds)


# ---------------------------------------------------------------------------
# Risk classification
# ---------------------------------------------------------------------------

def _classify(result: CredResult) -> None:
    if result.http_weak_cred_found and result.ssh_weak_cred_found:
        result.risk = "CRITICAL"
        result.note = (
            f"Default credentials work on BOTH HTTP (user: {result.http_username}) "
            f"and SSH (user: {result.ssh_username})"
        )
    elif result.http_weak_cred_found:
        result.risk = "CRITICAL"
        result.note = f"Default HTTP admin credential works (user: {result.http_username})"
    elif result.ssh_weak_cred_found:
        result.risk = "CRITICAL"
        result.note = f"Default SSH credential works (user: {result.ssh_username})"
    else:
        result.risk = "LOW"
        result.note = "No default credentials found"


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

async def check_creds_async(
    ip: str,
    *,
    http_port: Optional[int] = None,
    ssh_open: bool = False,
    vendor: Optional[str] = None,
    timeout: float = HTTP_TIMEOUT,
) -> CredResult:
    """
    Test default/weak credentials on a host.

    Args:
        ip: Target IP.
        http_port: HTTP admin port (None = skip HTTP test).
        ssh_open: Whether port 22 is confirmed open.
        vendor: Fingerprinted vendor name for vendor-specific creds.
        timeout: HTTP request timeout.
    """
    result = CredResult(ip=ip)

    if http_port:
        try:
            found, user, attempts = await _test_http_creds(
                ip, http_port, vendor, timeout,
            )
            result.http_weak_cred_found = found
            result.http_username = user
            result.http_attempts = attempts
        except Exception as exc:
            result.errors.append(f"HTTP cred test error: {exc}")
            logger.debug("HTTP cred test failed for %s: %s", ip, exc)

    if ssh_open:
        try:
            found, user, attempts = await _test_ssh_creds(ip, vendor)
            result.ssh_weak_cred_found = found
            result.ssh_username = user
            result.ssh_attempts = attempts
        except Exception as exc:
            result.errors.append(f"SSH cred test error: {exc}")
            logger.debug("SSH cred test failed for %s: %s", ip, exc)

    _classify(result)
    return result


def check_creds(
    ip: str,
    *,
    http_port: Optional[int] = None,
    ssh_open: bool = False,
    vendor: Optional[str] = None,
    timeout: float = HTTP_TIMEOUT,
) -> CredResult:
    """Sync wrapper."""
    return asyncio.run(check_creds_async(
        ip, http_port=http_port, ssh_open=ssh_open,
        vendor=vendor, timeout=timeout,
    ))
