"""
Risk scoring engine.

Collects findings from every check module, deduplicates correlated
findings (e.g. "HTTP open" and "HTTP weak cred" on the same port are
one attack surface, not two), scores 0-100, and attaches a plain-
English hardening stub to every CRITICAL/HIGH finding.

Scoring:
  CRITICAL  = 30 pts
  HIGH      = 15 pts
  MEDIUM    =  5 pts
  LOW/INFO  =  0 pts
  Total capped at 100.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Optional

from router_check.checks.creds import CredResult
from router_check.checks.cve import CVEFinding, check_cve
from router_check.checks.ports import PortScanResult, Risk
from router_check.checks.upnp import UPnPResult
from router_check.discovery.discover import DiscoveredHost

logger = logging.getLogger(__name__)

_SEVERITY_POINTS = {
    "CRITICAL": 30,
    "HIGH": 15,
    "MEDIUM": 5,
    "LOW": 0,
    "INFO": 0,
}

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ---------------------------------------------------------------------------
# Hardening stubs — keyed by (check_type, detail) so we can be precise
# ---------------------------------------------------------------------------

_HARDENING: dict[str, str] = {
    # Port findings
    "port:23": "Disable Telnet, use SSH instead",
    "port:7547": "Firewall TR-069 or ask ISP to disable",
    "port:21": "Disable FTP, use SFTP/SCP instead",
    "port:80": "Enable HTTPS, disable plain HTTP admin",
    "port:8080": "Disable alternate HTTP or restrict to LAN",
    "port:8443": "Restrict HTTPS-alt to LAN only",
    "port:9000": "Disable or restrict management port",
    "port:10000": "Disable Webmin or restrict access",
    # UPnP findings
    "upnp:wan_exposed": "Disable UPnP immediately, it is WAN-reachable",
    "upnp:mappings": "Review and remove unneeded UPnP port mappings",
    "upnp:enabled": "Disable UPnP unless applications require it",
    # Credential findings
    "cred:http": "Change the default HTTP admin password",
    "cred:ssh": "Change the default SSH password",
    "cred:both": "Change all default passwords immediately",
}


# ---------------------------------------------------------------------------
# Data types
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    check: str     # source module: "port", "upnp", "creds"
    title: str     # short, human-readable
    detail: str    # one sentence explaining what was found
    hardening: str = ""  # actionable fix, 10 words or less
    port: Optional[int] = None  # if port-related
    correlated_with: Optional[str] = None  # links to another finding


@dataclass
class HostReport:
    ip: str
    hostname: Optional[str] = None
    is_gateway: bool = False
    fingerprint_vendor: Optional[str] = None
    firmware_raw: Optional[str] = None
    score: int = 0
    findings: list[Finding] = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "CRITICAL")

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")


@dataclass
class ScanReport:
    hosts: list[HostReport] = field(default_factory=list)

    @property
    def worst_score(self) -> int:
        return max((h.score for h in self.hosts), default=0)

    def to_dict(self) -> dict:
        """Serializable dict for report.json — no dataclass nesting."""
        return {
            "summary": {
                "hosts_scanned": len(self.hosts),
                "worst_score": self.worst_score,
                "total_critical": sum(h.critical_count for h in self.hosts),
                "total_high": sum(h.high_count for h in self.hosts),
            },
            "hosts": [
                {
                    "ip": h.ip,
                    "hostname": h.hostname,
                    "is_gateway": h.is_gateway,
                    "fingerprint_vendor": h.fingerprint_vendor,
                    "firmware_raw": h.firmware_raw,
                    "score": h.score,
                    "findings": [
                        {
                            "severity": f.severity,
                            "check": f.check,
                            "title": f.title,
                            "detail": f.detail,
                            "hardening": f.hardening,
                            "port": f.port,
                        }
                        for f in h.findings
                    ],
                }
                for h in self.hosts
            ],
        }


# ---------------------------------------------------------------------------
# Finding extraction — one function per check module
# ---------------------------------------------------------------------------

def _findings_from_ports(result: PortScanResult) -> list[Finding]:
    findings: list[Finding] = []
    for p in result.open_ports:
        sev = p.risk.value if isinstance(p.risk, Risk) else str(p.risk)
        hardening = _HARDENING.get(f"port:{p.port}", "")
        findings.append(Finding(
            severity=sev,
            check="port",
            title=f"Port {p.port}/{p.service} open",
            detail=p.note or f"Port {p.port} ({p.service}) is open",
            hardening=hardening,
            port=p.port,
        ))
    return findings


def _findings_from_upnp(result: UPnPResult) -> list[Finding]:
    if not result.upnp_enabled:
        return []

    findings: list[Finding] = []
    sev = result.risk

    if result.wan_exposed:
        findings.append(Finding(
            severity="CRITICAL",
            check="upnp",
            title="UPnP exposed to WAN",
            detail=result.note,
            hardening=_HARDENING["upnp:wan_exposed"],
        ))
    elif result.port_mappings:
        active = [m for m in result.port_mappings if m.enabled]
        detail = result.note
        if not detail:
            ports_str = ", ".join(f"{m.external_port}/{m.protocol}" for m in active[:5])
            detail = f"{len(active)} active UPnP mapping(s): {ports_str}"
        findings.append(Finding(
            severity="HIGH",
            check="upnp",
            title=f"UPnP: {len(active)} active port mapping(s)",
            detail=detail,
            hardening=_HARDENING["upnp:mappings"],
        ))
    else:
        findings.append(Finding(
            severity="MEDIUM",
            check="upnp",
            title="UPnP enabled (no active mappings)",
            detail="UPnP IGD is enabled but no port mappings are active",
            hardening=_HARDENING["upnp:enabled"],
        ))

    return findings


def _findings_from_creds(result: CredResult) -> list[Finding]:
    findings: list[Finding] = []

    if result.http_weak_cred_found and result.ssh_weak_cred_found:
        findings.append(Finding(
            severity="CRITICAL",
            check="creds",
            title="Default creds: HTTP + SSH",
            detail=(
                f"Default credentials work on HTTP (user: {result.http_username}) "
                f"and SSH (user: {result.ssh_username})"
            ),
            hardening=_HARDENING["cred:both"],
        ))
    else:
        if result.http_weak_cred_found:
            findings.append(Finding(
                severity="CRITICAL",
                check="creds",
                title="Default HTTP admin credential",
                detail=f"Default HTTP credential works (user: {result.http_username})",
                hardening=_HARDENING["cred:http"],
            ))
        if result.ssh_weak_cred_found:
            findings.append(Finding(
                severity="CRITICAL",
                check="creds",
                title="Default SSH credential",
                detail=f"Default SSH credential works (user: {result.ssh_username})",
                hardening=_HARDENING["cred:ssh"],
            ))

    return findings


def _findings_from_cve(cve_findings: list[CVEFinding]) -> list[Finding]:
    findings: list[Finding] = []
    for c in cve_findings:
        qualifier = "" if c.version_confirmed else " (version unconfirmed -- may apply)"
        patch = "patch available" if c.patch_available else "no patch"
        findings.append(Finding(
            severity=c.severity,
            check="cve",
            title=f"{c.cve_id} (CVSS {c.cvss_v3})",
            detail=f"{c.description}{qualifier}",
            hardening=c.remediation,
        ))
    return findings


# ---------------------------------------------------------------------------
# Correlation: avoid double-counting related findings
# ---------------------------------------------------------------------------

def _correlate(findings: list[Finding]) -> list[Finding]:
    """
    Mark correlated findings so the scorer doesn't inflate the total.

    Rules:
      - "HTTP weak cred" subsumes "HTTP port open" — the cred finding
        is the real risk, the open port is a prerequisite not an
        independent finding.  We keep both but the port finding's
        points are zeroed via correlation.
      - Same logic for SSH cred + port 22 open.
    """
    cred_http = any(
        f.check == "creds" and "HTTP" in f.title for f in findings
    )
    cred_ssh = any(
        f.check == "creds" and "SSH" in f.title for f in findings
    )

    for f in findings:
        if f.check == "port" and f.port == 80 and cred_http:
            f.correlated_with = "creds:http"
        elif f.check == "port" and f.port == 22 and cred_ssh:
            f.correlated_with = "creds:ssh"

    return findings


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------

def _score(findings: list[Finding]) -> int:
    total = 0
    for f in findings:
        # Correlated findings don't add independent points
        if f.correlated_with:
            continue
        total += _SEVERITY_POINTS.get(f.severity, 0)
    return min(total, 100)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def build_host_report(
    host: DiscoveredHost,
    port_result: Optional[PortScanResult] = None,
    upnp_result: Optional[UPnPResult] = None,
    cred_result: Optional[CredResult] = None,
) -> HostReport:
    """Build a scored report for a single host from all check results."""
    findings: list[Finding] = []

    if port_result:
        findings.extend(_findings_from_ports(port_result))
    if upnp_result:
        findings.extend(_findings_from_upnp(upnp_result))
    if cred_result:
        findings.extend(_findings_from_creds(cred_result))

    cve_findings = check_cve(
        vendor_slug=host.vendor_slug,
        firmware_version=host.firmware_version,
        fingerprint_string=host.fingerprint_vendor,
    )
    if cve_findings:
        findings.extend(_findings_from_cve(cve_findings))

    findings = _correlate(findings)

    # Sort: CRITICAL first, then HIGH, etc.
    findings.sort(key=lambda f: _SEVERITY_ORDER.get(f.severity, 99))

    score = _score(findings)

    return HostReport(
        ip=host.ip,
        hostname=host.hostname,
        is_gateway=host.is_gateway,
        fingerprint_vendor=host.fingerprint_vendor,
        firmware_raw=host.firmware_raw,
        score=score,
        findings=findings,
    )


def build_scan_report(
    hosts: list[DiscoveredHost],
    port_results: dict[str, PortScanResult],
    upnp_results: dict[str, UPnPResult],
    cred_results: dict[str, CredResult],
) -> ScanReport:
    """Build the full scan report across all hosts."""
    report = ScanReport()
    for host in hosts:
        hr = build_host_report(
            host,
            port_result=port_results.get(host.ip),
            upnp_result=upnp_results.get(host.ip),
            cred_result=cred_results.get(host.ip),
        )
        report.hosts.append(hr)

    # Sort hosts by score descending (riskiest first)
    report.hosts.sort(key=lambda h: -h.score)
    return report
