import asyncio
import json
import logging
import sys
from dataclasses import asdict

import typer
from rich.console import Console
from rich.table import Table

from pathlib import Path

from router_check.checks.creds import CredResult, check_creds_async
from router_check.checks.ports import Risk, scan_ports_async
from router_check.checks.upnp import check_upnp_async, UPnPResult
from router_check.discovery.discover import DEFAULT_TIMEOUT, run_discovery
from router_check.report.risk import build_scan_report, ScanReport

app = typer.Typer(help="Router Check - automated router security auditing.")
console = Console()

_RISK_STYLE = {
    Risk.CRITICAL: "bold red",
    Risk.HIGH: "red",
    Risk.MEDIUM: "yellow",
    Risk.LOW: "green",
    Risk.INFO: "dim",
}


def _configure_logging(verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)-8s %(name)s: %(message)s",
        stream=sys.stderr,
    )
    # Our own loggers at INFO even in non-verbose mode
    for name in ("router_check",):
        logging.getLogger(name).setLevel(logging.DEBUG if verbose else logging.INFO)
    # Suppress noisy third-party loggers unless verbose
    if not verbose:
        for name in ("httpx", "httpcore", "paramiko"):
            logging.getLogger(name).setLevel(logging.WARNING)


@app.command()
def scan(
    target: str = typer.Argument("auto", help="Router IP or 'auto' to discover gateway"),
    timeout: float = typer.Option(
        DEFAULT_TIMEOUT, "--timeout", "-t", min=1.0,
        help="Global timeout in seconds for each network probe",
    ),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show debug output"),
    json_out: bool = typer.Option(False, "--json", help="Output raw JSON instead of table"),
):
    """Discover the gateway, scan the subnet, and port-scan discovered hosts."""
    _configure_logging(verbose)

    with console.status("[bold green]Discovering hosts..."):
        hosts = run_discovery(target, timeout=timeout)

    if not hosts or hosts[0].ip == "unknown":
        console.print("[bold red]Could not detect a gateway.[/]")
        if hosts and hosts[0].errors:
            console.print("[yellow]Fallback chain:[/]")
            for err in hosts[0].errors:
                console.print(f"  - {err}")
        raise typer.Exit(1)

    # --- Port scan + UPnP on every discovered host ---
    with console.status("[bold green]Port scanning + UPnP check..."):
        port_results, upnp_results = asyncio.run(
            _scan_all_hosts_and_upnp(hosts, timeout)
        )

    # --- Credential check on hosts with HTTP or SSH ---
    cred_results: dict[str, CredResult] = {}
    cred_targets = []
    for h in hosts:
        pr = port_results.get(h.ip)
        ssh_open = pr and any(p.port == 22 and p.open for p in pr.ports) if pr else False
        if h.banner_port or ssh_open:
            vendor = h.vendor or h.fingerprint_vendor
            cred_targets.append((h.ip, h.banner_port, ssh_open, vendor))

    if cred_targets:
        with console.status("[bold green]Testing default credentials..."):
            cred_results = asyncio.run(_check_all_creds(cred_targets, timeout))

    # --- Build risk report ---
    report = build_scan_report(hosts, port_results, upnp_results, cred_results)

    if json_out:
        typer.echo(json.dumps(report.to_dict(), indent=2, default=str))
        raise typer.Exit(0)

    # --- Discovery table ---
    table = Table(title="Discovered Hosts", show_lines=True)
    table.add_column("IP", style="cyan")
    table.add_column("MAC")
    table.add_column("Vendor (OUI)", style="magenta")
    table.add_column("Hostname")
    table.add_column("GW", justify="center")
    table.add_column("HTTP Banner")
    table.add_column("Fingerprint", style="green")
    table.add_column("Firmware")
    table.add_column("Method", style="dim")

    for h in hosts:
        table.add_row(
            h.ip,
            h.mac or "-",
            h.vendor or "-",
            h.hostname or "-",
            "Y" if h.is_gateway else "",
            h.http_banner or "-",
            h.fingerprint_vendor or "-",
            h.firmware_raw or "-",
            h.discovery_method,
        )

    console.print(table)
    console.print(f"\n[green]{len(hosts)}[/] host(s) found.\n")

    # --- Port scan results ---
    _print_port_results(port_results)

    # --- UPnP results ---
    _print_upnp_results(upnp_results)

    # --- Credential results ---
    _print_cred_results(cred_results)

    # --- Risk report ---
    _print_risk_report(report)

    # --- Write report.json ---
    out_path = Path("report.json")
    out_path.write_text(json.dumps(report.to_dict(), indent=2, default=str), encoding="utf-8")
    console.print(f"\n[dim]Report written to {out_path.resolve()}[/dim]")


async def _check_all_creds(targets, timeout):
    """Test creds sequentially per host (rate-limited internally)."""
    results = {}
    for ip, http_port, ssh_open, vendor in targets:
        results[ip] = await check_creds_async(
            ip, http_port=http_port, ssh_open=ssh_open,
            vendor=vendor, timeout=min(timeout, 3.0),
        )
    return results


async def _scan_all_hosts_and_upnp(hosts, timeout):
    # Port scan all hosts concurrently
    port_tasks = {
        h.ip: scan_ports_async(h.ip, is_gateway=h.is_gateway, timeout=timeout)
        for h in hosts
    }
    # UPnP check only on gateways
    upnp_tasks = {
        h.ip: check_upnp_async(h.ip, timeout=timeout)
        for h in hosts if h.is_gateway
    }

    port_results = {}
    for ip, coro in port_tasks.items():
        port_results[ip] = await coro

    upnp_results = {}
    for ip, coro in upnp_tasks.items():
        upnp_results[ip] = await coro

    return port_results, upnp_results


_RISK_STR_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "INFO": "dim",
}


def _print_port_results(port_results):
    has_findings = False
    for ip, result in port_results.items():
        open_ports = result.open_ports
        if not open_ports:
            continue
        has_findings = True
        label = f"Port Scan: {ip}"
        if result.is_gateway:
            label += " (gateway)"
        table = Table(title=label, show_lines=True)
        table.add_column("Port", style="cyan", justify="right")
        table.add_column("Service")
        table.add_column("Risk")
        table.add_column("Banner")
        table.add_column("Note")

        for p in sorted(open_ports, key=lambda x: x.port):
            style = _RISK_STYLE.get(p.risk, "")
            table.add_row(
                str(p.port),
                p.service,
                f"[{style}]{p.risk.value}[/{style}]",
                (p.banner or "-")[:80],
                p.note or "-",
            )

        console.print(table)

    if not has_findings:
        console.print("[green]No open management ports found.[/]")


def _print_risk_report(report: ScanReport) -> None:
    console.print("\n[bold]--- Risk Report ---[/bold]")
    summary = report.to_dict()["summary"]
    console.print(
        f"Hosts scanned: {summary['hosts_scanned']}  |  "
        f"Worst score: [bold]{summary['worst_score']}[/bold]/100  |  "
        f"CRITICAL: {summary['total_critical']}  "
        f"HIGH: {summary['total_high']}"
    )

    for hr in report.hosts:
        if not hr.findings:
            continue

        label = f"{hr.ip}"
        if hr.is_gateway:
            label += " (gateway)"
        if hr.fingerprint_vendor:
            label += f" [{hr.fingerprint_vendor}]"

        score_style = "bold red" if hr.score >= 50 else "yellow" if hr.score >= 15 else "green"
        console.print(f"\n[{score_style}]Score: {hr.score}/100[/{score_style}]  {label}")

        ftbl = Table(show_lines=False, box=None, padding=(0, 1))
        ftbl.add_column("Sev", style="bold", width=9)
        ftbl.add_column("Finding")
        ftbl.add_column("Detail", ratio=2)

        for f in hr.findings:
            sev_style = _RISK_STR_STYLE.get(f.severity, "dim")
            corr = " (correlated)" if f.correlated_with else ""
            ftbl.add_row(
                f"[{sev_style}]{f.severity}[/{sev_style}]",
                f.title,
                f.detail + corr,
            )

        console.print(ftbl)

    hardening_items = []
    for hr in report.hosts:
        for f in hr.findings:
            if f.severity in ("CRITICAL", "HIGH") and f.hardening:
                hardening_items.append((hr.ip, f.severity, f.title, f.hardening))

    if hardening_items:
        console.print("\n[bold]--- Hardening Recommendations ---[/bold]")
        for ip, sev, title, fix in hardening_items:
            sev_style = _RISK_STR_STYLE.get(sev, "dim")
            console.print(f"  [{sev_style}]{sev}[/{sev_style}] {ip}: {title} -> {fix}")


def _print_upnp_results(upnp_results: dict[str, UPnPResult]):
    for ip, result in upnp_results.items():
        style = _RISK_STR_STYLE.get(result.risk, "dim")
        console.print(f"\nUPnP Check: {ip}")
        console.print(f"  Status:      [{style}]{result.risk}[/{style}]")
        console.print(f"  UPnP:        {'enabled' if result.upnp_enabled else 'not detected'}")
        if result.igd_found:
            console.print(f"  IGD:         found ({result.service_type})")
        if result.external_ip:
            console.print(f"  External IP: {result.external_ip}")
        if result.wan_exposed:
            console.print(f"  [bold red]WAN exposed: YES[/bold red]")
        if result.note:
            console.print(f"  Note:        {result.note}")

        if result.port_mappings:
            tbl = Table(title=f"UPnP Port Mappings ({ip})", show_lines=True)
            tbl.add_column("Ext Port", style="cyan", justify="right")
            tbl.add_column("Proto")
            tbl.add_column("Int Client")
            tbl.add_column("Int Port", justify="right")
            tbl.add_column("Enabled", justify="center")
            tbl.add_column("Description")
            for m in result.port_mappings:
                tbl.add_row(
                    str(m.external_port),
                    m.protocol,
                    m.internal_client,
                    str(m.internal_port),
                    "Y" if m.enabled else "N",
                    m.description or "-",
                )
            console.print(tbl)

        if result.errors:
            for err in result.errors:
                console.print(f"  [dim]Error: {err}[/dim]")


def _print_cred_results(cred_results: dict[str, CredResult]):
    for ip, result in cred_results.items():
        style = _RISK_STR_STYLE.get(result.risk, "dim")
        console.print(f"\nCredential Check: {ip}")
        console.print(f"  Risk:           [{style}]{result.risk}[/{style}]")
        if result.http_weak_cred_found:
            console.print(f"  [bold red]HTTP weak cred:  YES (user: {result.http_username})[/bold red]")
        else:
            console.print(f"  HTTP weak cred: no ({result.http_attempts} attempts)")
        if result.ssh_weak_cred_found:
            console.print(f"  [bold red]SSH weak cred:   YES (user: {result.ssh_username})[/bold red]")
        elif result.ssh_attempts > 0:
            console.print(f"  SSH weak cred:  no ({result.ssh_attempts} attempts)")
        if result.note:
            console.print(f"  Note:           {result.note}")
        if result.errors:
            for err in result.errors:
                console.print(f"  [dim]Error: {err}[/dim]")


@app.command()
def creds(
    target: str = typer.Argument(..., help="IP address to test"),
    port: int = typer.Option(80, "--port", "-p", help="HTTP admin port"),
    ssh: bool = typer.Option(False, "--ssh", help="Also test SSH (port 22)"),
    vendor: str = typer.Option(None, "--vendor", help="Vendor name for targeted cred list"),
    timeout: float = typer.Option(3.0, "--timeout", "-t", min=1.0),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    json_out: bool = typer.Option(False, "--json"),
):
    """Test default/weak credentials on a host."""
    _configure_logging(verbose)

    with console.status(f"[bold green]Testing credentials on {target}..."):
        result = asyncio.run(check_creds_async(
            target, http_port=port, ssh_open=ssh,
            vendor=vendor, timeout=timeout,
        ))

    if json_out:
        typer.echo(json.dumps(asdict(result), indent=2, default=str))
        raise typer.Exit(0)

    _print_cred_results({target: result})


@app.command()
def upnp(
    target: str = typer.Argument("192.168.1.1", help="Gateway IP to check"),
    timeout: float = typer.Option(5.0, "--timeout", "-t", min=1.0),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    json_out: bool = typer.Option(False, "--json"),
):
    """Check UPnP/IGD exposure on a gateway."""
    _configure_logging(verbose)

    with console.status(f"[bold green]Checking UPnP on {target}..."):
        result = asyncio.run(check_upnp_async(target, timeout=timeout))

    if json_out:
        typer.echo(json.dumps(asdict(result), indent=2, default=str))
        raise typer.Exit(0)

    _print_upnp_results({target: result})


@app.command()
def portscan(
    target: str = typer.Argument(..., help="IP address to scan"),
    timeout: float = typer.Option(5.0, "--timeout", "-t", min=1.0),
    gateway: bool = typer.Option(False, "--gateway", "-g", help="Classify as gateway (upgrades risk on alt-HTTP ports)"),
    verbose: bool = typer.Option(False, "--verbose", "-v"),
    json_out: bool = typer.Option(False, "--json"),
):
    """Port scan a single host."""
    _configure_logging(verbose)

    with console.status(f"[bold green]Scanning {target}..."):
        result = asyncio.run(scan_ports_async(target, is_gateway=gateway, timeout=timeout))

    if json_out:
        typer.echo(json.dumps(asdict(result), indent=2, default=str))
        raise typer.Exit(0)

    _print_port_results({target: result})


@app.command()
def report(format: str = typer.Option("terminal", help="Output format: terminal or html")):
    """Generate a report from the last scan."""
    typer.echo(f"Generating {format} report...")


@app.command()
def harden(push: bool = typer.Option(False, help="Push fixes via SSH")):
    """Show or apply hardening recommendations."""
    typer.echo("Generating hardening playbook...")


@app.command()
def monitor(interval: int = typer.Option(3600, help="Re-scan interval in seconds")):
    """Schedule recurring drift-detection scans."""
    typer.echo(f"Monitoring every {interval}s...")


@app.command(name="update-oui")
def update_oui():
    """Download the IEEE OUI registry and rebuild data/oui.json."""
    from router_check.discovery.oui import download_and_build_oui_json

    _configure_logging(verbose=False)
    try:
        path = download_and_build_oui_json()
        console.print(f"[green]OUI database updated:[/] {path}")
    except Exception as exc:
        console.print(f"[bold red]Failed to update OUI database:[/] {exc}")
        raise typer.Exit(1)


if __name__ == "__main__":
    app()
