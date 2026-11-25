import asyncio
import json
import logging
import sys
from dataclasses import asdict

import typer
from rich.console import Console
from rich.table import Table

from router_check.checks.ports import Risk, scan_ports_async
from router_check.checks.upnp import check_upnp_async, UPnPResult
from router_check.discovery.discover import DEFAULT_TIMEOUT, run_discovery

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
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format="%(levelname)-8s %(name)s: %(message)s",
        stream=sys.stderr,
    )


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

    if json_out:
        out = []
        for h in hosts:
            d = asdict(h)
            pr = port_results.get(h.ip)
            if pr:
                d["open_ports"] = [asdict(p) for p in pr.open_ports]
            ur = upnp_results.get(h.ip)
            if ur:
                d["upnp"] = asdict(ur)
            out.append(d)
        typer.echo(json.dumps(out, indent=2, default=str))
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


_RISK_STR_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "green",
    "INFO": "dim",
}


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


if __name__ == "__main__":
    app()
