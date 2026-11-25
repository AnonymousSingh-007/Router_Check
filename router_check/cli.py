import json
import logging
import sys

import typer
from rich.console import Console
from rich.table import Table

from router_check.discovery.discover import DEFAULT_TIMEOUT, run_discovery

app = typer.Typer(help="Router Check – automated router security auditing.")
console = Console()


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
    """Discover the gateway and scan the local subnet."""
    _configure_logging(verbose)

    with console.status("[bold green]Discovering hosts…"):
        hosts = run_discovery(target, timeout=timeout)

    if not hosts or hosts[0].ip == "unknown":
        console.print("[bold red]Could not detect a gateway.[/]")
        if hosts and hosts[0].errors:
            console.print("[yellow]Fallback chain:[/]")
            for err in hosts[0].errors:
                console.print(f"  • {err}")
        raise typer.Exit(1)

    if json_out:
        from dataclasses import asdict
        typer.echo(json.dumps([asdict(h) for h in hosts], indent=2))
        raise typer.Exit(0)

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
    console.print(f"\n[green]{len(hosts)}[/] host(s) found.")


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
