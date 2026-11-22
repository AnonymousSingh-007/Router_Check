import typer

app = typer.Typer(help="Router Check – automated router security auditing.")


@app.command()
def scan(target: str = typer.Argument("auto", help="Router IP or 'auto' to discover")):
    """Run a full security scan against a router."""
    typer.echo(f"Scanning {target}...")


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
