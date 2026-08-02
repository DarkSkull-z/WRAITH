"""The `wraith` CLI entry point.

Commands:
  scan   — run a recon + fuzz + vuln detection pipeline on one target
  web    — launch the FastAPI dashboard
  recon  — run only the Go recon engine and print its JSON
  fuzz   — run only the Rust fuzzer and print its JSON
  match  — run only the C matcher over a responses file
  doctor — check the local toolchain and binary availability

The CLI is built with Click and uses Rich for terminal output.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from .. import __version__
from ..core.config import ScanConfig, discover, is_private_target
from ..core.pipeline import run_scan
from ..reports.renderers import write_report
from .banner import render_banner

console = Console()


def _progress_handler(live: Live | None = None):
    """Return a progress callback that prints phase events to the console."""

    def handler(event: dict) -> None:
        etype = event.get("type", "")
        phase = event.get("phase", "")
        msg = event.get("message", "")
        if etype in {"phase", "start", "done"} and msg:
            console.log(f"[bold cyan][{phase}][/bold cyan] {msg}")
        elif etype == "hit":
            console.log(f"  [green]hit[/green] {msg}")

    return handler


MODULE_CHOICES = [
    "subdomains", "dns", "axfr", "ports", "fingerprint",
    "dirs", "params", "vhost", "vulns", "headers",
]


@click.group(invoke_without_command=True)
@click.version_option(__version__, prog_name="wraith")
@click.pass_context
def cli(ctx: click.Context) -> None:
    """WRAITH — phantom-grade web recon & vuln detection.

    Authorized security testing only. See SECURITY.md.
    """
    if ctx.invoked_subcommand is None:
        console.print(render_banner())
        console.print("\nRun [bold]wraith --help[/bold] to see available commands.\n")


@cli.command()
@click.argument("target")
@click.option(
    "-m", "--module", "modules", multiple=True, type=click.Choice(MODULE_CHOICES),
    help="Run only these modules (repeatable). Default: all.",
)
@click.option("--confirm-target", is_flag=True, help="Acknowledge you are authorized to test TARGET.")
@click.option("--allow-private", is_flag=True, help="Allow scanning RFC1918/loopback targets.")
@click.option("--threshold", default="LOW", type=click.Choice(["UNVERIFIED", "LOW", "MEDIUM", "HIGH"]),
              help="Minimum confidence label to keep in the report.")
@click.option("-w", "--workers", default=32, type=int, help="Concurrency for engines.")
@click.option("--timeout", default=15.0, type=float, help="Per-request timeout (seconds).")
@click.option("--rate", default=0, type=int, help="Max requests per second (0 = unlimited).")
@click.option("--wordlist-dirs", type=click.Path(exists=True, path_type=Path))
@click.option("--wordlist-params", type=click.Path(exists=True, path_type=Path))
@click.option("--wordlist-subdomains", type=click.Path(exists=True, path_type=Path))
@click.option("--templates", type=click.Path(exists=True, path_type=Path), help="Templates directory for the matcher.")
@click.option("--collaborator", default=None, help="Collaborator host for SSRF callbacks.")
@click.option("-o", "--output", type=click.Path(path_type=Path), help="Write the report to this file.")
@click.option("-f", "--format", "fmt", default="markdown", type=click.Choice(["markdown", "json", "html"]))
@click.option("--nuclei", "use_nuclei", is_flag=True, help="Also run nuclei if installed.")
@click.option("-v", "--verbose", is_flag=True)
def scan(target, modules, confirm_target, allow_private, threshold, workers, timeout, rate,
         wordlist_dirs, wordlist_params, wordlist_subdomains, templates, collaborator, output, fmt,
         use_nuclei, verbose) -> None:
    """Run a full scan pipeline against TARGET (authorized testing only)."""
    if verbose:
        console.print(render_banner())

    if not confirm_target:
        if not click.confirm(
            f"\nDo you have explicit authorization to test [bold]{target}[/bold]?",
            default=False,
        ):
            console.print("[yellow]Aborting — pass --confirm-target to skip this prompt.[/yellow]")
            sys.exit(2)
        confirm_target = True

    if is_private_target(target) and not allow_private:
        console.print(f"[red]Refusing private target {target!r} (use --allow-private to override).[/red]")
        sys.exit(2)

    cfg = ScanConfig(
        target=target,
        modules=list(modules),
        confirm_target=confirm_target,
        allow_private=allow_private,
        threshold=threshold,
        workers=workers,
        timeout=timeout,
        rate=rate,
        wordlist_dirs=wordlist_dirs,
        wordlist_params=wordlist_params,
        wordlist_subdomains=wordlist_subdomains,
        templates=templates,
        collaborator=collaborator,
        output=output,
        output_format=fmt,
        use_nuclei=use_nuclei,
        verbose=verbose,
    )

    console.rule(f"[bold green]scanning {target}[/bold green]")
    report = run_scan(cfg, progress=_progress_handler())

    # console summary
    if report.errors:
        console.print(Panel("\n".join(f"- {e}" for e in report.errors), title="[yellow]errors / warnings[/yellow]"))

    if not report.authorized:
        console.print("[red]Scan was not authorized — no traffic sent.[/red]")
        sys.exit(3)

    table = Table(title=f"Findings ({len(report.findings)})", show_lines=False)
    table.add_column("Sev", style="bold")
    table.add_column("Score")
    table.add_column("Module")
    table.add_column("Finding")
    table.add_column("URL", overflow="fold")
    sev_color = {"critical": "red", "high": "red", "medium": "yellow", "low": "green",
                 "info": "cyan", "unverified": "dim"}
    for f in report.findings:
        table.add_row(
            f.severity.value.upper(),
            str(f.confidence),
            f.module,
            f.title,
            f.url,
            style=sev_color.get(f.severity.value, ""),
        )
    console.print(table)

    if output:
        write_report(report, output, fmt)
        console.print(f"\n[green]Report written to[/green] {output} ({fmt})")
    else:
        # default: print markdown to stdout for piping
        from ..reports.renderers import render_markdown
        console.print("\n[bold]--- report ---[/bold]")
        console.print(render_markdown(report))


@cli.command()
@click.option("--host", default="127.0.0.1")
@click.option("--port", default=8000, type=int)
@click.option("--reload", is_flag=True, help="Enable auto-reload (dev only).")
def web(host, port, reload) -> None:
    """Launch the FastAPI dashboard."""
    console.print(render_banner())
    console.print(f"[green]Starting dashboard at[/green] http://{host}:{port}")
    try:
        import uvicorn
    except ImportError:
        console.print("[red]uvicorn not installed. Run: pip install 'wraith[dev]'[/red]")
        sys.exit(1)
    uvicorn.run(
        "wraith.web.app:app",
        host=host,
        port=port,
        reload=reload,
        log_level="info",
    )


@cli.command()
@click.argument("target")
@click.option("--allow-private", is_flag=True)
@click.pass_context
def recon(ctx, target, allow_private) -> None:
    """Run only the Go recon engine; print raw JSON."""
    from ..core import adapters
    cfg = ScanConfig(target=target, confirm_target=True, allow_private=allow_private,
                     modules=["subdomains", "dns", "ports", "fingerprint"])
    bins = discover()
    if not bins.recon:
        console.print("[red]wraith-recon binary not found.[/red]")
        sys.exit(1)
    r = adapters.run_recon(cfg, bins.recon)
    click.echo(r.model_dump_json(indent=2))


@cli.command()
@click.argument("target")
@click.option("-w", "--wordlist", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--mode", default="dir", type=click.Choice(["dir", "param", "vhost"]))
@click.option("--allow-private", is_flag=True)
def fuzz(target, wordlist, mode, allow_private) -> None:
    """Run only the Rust fuzzer; print raw JSON."""
    from ..core import adapters
    cfg = ScanConfig(target=target, confirm_target=True, allow_private=allow_private,
                     modules=[mode], wordlist_dirs=wordlist, wordlist_params=wordlist)
    bins = discover()
    if not bins.fuzz:
        console.print("[red]wraith-fuzz binary not found.[/red]")
        sys.exit(1)
    r = adapters.run_fuzz(cfg, bins.fuzz, mode)
    click.echo(r.model_dump_json(indent=2))


@cli.command()
@click.option("--templates", type=click.Path(exists=True, path_type=Path), required=True)
@click.option("--responses", type=click.Path(exists=True, path_type=Path), required=True)
def match(templates, responses) -> None:
    """Run only the C matcher; print raw JSON."""
    from ..core import adapters
    cfg = ScanConfig(target="(matcher)", confirm_target=True, templates=templates)
    bins = discover()
    if not bins.match:
        console.print("[red]wraith-match binary not found.[/red]")
        sys.exit(1)
    try:
        objs = json.loads(Path(responses).read_text())
    except json.JSONDecodeError as e:
        console.print(f"[red]invalid responses JSON: {e}[/red]")
        sys.exit(1)
    r = adapters.run_matcher(cfg, bins.match, objs, templates_path=templates)
    click.echo(r.model_dump_json(indent=2))


@cli.command()
def doctor() -> None:
    """Check the local toolchain and binary availability."""
    console.print(render_banner())
    bins = discover()
    table = Table(title="Toolchain check")
    table.add_column("Component")
    table.add_column("Status")
    table.add_column("Path")
    rows = [
        ("wraith-recon (Go)", bins.recon),
        ("wraith-fuzz (Rust)", bins.fuzz),
        ("wraith-match (C)", bins.match),
        ("nuclei (opt)", bins.nuclei),
        ("ffuf (opt)", bins.ffuf),
        ("waybackurls (opt)", bins.waybackurls),
    ]
    for name, path in rows:
        if path:
            table.add_row(name, "[green]found[/green]", path)
        else:
            table.add_row(name, "[red]missing[/red]", "-")
    console.print(table)
    missing = bins.missing_required()
    if missing:
        console.print(f"\n[yellow]Missing required: {', '.join(missing)}[/yellow]")
        console.print("Run [bold]./scripts/build-all.sh[/bold] from the repo root.")
        sys.exit(1)
    console.print("\n[green]All required components are available.[/green]")


if __name__ == "__main__":
    cli()
