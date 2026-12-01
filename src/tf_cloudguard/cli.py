from __future__ import annotations

import json
from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from tf_cloudguard.models import Severity
from tf_cloudguard.rules import scan_path
from tf_cloudguard.topology import analyze_topology_path

app = typer.Typer(
    name="tf-cloudguard",
    help="Cloud Infrastructure & IaC Security — Terraform Posture, Exposure Graph & Verified Auto-Patcher.",
    no_args_is_help=True,
)
console = Console()


@app.callback()
def _root() -> None:
    """tf-cloudguard CLI root."""

SEVERITY_COLORS = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
}


@app.command("scan")
def scan_cmd(
    target: Path = typer.Argument(..., help="Path to a .tf file or Terraform directory."),
    output_format: str = typer.Option("table", "--format", "-f", help="Output format: table or json."),
    severity: Severity = typer.Option(Severity.LOW, "--severity", "-s", help="Minimum severity filter."),
) -> None:
    """Scan Terraform HCL files for AWS static security posture violations."""
    report = scan_path(str(target), min_severity=severity)

    if output_format.lower() == "json":
        typer.echo(report.model_dump_json(indent=2))
        return

    counts = report.counts_by_severity
    console.print(
        Panel.fit(
            f"[bold]Target:[/bold] {report.target}\n"
            f"[bold]Files:[/bold] {len(report.files_scanned)} | "
            f"[bold]Resources:[/bold] {report.resource_count} | "
            f"[bold]Findings:[/bold] {len(report.findings)}\n"
            f"[bold red]CRITICAL:[/bold red] {counts['CRITICAL']}  "
            f"[red]HIGH:[/red] {counts['HIGH']}  "
            f"[yellow]MEDIUM:[/yellow] {counts['MEDIUM']}  "
            f"[cyan]LOW:[/cyan] {counts['LOW']}",
            title="tf-cloudguard Static Posture Scan",
            border_style="blue",
        )
    )

    if not report.findings:
        console.print("[bold green]No security posture findings detected.[/bold green]")
        return

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Rule", style="bold")
    table.add_column("Severity")
    table.add_column("Resource")
    table.add_column("Line", justify="right")
    table.add_column("Description")

    for finding in report.findings:
        color = SEVERITY_COLORS.get(finding.severity, "white")
        table.add_row(
            finding.rule_id,
            f"[{color}]{finding.severity.value}[/{color}]",
            finding.resource_address,
            str(finding.line),
            finding.description,
        )
    console.print(table)


@app.command("topology")
def topology_cmd(
    target: Path = typer.Argument(..., help="Path to a .tf file or Terraform directory."),
    output_format: str = typer.Option(
        "table", "--format", "-f", help="Output format: table, json, or mermaid."
    ),
    out: Path | None = typer.Option(
        None, "--out", "-o", help="Optional output file path (e.g. topology.mmd or topology.json)."
    ),
) -> None:
    """Analyze network exposure & blast-radius topology and export Mermaid diagrams."""
    topo = analyze_topology_path(str(target))
    fmt = output_format.lower()

    if fmt == "mermaid":
        if out is not None:
            out.write_text(topo.mermaid_diagram, encoding="utf-8")
            console.print(f"[green]Wrote Mermaid topology diagram to {out}[/green]")
        else:
            typer.echo(topo.mermaid_diagram)
        return

    if fmt == "json":
        payload = topo.model_dump_json(indent=2)
        if out is not None:
            out.write_text(payload, encoding="utf-8")
            console.print(f"[green]Wrote topology JSON to {out}[/green]")
        else:
            typer.echo(payload)
        return

    summary = topo.blast_radius_summary
    console.print(
        Panel.fit(
            f"[bold]Target:[/bold] {topo.target}\n"
            f"[bold]Overall Risk Score:[/bold] {topo.overall_risk_score}/100\n"
            f"[bold]Reachable Nodes:[/bold] {summary.get('reachable_nodes', 0)} | "
            f"[bold red]Critical Paths:[/bold red] {summary.get('critical_paths', 0)} | "
            f"[bold]Exposed Data Stores:[/bold] {summary.get('exposed_data_stores', 0)}",
            title="tf-cloudguard Network Exposure & Blast-Radius Topology",
            border_style="cyan",
        )
    )

    if not topo.exposure_paths:
        console.print("[bold green]No critical internet-exposed attack paths detected.[/bold green]")
    else:
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Severity")
        table.add_column("Blast Score", justify="right")
        table.add_column("Target Asset")
        table.add_column("Ports")
        table.add_column("Attack Path")

        for ep in topo.exposure_paths:
            color = SEVERITY_COLORS.get(ep.severity, "white")
            table.add_row(
                f"[{color}]{ep.severity.value}[/{color}]",
                str(ep.blast_radius_score),
                ep.target_resource,
                ", ".join(ep.exposed_ports) or "direct",
                " -> ".join(ep.path),
            )
        console.print(table)

    if out is not None:
        out.write_text(topo.mermaid_diagram, encoding="utf-8")
        console.print(f"[green]Wrote Mermaid topology diagram to {out}[/green]")

