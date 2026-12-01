import json
from pathlib import Path
from typer.testing import CliRunner

from tf_cloudguard.cli import app
from tf_cloudguard.compliance import build_compliance_report, evaluate_fail_gate
from tf_cloudguard.models import ScanReport, Severity
from tf_cloudguard.parser import parse_terraform_path
from tf_cloudguard.reports import (
    generate_html_report,
    generate_markdown_report,
    generate_sarif_dict,
)
from tf_cloudguard.rules import evaluate_rules
from tf_cloudguard.topology import build_topology

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
runner = CliRunner()


def test_compliance_mapping_covers_cis_soc2_nist():
    project = parse_terraform_path(EXAMPLES_DIR / "vulnerable_vpc_app.tf")
    findings = evaluate_rules(project)
    comp = build_compliance_report(findings)

    assert "CIS AWS" in comp.frameworks
    assert "SOC 2" in comp.frameworks
    assert "NIST 800-53" in comp.frameworks
    assert comp.failed_controls > 0
    assert comp.pass_rate_pct == 0.0

    hardened_findings = evaluate_rules(parse_terraform_path(EXAMPLES_DIR / "hardened_vpc_app.tf"))
    hardened_comp = build_compliance_report(hardened_findings)
    assert hardened_comp.failed_controls == 0
    assert hardened_comp.pass_rate_pct == 100.0


def test_sarif_markdown_html_report_generation():
    project = parse_terraform_path(EXAMPLES_DIR / "vulnerable_vpc_app.tf")
    findings = evaluate_rules(project)
    scan_report = ScanReport(
        target=project.root_path,
        files_scanned=project.files,
        resource_count=len(project.resources),
        findings=findings,
    )
    topo_report = build_topology(project, findings=findings)
    comp_report = build_compliance_report(findings)

    sarif = generate_sarif_dict(scan_report)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "tf-cloudguard"
    assert len(sarif["runs"][0]["results"]) == len(findings)

    md = generate_markdown_report(scan_report, topo_report, comp_report)
    assert "# tf-cloudguard Security & Compliance Audit Report" in md
    assert "```mermaid" in md
    assert "CIS AWS" in md

    html_doc = generate_html_report(scan_report, topo_report, comp_report)
    assert "<!DOCTYPE html>" in html_doc
    assert "tf-cloudguard Security &amp; Compliance Audit Report" in html_doc
    assert "NIST 800-53" in html_doc


def test_fail_gate_logic():
    project = parse_terraform_path(EXAMPLES_DIR / "vulnerable_vpc_app.tf")
    findings = evaluate_rules(project)
    assert evaluate_fail_gate(findings, "critical") is True
    assert evaluate_fail_gate(findings, "high") is True
    assert evaluate_fail_gate(findings, "none") is False
    assert evaluate_fail_gate([], "low") is False


def test_cli_audit_gate_and_multi_format_output(tmp_path: Path):
    out_dir = tmp_path / "reports"
    res_fail = runner.invoke(
        app,
        [
            "audit",
            str(EXAMPLES_DIR / "vulnerable_vpc_app.tf"),
            "--fail-on",
            "critical",
            "--output-dir",
            str(out_dir),
        ],
    )
    assert res_fail.exit_code == 1
    assert (out_dir / "audit-report.sarif").exists()
    assert (out_dir / "audit-report.md").exists()
    assert (out_dir / "audit-report.html").exists()

    sarif_parsed = json.loads((out_dir / "audit-report.sarif").read_text(encoding="utf-8"))
    assert sarif_parsed["version"] == "2.1.0"

    res_pass = runner.invoke(
        app,
        ["audit", str(EXAMPLES_DIR / "hardened_vpc_app.tf"), "--fail-on", "low"],
    )
    assert res_pass.exit_code == 0
