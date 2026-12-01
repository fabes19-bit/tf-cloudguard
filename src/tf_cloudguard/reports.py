from __future__ import annotations

import html
import json
from typing import Any

from tf_cloudguard.compliance import ComplianceReport, RULE_COMPLIANCE_MAP
from tf_cloudguard.models import ScanReport, Severity, TopologyReport

SARIF_SCHEMA_URL = "https://json.schemastore.org/sarif-2.1.0.json"


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def generate_sarif_dict(scan_report: ScanReport) -> dict[str, Any]:
    """Build a SARIF 2.1.0 compliant dictionary for GitHub Code Scanning / CI."""
    rules_meta = []
    for rule_id, mapping in sorted(RULE_COMPLIANCE_MAP.items()):
        rules_meta.append(
            {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": mapping.control_objective},
                "properties": {
                    "tags": mapping.cis_aws + mapping.soc2 + mapping.nist_800_53,
                },
            }
        )

    results = []
    for f in scan_report.findings:
        mapping = RULE_COMPLIANCE_MAP.get(f.rule_id)
        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f"{f.title}: {f.description}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
                "properties": {
                    "severity": f.severity.value,
                    "resource_address": f.resource_address,
                    "cis_aws": mapping.cis_aws if mapping else [],
                    "soc2": mapping.soc2 if mapping else [],
                    "nist_800_53": mapping.nist_800_53 if mapping else [],
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "tf-cloudguard",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/fabes19-bit/tf-cloudguard",
                        "rules": rules_meta,
                    }
                },
                "results": results,
            }
        ],
    }


def generate_sarif_json(scan_report: ScanReport) -> str:
    return json.dumps(generate_sarif_dict(scan_report), indent=2)


def generate_markdown_report(
    scan_report: ScanReport,
    topology_report: TopologyReport,
    compliance_report: ComplianceReport,
) -> str:
    counts = scan_report.counts_by_severity
    lines: list[str] = [
        "# tf-cloudguard Security & Compliance Audit Report",
        "",
        f"- **Target:** `{scan_report.target}`",
        f"- **Files Scanned:** {len(scan_report.files_scanned)}",
        f"- **Resources Parsed:** {scan_report.resource_count}",
        f"- **Overall Exposure Risk Score:** {topology_report.overall_risk_score}/100",
        f"- **Compliance Control Pass Rate:** {compliance_report.pass_rate_pct}% "
        f"({compliance_report.passed_controls}/{compliance_report.total_controls})",
        "",
        "## Severity Breakdown",
        "",
        "| CRITICAL | HIGH | MEDIUM | LOW | Total |",
        "|---:|---:|---:|---:|---:|",
        f"| {counts['CRITICAL']} | {counts['HIGH']} | {counts['MEDIUM']} | {counts['LOW']} | {len(scan_report.findings)} |",
        "",
        "## Compliance Mapping (CIS AWS / SOC 2 / NIST 800-53)",
        "",
        "| Framework | Control | Status | Findings | Violating Rules |",
        "|---|---|---|---:|---|",
    ]

    for fw_name, ctrls in compliance_report.frameworks.items():
        for c in ctrls:
            rules_str = ", ".join(c.violating_rules) if c.violating_rules else "-"
            lines.append(
                f"| {fw_name} | `{c.control_id}` | **{c.status}** | {c.finding_count} | {rules_str} |"
            )

    lines.extend(["", "## Static Posture Findings", ""])
    if not scan_report.findings:
        lines.append("No static posture findings detected.")
    else:
        lines.extend(
            [
                "| Rule | Severity | Resource | Line | Description |",
                "|---|---|---|---:|---|",
            ]
        )
        for f in scan_report.findings:
            desc = f.description.replace("|", "\\|")
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.value}** | `{f.resource_address}` | {f.line} | {desc} |"
            )

    lines.extend(["", "## Network Exposure Paths", ""])
    if not topology_report.exposure_paths:
        lines.append("No critical internet-exposed attack paths detected.")
    else:
        lines.extend(
            [
                "| Severity | Blast Score | Target | Ports | Path |",
                "|---|---:|---|---|---|",
            ]
        )
        for ep in topology_report.exposure_paths:
            ports = ", ".join(ep.exposed_ports) or "direct"
            lines.append(
                f"| **{ep.severity.value}** | {ep.blast_radius_score} | `{ep.target_resource}` | {ports} | `{' -> '.join(ep.path)}` |"
            )

    lines.extend(
        [
            "",
            "## Exposure Topology Diagram",
            "",
            "```mermaid",
            topology_report.mermaid_diagram,
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def generate_html_report(
    scan_report: ScanReport,
    topology_report: TopologyReport,
    compliance_report: ComplianceReport,
) -> str:
    """Render a self-contained HTML5 security & compliance audit report."""
    counts = scan_report.counts_by_severity
    esc = html.escape

    finding_rows = []
    for f in scan_report.findings:
        sev_cls = f.severity.value.lower()
        mapping = RULE_COMPLIANCE_MAP.get(f.rule_id)
        ctrls = (
            ", ".join(mapping.cis_aws[:1] + mapping.soc2[:1] + mapping.nist_800_53[:1])
            if mapping
            else "-"
        )
        finding_rows.append(
            f"<tr>"
            f"<td><code>{esc(f.rule_id)}</code></td>"
            f"<td><span class='badge badge-{sev_cls}'>{esc(f.severity.value)}</span></td>"
            f"<td><code>{esc(f.resource_address)}</code></td>"
            f"<td>{f.line}</td>"
            f"<td>{esc(ctrls)}</td>"
            f"<td>{esc(f.description)}</td>"
            f"</tr>"
        )

    compliance_rows = []
    for fw_name, ctrls in compliance_report.frameworks.items():
        for c in ctrls:
            st_cls = "pass" if c.status == "PASS" else "fail"
            compliance_rows.append(
                f"<tr>"
                f"<td>{esc(fw_name)}</td>"
                f"<td><code>{esc(c.control_id)}</code></td>"
                f"<td><span class='badge badge-{st_cls}'>{esc(c.status)}</span></td>"
                f"<td>{c.finding_count}</td>"
                f"<td>{esc(', '.join(c.violating_rules) or '-')}</td>"
                f"</tr>"
            )

    exposure_rows = []
    for ep in topology_report.exposure_paths:
        sev_cls = ep.severity.value.lower()
        exposure_rows.append(
            f"<tr>"
            f"<td><span class='badge badge-{sev_cls}'>{esc(ep.severity.value)}</span></td>"
            f"<td>{ep.blast_radius_score}/100</td>"
            f"<td><code>{esc(ep.target_resource)}</code></td>"
            f"<td>{esc(', '.join(ep.exposed_ports) or 'direct')}</td>"
            f"<td><code>{esc(' -> '.join(ep.path))}</code></td>"
            f"</tr>"
        )

    findings_table = (
        "<table><thead><tr><th>Rule</th><th>Severity</th><th>Resource</th><th>Line</th><th>Controls</th><th>Description</th></tr></thead>"
        f"<tbody>{''.join(finding_rows)}</tbody></table>"
        if finding_rows
        else "<p class='empty'>No static posture findings detected.</p>"
    )

    exposure_table = (
        "<table><thead><tr><th>Severity</th><th>Blast Score</th><th>Target</th><th>Ports</th><th>Attack Path</th></tr></thead>"
        f"<tbody>{''.join(exposure_rows)}</tbody></table>"
        if exposure_rows
        else "<p class='empty'>No critical internet-exposed attack paths detected.</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>tf-cloudguard Security &amp; Compliance Audit Report</title>
  <style>
    :root {{
      --bg: #0b1120;
      --card: #111827;
      --border: #1f2937;
      --text: #e5e7eb;
      --muted: #9ca3af;
      --critical: #ef4444;
      --high: #f97316;
      --medium: #eab308;
      --low: #06b6d4;
      --pass: #10b981;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 2rem; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg); color: var(--text); line-height: 1.5;
    }}
    .container {{ max-width: 1200px; margin: 0 auto; }}
    h1, h2 {{ margin: 0 0 0.75rem 0; }}
    h2 {{ margin-top: 2rem; font-size: 1.25rem; border-bottom: 1px solid var(--border); padding-bottom: 0.4rem; }}
    .meta {{ color: var(--muted); margin-bottom: 1.5rem; font-size: 0.95rem; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
    .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem; }}
    .kpi .label {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; }}
    .kpi .value {{ font-size: 1.6rem; font-weight: 700; margin-top: 0.25rem; }}
    table {{ width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; margin-top: 0.75rem; }}
    th, td {{ text-align: left; padding: 0.65rem 0.8rem; border-bottom: 1px solid var(--border); font-size: 0.9rem; vertical-align: top; }}
    th {{ background: #161f32; color: #cbd5e1; font-weight: 600; }}
    code {{ background: #1e293b; padding: 0.15rem 0.35rem; border-radius: 4px; font-size: 0.85em; }}
    pre {{ background: var(--card); border: 1px solid var(--border); padding: 1rem; border-radius: 8px; overflow-x: auto; font-size: 0.85rem; }}
    .badge {{ display: inline-block; padding: 0.15rem 0.5rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }}
    .badge-critical {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
    .badge-high {{ background: rgba(249,115,22,0.2); color: #fdba74; }}
    .badge-medium {{ background: rgba(234,179,8,0.2); color: #fde047; }}
    .badge-low {{ background: rgba(6,182,212,0.2); color: #67e8f9; }}
    .badge-pass {{ background: rgba(16,185,129,0.2); color: #6ee7b7; }}
    .badge-fail {{ background: rgba(239,68,68,0.2); color: #fca5a5; }}
    .empty {{ color: var(--pass); background: var(--card); padding: 1rem; border: 1px solid var(--border); border-radius: 8px; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>tf-cloudguard Security &amp; Compliance Audit Report</h1>
    <div class="meta">
      Target: <code>{esc(scan_report.target)}</code> &middot;
      Files: {len(scan_report.files_scanned)} &middot;
      Resources: {scan_report.resource_count}
    </div>
    <div class="grid">
      <div class="kpi"><div class="label">Critical</div><div class="value" style="color:var(--critical)">{counts['CRITICAL']}</div></div>
      <div class="kpi"><div class="label">High</div><div class="value" style="color:var(--high)">{counts['HIGH']}</div></div>
      <div class="kpi"><div class="label">Medium</div><div class="value" style="color:var(--medium)">{counts['MEDIUM']}</div></div>
      <div class="kpi"><div class="label">Exposure Risk</div><div class="value">{topology_report.overall_risk_score}/100</div></div>
      <div class="kpi"><div class="label">Compliance Pass</div><div class="value" style="color:var(--pass)">{compliance_report.pass_rate_pct}%</div></div>
    </div>

    <h2>Static Posture Findings ({len(scan_report.findings)})</h2>
    {findings_table}

    <h2>Network Exposure &amp; Blast-Radius Paths ({len(topology_report.exposure_paths)})</h2>
    {exposure_table}

    <h2>Compliance Controls (CIS AWS / SOC 2 / NIST 800-53)</h2>
    <table>
      <thead><tr><th>Framework</th><th>Control</th><th>Status</th><th>Findings</th><th>Violating Rules</th></tr></thead>
      <tbody>{''.join(compliance_rows)}</tbody>
    </table>

    <h2>Mermaid Exposure Topology</h2>
    <pre><code>{esc(topology_report.mermaid_diagram)}</code></pre>
  </div>
</body>
</html>
"""
