from __future__ import annotations

from typing import Optional
from pydantic import BaseModel, Field

from tf_cloudguard.models import Finding, Severity


class ControlMapping(BaseModel):
    """Compliance controls mapped to a tf-cloudguard rule."""

    rule_id: str
    cis_aws: list[str]
    soc2: list[str]
    nist_800_53: list[str]
    control_objective: str


RULE_COMPLIANCE_MAP: dict[str, ControlMapping] = {
    "NET-001": ControlMapping(
        rule_id="NET-001",
        cis_aws=["CIS AWS 5.2", "CIS AWS 5.3"],
        soc2=["CC6.6"],
        nist_800_53=["AC-4", "SC-7"],
        control_objective="Restrict network ingress on administrative and database ports from public internet CIDRs.",
    ),
    "STR-001": ControlMapping(
        rule_id="STR-001",
        cis_aws=["CIS AWS 2.1.1", "CIS AWS 2.2.1", "CIS AWS 2.3.1"],
        soc2=["CC6.1", "CC6.7"],
        nist_800_53=["SC-28"],
        control_objective="Enforce encryption at rest for S3 buckets, EBS volumes, and RDS instances.",
    ),
    "STR-002": ControlMapping(
        rule_id="STR-002",
        cis_aws=["CIS AWS 2.1.5"],
        soc2=["CC6.1", "CC6.6"],
        nist_800_53=["AC-3", "AC-6"],
        control_objective="Enforce S3 Block Public Access and prohibit public bucket ACLs.",
    ),
    "DB-001": ControlMapping(
        rule_id="DB-001",
        cis_aws=["CIS AWS 2.3.2"],
        soc2=["CC6.6"],
        nist_800_53=["SC-7", "AC-3"],
        control_objective="Disable public IP accessibility on managed relational database instances.",
    ),
    "LOG-001": ControlMapping(
        rule_id="LOG-001",
        cis_aws=["CIS AWS 3.9", "CIS AWS 2.1.3"],
        soc2=["CC7.2"],
        nist_800_53=["AU-2", "AU-12"],
        control_objective="Enable VPC flow logs, S3 server access logging, and ALB access logs.",
    ),
}


class FrameworkControlStatus(BaseModel):
    framework: str
    control_id: str
    status: str  # PASS | FAIL
    violating_rules: list[str] = Field(default_factory=list)
    finding_count: int = 0


class ComplianceReport(BaseModel):
    """Aggregated CIS AWS / SOC 2 / NIST 800-53 compliance evaluation."""

    total_controls: int
    passed_controls: int
    failed_controls: int
    pass_rate_pct: float
    frameworks: dict[str, list[FrameworkControlStatus]] = Field(default_factory=dict)
    finding_mappings: dict[str, ControlMapping] = Field(default_factory=dict)


def build_compliance_report(findings: list[Finding]) -> ComplianceReport:
    """Map findings to CIS AWS, SOC 2, and NIST 800-53 controls."""
    findings_by_rule: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_rule.setdefault(f.rule_id, []).append(f)

    frameworks: dict[str, list[FrameworkControlStatus]] = {
        "CIS AWS": [],
        "SOC 2": [],
        "NIST 800-53": [],
    }

    control_index: dict[tuple[str, str], dict[str, int]] = {}
    for rule_id, mapping in RULE_COMPLIANCE_MAP.items():
        count = len(findings_by_rule.get(rule_id, []))
        for fw_name, ctrl_list in (
            ("CIS AWS", mapping.cis_aws),
            ("SOC 2", mapping.soc2),
            ("NIST 800-53", mapping.nist_800_53),
        ):
            for ctrl in ctrl_list:
                bucket = control_index.setdefault((fw_name, ctrl), {})
                if count > 0:
                    bucket[rule_id] = count

    total = 0
    passed = 0
    failed = 0
    for (fw_name, ctrl), violations in sorted(control_index.items()):
        total += 1
        finding_count = sum(violations.values())
        status = "FAIL" if finding_count > 0 else "PASS"
        if status == "PASS":
            passed += 1
        else:
            failed += 1
        frameworks[fw_name].append(
            FrameworkControlStatus(
                framework=fw_name,
                control_id=ctrl,
                status=status,
                violating_rules=sorted(violations.keys()),
                finding_count=finding_count,
            )
        )

    pass_rate = round((passed / total) * 100.0, 1) if total else 100.0
    used_mappings = {
        f.rule_id: RULE_COMPLIANCE_MAP[f.rule_id]
        for f in findings
        if f.rule_id in RULE_COMPLIANCE_MAP
    }

    return ComplianceReport(
        total_controls=total,
        passed_controls=passed,
        failed_controls=failed,
        pass_rate_pct=pass_rate,
        frameworks=frameworks,
        finding_mappings=used_mappings,
    )


def evaluate_fail_gate(findings: list[Finding], fail_on: Optional[str]) -> bool:
    """Return True if CI gate should fail based on --fail-on threshold."""
    if not fail_on or fail_on.lower() == "none":
        return False
    threshold = Severity(fail_on.upper())
    return any(f.severity.rank >= threshold.rank for f in findings)
