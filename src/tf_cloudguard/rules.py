from __future__ import annotations

import re
from typing import Any, Optional

from tf_cloudguard.models import (
    Finding,
    ParsedTerraformProject,
    ScanReport,
    Severity,
    TerraformResource,
)
from tf_cloudguard.parser import parse_hcl_text, parse_terraform_path

SENSITIVE_PORTS: dict[int, str] = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    1521: "Oracle",
    27017: "MongoDB",
    6379: "Redis",
}

PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
PUBLIC_S3_ACLS = {"public-read", "public-read-write", "authenticated-read"}


def extract_resource_ref(value: Any, resource_type: Optional[str] = None) -> Optional[str]:
    """Extract '<type>.<name>' from a Terraform reference string if present."""
    if not isinstance(value, str):
        return None
    pattern = (
        rf"\b({re.escape(resource_type)}\.[A-Za-z0-9_-]+)\b"
        if resource_type
        else r"\b(aws_[a-z0-9_]+\.[A-Za-z0-9_-]+)\b"
    )
    m = re.search(pattern, value)
    return m.group(1) if m else None


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _port_range_hits_sensitive(from_port: Any, to_port: Any, protocol: Any) -> list[str]:
    proto = str(protocol).lower() if protocol is not None else ""
    try:
        fp = int(from_port) if from_port is not None else 0
        tp = int(to_port) if to_port is not None else 0
    except (TypeError, ValueError):
        return []

    if proto in {"-1", "all"} or (fp == 0 and tp == 0) or (fp == 0 and tp >= 65535):
        return ["ALL_PORTS(0-65535)"]

    hits: list[str] = []
    lo, hi = min(fp, tp), max(fp, tp)
    for port, label in SENSITIVE_PORTS.items():
        if lo <= port <= hi:
            hits.append(f"{label}({port})")
    return hits


def _matches_bucket(ref_val: Any, bucket_res: TerraformResource) -> bool:
    if extract_resource_ref(ref_val, "aws_s3_bucket") == bucket_res.address:
        return True
    bucket_name = bucket_res.attributes.get("bucket")
    if isinstance(ref_val, str) and isinstance(bucket_name, str) and ref_val == bucket_name:
        return True
    return False


def _check_net_001(project: ParsedTerraformProject) -> list[Finding]:
    findings: list[Finding] = []

    for sg in project.by_type("aws_security_group"):
        for idx, rule in enumerate(_as_list(sg.attributes.get("ingress"))):
            if not isinstance(rule, dict):
                continue
            cidrs = [str(c) for c in _as_list(rule.get("cidr_blocks"))] + [
                str(c) for c in _as_list(rule.get("ipv6_cidr_blocks"))
            ]
            public_hits = [c for c in cidrs if c in PUBLIC_CIDRS]
            if not public_hits:
                continue

            hits = _port_range_hits_sensitive(
                rule.get("from_port"), rule.get("to_port"), rule.get("protocol")
            )
            if hits:
                findings.append(
                    Finding(
                        rule_id="NET-001",
                        title="Unrestricted Ingress on Sensitive Admin/Database Port",
                        severity=Severity.CRITICAL,
                        resource_address=sg.address,
                        resource_type=sg.resource_type,
                        file_path=sg.file_path,
                        line=sg.start_line,
                        description=(
                            f"Security group {sg.address} ingress rule #{idx + 1} allows public "
                            f"CIDR(s) {', '.join(public_hits)} to sensitive service(s): {', '.join(hits)}."
                        ),
                        remediation_hint=(
                            "Restrict ingress cidr_blocks to a trusted corporate/VPN CIDR or internal "
                            "security_groups instead of 0.0.0.0/0 or ::/0."
                        ),
                        evidence={
                            "cidrs": public_hits,
                            "from_port": rule.get("from_port"),
                            "to_port": rule.get("to_port"),
                            "protocol": rule.get("protocol"),
                            "services": hits,
                        },
                    )
                )

    for sgr in project.by_type("aws_security_group_rule"):
        if str(sgr.attributes.get("type", "")).lower() != "ingress":
            continue
        cidrs = [str(c) for c in _as_list(sgr.attributes.get("cidr_blocks"))] + [
            str(c) for c in _as_list(sgr.attributes.get("ipv6_cidr_blocks"))
        ]
        public_hits = [c for c in cidrs if c in PUBLIC_CIDRS]
        if not public_hits:
            continue
        hits = _port_range_hits_sensitive(
            sgr.attributes.get("from_port"),
            sgr.attributes.get("to_port"),
            sgr.attributes.get("protocol"),
        )
        if hits:
            findings.append(
                Finding(
                    rule_id="NET-001",
                    title="Unrestricted Ingress Rule on Sensitive Admin/Database Port",
                    severity=Severity.CRITICAL,
                    resource_address=sgr.address,
                    resource_type=sgr.resource_type,
                    file_path=sgr.file_path,
                    line=sgr.start_line,
                    description=(
                        f"Security group rule {sgr.address} allows {', '.join(public_hits)} "
                        f"to {', '.join(hits)}."
                    ),
                    remediation_hint=(
                        "Replace 0.0.0.0/0 with a specific internal CIDR or source_security_group_id."
                    ),
                    evidence={"cidrs": public_hits, "services": hits},
                )
            )

    return findings


def _check_str_001(project: ParsedTerraformProject) -> list[Finding]:
    findings: list[Finding] = []
    sse_configs = project.by_type("aws_s3_bucket_server_side_encryption_configuration")

    for bucket in project.by_type("aws_s3_bucket"):
        has_inline_sse = bool(bucket.attributes.get("server_side_encryption_configuration"))
        has_external_sse = any(
            _matches_bucket(cfg.attributes.get("bucket"), bucket)
            and bool(cfg.attributes.get("rule"))
            for cfg in sse_configs
        )
        if not (has_inline_sse or has_external_sse):
            findings.append(
                Finding(
                    rule_id="STR-001",
                    title="S3 Bucket Missing Server-Side Encryption",
                    severity=Severity.HIGH,
                    resource_address=bucket.address,
                    resource_type=bucket.resource_type,
                    file_path=bucket.file_path,
                    line=bucket.start_line,
                    description=(
                        f"S3 bucket {bucket.address} does not configure default server-side "
                        f"encryption (SSE-KMS or AES256)."
                    ),
                    remediation_hint=(
                        "Add an aws_s3_bucket_server_side_encryption_configuration resource "
                        "enforcing aws:kms or AES256."
                    ),
                    evidence={"resource": bucket.address},
                )
            )

    for ebs in project.by_type("aws_ebs_volume"):
        if ebs.attributes.get("encrypted") is not True:
            findings.append(
                Finding(
                    rule_id="STR-001",
                    title="EBS Volume Encryption Disabled",
                    severity=Severity.HIGH,
                    resource_address=ebs.address,
                    resource_type=ebs.resource_type,
                    file_path=ebs.file_path,
                    line=ebs.start_line,
                    description=f"EBS volume {ebs.address} does not have encrypted = true.",
                    remediation_hint="Set encrypted = true (and optionally kms_key_id) on the EBS volume.",
                    evidence={"encrypted": ebs.attributes.get("encrypted")},
                )
            )

    for db in project.by_type("aws_db_instance"):
        if db.attributes.get("storage_encrypted") is not True:
            findings.append(
                Finding(
                    rule_id="STR-001",
                    title="RDS Instance Storage Encryption Disabled",
                    severity=Severity.HIGH,
                    resource_address=db.address,
                    resource_type=db.resource_type,
                    file_path=db.file_path,
                    line=db.start_line,
                    description=f"RDS instance {db.address} does not set storage_encrypted = true.",
                    remediation_hint="Set storage_encrypted = true on aws_db_instance.",
                    evidence={"storage_encrypted": db.attributes.get("storage_encrypted")},
                )
            )

    return findings


def _check_str_002(project: ParsedTerraformProject) -> list[Finding]:
    findings: list[Finding] = []
    pab_resources = project.by_type("aws_s3_bucket_public_access_block")
    acl_resources = project.by_type("aws_s3_bucket_acl")
    required_flags = (
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    )

    for bucket in project.by_type("aws_s3_bucket"):
        inline_acl = str(bucket.attributes.get("acl", "")).lower()
        matching_acls = [
            str(a.attributes.get("acl", "")).lower()
            for a in acl_resources
            if _matches_bucket(a.attributes.get("bucket"), bucket)
        ]
        public_acl_hit = (
            inline_acl if inline_acl in PUBLIC_S3_ACLS else next((a for a in matching_acls if a in PUBLIC_S3_ACLS), None)
        )
        if public_acl_hit:
            findings.append(
                Finding(
                    rule_id="STR-002",
                    title="S3 Bucket Configured With Public ACL",
                    severity=Severity.CRITICAL,
                    resource_address=bucket.address,
                    resource_type=bucket.resource_type,
                    file_path=bucket.file_path,
                    line=bucket.start_line,
                    description=f"S3 bucket {bucket.address} uses public ACL '{public_acl_hit}'.",
                    remediation_hint="Change S3 ACL to 'private' and enable full S3 Public Access Block.",
                    evidence={"acl": public_acl_hit},
                )
            )

        matching_pabs = [
            p for p in pab_resources if _matches_bucket(p.attributes.get("bucket"), bucket)
        ]
        if not matching_pabs:
            findings.append(
                Finding(
                    rule_id="STR-002",
                    title="S3 Bucket Missing Public Access Block",
                    severity=Severity.HIGH,
                    resource_address=bucket.address,
                    resource_type=bucket.resource_type,
                    file_path=bucket.file_path,
                    line=bucket.start_line,
                    description=(
                        f"S3 bucket {bucket.address} has no aws_s3_bucket_public_access_block "
                        f"enforcing public access restrictions."
                    ),
                    remediation_hint=(
                        "Add aws_s3_bucket_public_access_block with block_public_acls, "
                        "block_public_policy, ignore_public_acls, and restrict_public_buckets = true."
                    ),
                    evidence={"missing_public_access_block": True},
                )
            )
        else:
            pab = matching_pabs[0]
            disabled = [f for f in required_flags if pab.attributes.get(f) is not True]
            if disabled:
                findings.append(
                    Finding(
                        rule_id="STR-002",
                        title="Incomplete S3 Bucket Public Access Block",
                        severity=Severity.HIGH,
                        resource_address=pab.address,
                        resource_type=pab.resource_type,
                        file_path=pab.file_path,
                        line=pab.start_line,
                        description=(
                            f"S3 Public Access Block {pab.address} for {bucket.address} does not "
                            f"enable: {', '.join(disabled)}."
                        ),
                        remediation_hint="Set all four S3 Public Access Block flags to true.",
                        evidence={"disabled_flags": disabled, "bucket": bucket.address},
                    )
                )

    return findings


def _check_db_001(project: ParsedTerraformProject) -> list[Finding]:
    findings: list[Finding] = []
    for db in project.by_type("aws_db_instance"):
        if db.attributes.get("publicly_accessible") is True:
            findings.append(
                Finding(
                    rule_id="DB-001",
                    title="RDS Instance Publicly Accessible",
                    severity=Severity.CRITICAL,
                    resource_address=db.address,
                    resource_type=db.resource_type,
                    file_path=db.file_path,
                    line=db.start_line,
                    description=(
                        f"RDS instance {db.address} sets publicly_accessible = true, exposing "
                        f"the database endpoint to public IP routing."
                    ),
                    remediation_hint="Set publicly_accessible = false and place RDS in private subnets.",
                    evidence={"publicly_accessible": True},
                )
            )
    return findings


def _check_log_001(project: ParsedTerraformProject) -> list[Finding]:
    findings: list[Finding] = []
    flow_logs = project.by_type("aws_flow_log")
    s3_loggings = project.by_type("aws_s3_bucket_logging")

    # Track buckets that act solely as access-log sinks so hardened configs don't loop
    log_sink_buckets: set[str] = set()
    for log_cfg in s3_loggings:
        sink_ref = extract_resource_ref(log_cfg.attributes.get("target_bucket"), "aws_s3_bucket")
        if sink_ref:
            log_sink_buckets.add(sink_ref)

    for vpc in project.by_type("aws_vpc"):
        has_flow = any(
            extract_resource_ref(fl.attributes.get("vpc_id"), "aws_vpc") == vpc.address
            for fl in flow_logs
        )
        if not has_flow:
            findings.append(
                Finding(
                    rule_id="LOG-001",
                    title="VPC Missing Flow Logging",
                    severity=Severity.MEDIUM,
                    resource_address=vpc.address,
                    resource_type=vpc.resource_type,
                    file_path=vpc.file_path,
                    line=vpc.start_line,
                    description=f"VPC {vpc.address} has no associated aws_flow_log resource.",
                    remediation_hint="Attach an aws_flow_log resource capturing ALL traffic to CloudWatch or S3.",
                    evidence={"vpc": vpc.address},
                )
            )

    for bucket in project.by_type("aws_s3_bucket"):
        if bucket.address in log_sink_buckets:
            continue
        has_inline_log = bool(bucket.attributes.get("logging"))
        has_ext_log = any(
            _matches_bucket(cfg.attributes.get("bucket"), bucket)
            and bool(cfg.attributes.get("target_bucket"))
            for cfg in s3_loggings
        )
        if not (has_inline_log or has_ext_log):
            findings.append(
                Finding(
                    rule_id="LOG-001",
                    title="S3 Bucket Missing Server Access Logging",
                    severity=Severity.MEDIUM,
                    resource_address=bucket.address,
                    resource_type=bucket.resource_type,
                    file_path=bucket.file_path,
                    line=bucket.start_line,
                    description=f"S3 bucket {bucket.address} has no access logging configuration.",
                    remediation_hint="Add an aws_s3_bucket_logging resource pointing to a dedicated log bucket.",
                    evidence={"bucket": bucket.address},
                )
            )

    for lb in project.by_type("aws_lb") + project.by_type("aws_alb"):
        access_logs = lb.attributes.get("access_logs")
        enabled = isinstance(access_logs, dict) and access_logs.get("enabled") is True
        if not enabled:
            findings.append(
                Finding(
                    rule_id="LOG-001",
                    title="Load Balancer Missing Access Logs",
                    severity=Severity.MEDIUM,
                    resource_address=lb.address,
                    resource_type=lb.resource_type,
                    file_path=lb.file_path,
                    line=lb.start_line,
                    description=f"Load balancer {lb.address} does not enable access_logs.",
                    remediation_hint="Configure access_logs { bucket = ... enabled = true } on aws_lb.",
                    evidence={"access_logs": access_logs},
                )
            )

    return findings


def evaluate_rules(project: ParsedTerraformProject) -> list[Finding]:
    """Run all deterministic static posture rules against a parsed Terraform project."""
    findings: list[Finding] = []
    findings.extend(_check_net_001(project))
    findings.extend(_check_str_001(project))
    findings.extend(_check_str_002(project))
    findings.extend(_check_db_001(project))
    findings.extend(_check_log_001(project))
    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.resource_address, f.line))
    return findings


def scan_path(target: str, min_severity: Severity = Severity.LOW) -> ScanReport:
    """Parse and scan a Terraform file or directory."""
    project = parse_terraform_path(target)
    all_findings = evaluate_rules(project)
    filtered = [f for f in all_findings if f.severity.rank >= min_severity.rank]
    return ScanReport(
        target=project.root_path,
        files_scanned=project.files,
        resource_count=len(project.resources),
        findings=filtered,
    )


def scan_hcl_text(text: str, file_path: str = "<memory>", min_severity: Severity = Severity.LOW) -> ScanReport:
    """Parse and scan in-memory Terraform HCL text."""
    project = parse_hcl_text(text, file_path=file_path)
    all_findings = evaluate_rules(project)
    filtered = [f for f in all_findings if f.severity.rank >= min_severity.rank]
    return ScanReport(
        target=file_path,
        files_scanned=project.files,
        resource_count=len(project.resources),
        findings=filtered,
    )
