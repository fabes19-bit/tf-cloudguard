from pathlib import Path
from typer.testing import CliRunner

from tf_cloudguard.cli import app
from tf_cloudguard.models import Severity
from tf_cloudguard.parser import parse_hcl_text, parse_terraform_path
from tf_cloudguard.rules import evaluate_rules, scan_path

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
runner = CliRunner()


def test_parse_all_supported_aws_resources():
    project = parse_terraform_path(EXAMPLES_DIR / "vulnerable_vpc_app.tf")
    types = {r.resource_type for r in project.resources}
    assert {
        "aws_vpc",
        "aws_security_group",
        "aws_lb",
        "aws_instance",
        "aws_ebs_volume",
        "aws_db_instance",
        "aws_s3_bucket",
    }.issubset(types)

    web_sg = project.by_address("aws_security_group.web_sg")
    assert web_sg is not None
    assert len(web_sg.attributes["ingress"]) == 3
    assert web_sg.attributes["vpc_id"] == "aws_vpc.prod.id"


def test_vulnerable_example_triggers_all_rules():
    report = scan_path(str(EXAMPLES_DIR / "vulnerable_vpc_app.tf"))
    rule_ids = {f.rule_id for f in report.findings}
    assert {"NET-001", "STR-001", "STR-002", "DB-001", "LOG-001"} <= rule_ids

    # NET-001 should fire for SSH (22), RDP (3389), and Postgres (5432)
    net_findings = [f for f in report.findings if f.rule_id == "NET-001"]
    assert len(net_findings) == 3

    # STR-001 should fire for EBS, RDS, and S3
    str001_resources = {f.resource_address for f in report.findings if f.rule_id == "STR-001"}
    assert {
        "aws_ebs_volume.app_data",
        "aws_db_instance.orders_db",
        "aws_s3_bucket.customer_data",
    } == str001_resources

    # DB-001 should fire for publicly_accessible RDS
    db_findings = [f for f in report.findings if f.rule_id == "DB-001"]
    assert [f.resource_address for f in db_findings] == ["aws_db_instance.orders_db"]


def test_hardened_example_passes_cleanly():
    report = scan_path(str(EXAMPLES_DIR / "hardened_vpc_app.tf"))
    assert report.findings == []


def test_s3_incomplete_public_access_block_and_encryption():
    hcl = """
    resource "aws_s3_bucket" "logs" {
      bucket = "my-logs"
    }

    resource "aws_s3_bucket_public_access_block" "logs_pab" {
      bucket                  = aws_s3_bucket.logs.id
      block_public_acls       = true
      block_public_policy     = false
      ignore_public_acls      = true
      restrict_public_buckets = true
    }

    resource "aws_s3_bucket_server_side_encryption_configuration" "logs_sse" {
      bucket = aws_s3_bucket.logs.id
      rule {
        apply_server_side_encryption_by_default {
          sse_algorithm = "AES256"
        }
      }
    }
    """
    project = parse_hcl_text(hcl)
    findings = evaluate_rules(project)
    rules = {f.rule_id for f in findings}
    assert "STR-002" in rules
    assert "STR-001" not in rules
    assert "LOG-001" in rules


def test_cli_scan_json_and_severity_filter():
    res = runner.invoke(
        app,
        ["scan", str(EXAMPLES_DIR / "vulnerable_vpc_app.tf"), "--format", "json", "--severity", "CRITICAL"],
    )
    assert res.exit_code == 0
    assert '"rule_id": "NET-001"' in res.stdout
    assert '"rule_id": "LOG-001"' not in res.stdout

    res_table = runner.invoke(app, ["scan", str(EXAMPLES_DIR / "hardened_vpc_app.tf")])
    assert res_table.exit_code == 0
    assert "No security posture findings detected" in res_table.stdout
