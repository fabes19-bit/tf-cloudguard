from pathlib import Path
from typer.testing import CliRunner

from tf_cloudguard.cli import app
from tf_cloudguard.topology import analyze_topology_path

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
runner = CliRunner()


def test_vulnerable_topology_detects_critical_paths_and_blast_radius():
    topo = analyze_topology_path(str(EXAMPLES_DIR / "vulnerable_vpc_app.tf"))
    assert topo.overall_risk_score >= 80
    assert topo.blast_radius_summary["critical_paths"] >= 3
    assert topo.blast_radius_summary["exposed_data_stores"] >= 2

    exposed_targets = {ep.target_resource for ep in topo.exposure_paths}
    assert "aws_instance.app_server" in exposed_targets
    assert "aws_db_instance.orders_db" in exposed_targets
    assert "aws_s3_bucket.customer_data" in exposed_targets

    assert topo.mermaid_diagram.startswith("flowchart LR")
    assert "internet" in topo.mermaid_diagram
    assert "aws_db_instance_orders_db" in topo.mermaid_diagram


def test_hardened_topology_has_zero_critical_paths():
    topo = analyze_topology_path(str(EXAMPLES_DIR / "hardened_vpc_app.tf"))
    assert topo.blast_radius_summary["critical_paths"] == 0
    assert topo.blast_radius_summary["exposed_data_stores"] == 0
    assert topo.exposure_paths == []
    assert topo.overall_risk_score == 0


def test_cli_topology_mermaid_and_json(tmp_path: Path):
    mmd_out = tmp_path / "topo.mmd"
    res = runner.invoke(
        app,
        ["topology", str(EXAMPLES_DIR / "vulnerable_vpc_app.tf"), "--format", "mermaid", "--out", str(mmd_out)],
    )
    assert res.exit_code == 0
    assert mmd_out.exists()
    assert "flowchart LR" in mmd_out.read_text(encoding="utf-8")

    res_json = runner.invoke(
        app,
        ["topology", str(EXAMPLES_DIR / "vulnerable_vpc_app.tf"), "--format", "json"],
    )
    assert res_json.exit_code == 0
    assert '"overall_risk_score"' in res_json.stdout
