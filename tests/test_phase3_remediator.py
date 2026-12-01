from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from typer.testing import CliRunner

from tf_cloudguard.cli import app
from tf_cloudguard.remediator import GEMINI_4_MODELS, PatchProposal, remediate_terraform

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"
runner = CliRunner()


@dataclass
class FakeInteraction:
    id: str
    output_text: str


class FakeInteractionsResource:
    def __init__(self, responses: list[FakeInteraction]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def create(self, **kwargs: Any) -> FakeInteraction:
        self.calls.append(kwargs)
        if not self._responses:
            raise RuntimeError("No more fake responses configured")
        return self._responses.pop(0)


class FakeGenAIClient:
    def __init__(self, responses: list[FakeInteraction]) -> None:
        self._interactions = FakeInteractionsResource(responses)

    @property
    def interactions(self) -> FakeInteractionsResource:
        return self._interactions


def test_remediate_closed_loop_passes_and_validates_gemini4_params():
    hardened_hcl = (EXAMPLES_DIR / "hardened_vpc_app.tf").read_text(encoding="utf-8")
    payload = PatchProposal(
        patched_hcl=hardened_hcl,
        changes_summary=["Restricted SSH to corporate VPN CIDR", "Encrypted EBS/RDS/S3"],
        controls_added=["NET-001", "STR-001", "STR-002", "DB-001", "LOG-001"],
        rationale="Eliminated all internet-exposed sensitive ports and unencrypted stores.",
    ).model_dump_json()

    fake_client = FakeGenAIClient([FakeInteraction(id="int-101", output_text=payload)])

    report = remediate_terraform(
        EXAMPLES_DIR / "vulnerable_vpc_app.tf",
        model="gemini-4-hydrogen",
        client=fake_client,
    )

    assert report.verified is True
    assert report.attempts == 1
    assert report.interaction_ids == ["int-101"]
    assert report.initial_findings_count >= 10
    assert report.initial_critical_paths >= 3
    assert report.verification is not None
    assert report.verification.passed is True
    assert report.verification.remaining_findings == []
    assert report.verification.remaining_critical_paths == 0
    assert "--- a/vulnerable_vpc_app.tf" in report.unified_diff

    # Assert strict Gemini 4 Interactions API parameters
    assert len(fake_client.interactions.calls) == 1
    call = fake_client.interactions.calls[0]
    assert call["model"] in GEMINI_4_MODELS
    assert call["response_format"]["type"] == "text"
    assert call["response_format"]["mime_type"] == "application/json"
    assert "schema" in call["response_format"]
    assert call["generation_config"]["thinking_level"] == "medium"
    assert call["generation_config"]["max_output_tokens"] == 32768
    for forbidden in ("temperature", "top_p", "top_k"):
        assert forbidden not in call["generation_config"]


def test_remediate_stateful_previous_interaction_id_retry():
    # Attempt 1 leaves RDS publicly_accessible = true so closed-loop verifier catches DB-001
    hardened_hcl = (EXAMPLES_DIR / "hardened_vpc_app.tf").read_text(encoding="utf-8")
    partial_hcl = hardened_hcl.replace("publicly_accessible    = false", "publicly_accessible    = true")

    first_payload = PatchProposal(
        patched_hcl=partial_hcl,
        changes_summary=["Partial fix"],
        controls_added=["NET-001"],
        rationale="First pass",
    ).model_dump_json()

    second_payload = PatchProposal(
        patched_hcl=hardened_hcl,
        changes_summary=["Disabled RDS public accessibility"],
        controls_added=["NET-001", "DB-001"],
        rationale="Second pass resolved remaining DB-001",
    ).model_dump_json()

    fake_client = FakeGenAIClient(
        [
            FakeInteraction(id="int-step-1", output_text=first_payload),
            FakeInteraction(id="int-step-2", output_text=second_payload),
        ]
    )

    report = remediate_terraform(
        EXAMPLES_DIR / "vulnerable_vpc_app.tf",
        model="gemini-4-carbon",
        max_retries=2,
        client=fake_client,
    )

    assert report.verified is True
    assert report.attempts == 2
    assert report.interaction_ids == ["int-step-1", "int-step-2"]
    assert "previous_interaction_id" not in fake_client.interactions.calls[0]
    assert fake_client.interactions.calls[1]["previous_interaction_id"] == "int-step-1"
    assert "DB-001" in fake_client.interactions.calls[1]["input"]


def test_remediate_dry_run_and_apply(tmp_path: Path):
    vuln_copy = tmp_path / "app.tf"
    original = (EXAMPLES_DIR / "vulnerable_vpc_app.tf").read_text(encoding="utf-8")
    vuln_copy.write_text(original, encoding="utf-8")

    # Dry-run should not call client or alter file
    dry_report = remediate_terraform(vuln_copy, dry_run=True, apply=True)
    assert dry_report.dry_run is True
    assert dry_report.attempts == 0
    assert vuln_copy.read_text(encoding="utf-8") == original

    # Verified apply overwrites file
    hardened_hcl = (EXAMPLES_DIR / "hardened_vpc_app.tf").read_text(encoding="utf-8")
    payload = PatchProposal(patched_hcl=hardened_hcl).model_dump_json()
    fake_client = FakeGenAIClient([FakeInteraction(id="int-apply", output_text=payload)])

    apply_report = remediate_terraform(vuln_copy, apply=True, client=fake_client)
    assert apply_report.verified is True
    assert vuln_copy.read_text(encoding="utf-8") == hardened_hcl


def test_cli_remediate_dry_run():
    res = runner.invoke(
        app,
        ["remediate", str(EXAMPLES_DIR / "vulnerable_vpc_app.tf"), "--dry-run", "--format", "json"],
    )
    assert res.exit_code == 0
    data = json.loads(res.stdout)
    assert data["dry_run"] is True
    assert data["initial_findings_count"] >= 10
