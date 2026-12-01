from __future__ import annotations

import difflib
import json
from pathlib import Path
from typing import Any, Optional, Protocol

from google import genai
from pydantic import BaseModel, Field

from tf_cloudguard.models import Finding, TopologyReport
from tf_cloudguard.parser import parse_hcl_text, parse_terraform_path
from tf_cloudguard.rules import evaluate_rules
from tf_cloudguard.topology import build_topology

GEMINI_4_MODELS = (
    "gemini-4-hydrogen",
    "gemini-4-carbon",
    "gemini-4-neon",
    "gemini-4-argon",
)
DEFAULT_GEMINI_MODEL = "gemini-4-carbon"


class InteractionsResourceProtocol(Protocol):
    """Protocol matching google.genai.Client.interactions."""

    def create(self, **kwargs: Any) -> Any: ...


class GenAIClientProtocol(Protocol):
    """Protocol matching google.genai.Client for dependency injection & offline testing."""

    @property
    def interactions(self) -> InteractionsResourceProtocol: ...


class PatchProposal(BaseModel):
    """Structured JSON schema returned by Gemini Interactions API."""

    patched_hcl: str = Field(
        description="Complete, valid, hardened Terraform HCL replacing the input configuration."
    )
    changes_summary: list[str] = Field(
        default_factory=list,
        description="Concise list of security remediations applied.",
    )
    controls_added: list[str] = Field(
        default_factory=list,
        description="Rule IDs or security controls addressed (e.g. NET-001, STR-001).",
    )
    rationale: str = Field(
        default="",
        description="Architectural security rationale for the patch.",
    )


class VerificationResult(BaseModel):
    """Closed-loop Phase 1 + Phase 2 verification outcome for a candidate HCL patch."""

    passed: bool
    remaining_findings: list[Finding] = Field(default_factory=list)
    remaining_critical_paths: int = 0
    remaining_risk_score: int = 0
    topology: Optional[TopologyReport] = None


class RemediationReport(BaseModel):
    """Full auto-patcher + closed-loop verification result."""

    target: str
    model: str
    dry_run: bool = False
    verified: bool = False
    attempts: int = 0
    interaction_ids: list[str] = Field(default_factory=list)
    initial_findings_count: int = 0
    initial_critical_paths: int = 0
    initial_risk_score: int = 0
    patched_hcl: str = ""
    unified_diff: str = ""
    changes_summary: list[str] = Field(default_factory=list)
    controls_added: list[str] = Field(default_factory=list)
    rationale: str = ""
    verification: Optional[VerificationResult] = None


def _extract_interaction_text(interaction: Any) -> str:
    text = getattr(interaction, "output_text", None)
    if isinstance(text, str) and text.strip():
        return text
    steps = getattr(interaction, "steps", None) or []
    for step in reversed(steps):
        for attr in ("text", "content", "output_text"):
            val = getattr(step, attr, None)
            if isinstance(val, str) and val.strip():
                return val
    outputs = getattr(interaction, "outputs", None) or []
    for out in reversed(outputs):
        val = getattr(out, "text", None)
        if isinstance(val, str) and val.strip():
            return val
    raise ValueError("Gemini interaction returned no text payload.")


def verify_patched_hcl(patched_hcl: str, source_name: str = "<patched>") -> VerificationResult:
    """Re-parse patched Terraform HCL through Phase 1 rules and Phase 2 exposure topology."""
    project = parse_hcl_text(patched_hcl, file_path=source_name)
    findings = evaluate_rules(project)
    topo = build_topology(project, findings=findings)
    critical_paths = topo.blast_radius_summary.get("critical_paths", 0)
    passed = len(findings) == 0 and critical_paths == 0
    return VerificationResult(
        passed=passed,
        remaining_findings=findings,
        remaining_critical_paths=critical_paths,
        remaining_risk_score=topo.overall_risk_score,
        topology=topo,
    )


def compute_unified_diff(original_hcl: str, patched_hcl: str, label: str = "main.tf") -> str:
    diff_lines = difflib.unified_diff(
        original_hcl.splitlines(keepends=True),
        patched_hcl.splitlines(keepends=True),
        fromfile=f"a/{label}",
        tofile=f"b/{label}",
    )
    return "".join(diff_lines)


def _load_target_hcl(target: str | Path) -> tuple[str, str]:
    path = Path(target)
    if path.is_file():
        return path.read_text(encoding="utf-8"), path.name
    project = parse_terraform_path(path)
    chunks: list[str] = []
    for f in project.files:
        chunks.append(f"# --- Source: {Path(f).name} ---\n" + Path(f).read_text(encoding="utf-8"))
    return "\n\n".join(chunks), path.name


def remediate_terraform(
    target: str | Path,
    *,
    model: str = DEFAULT_GEMINI_MODEL,
    max_retries: int = 2,
    dry_run: bool = False,
    apply: bool = False,
    client: Optional[GenAIClientProtocol] = None,
) -> RemediationReport:
    """Generate a structured HCL security patch via Gemini Interactions API and verify it closed-loop."""
    if model not in GEMINI_4_MODELS:
        raise ValueError(
            f"Unsupported model '{model}'. Must be one of Gemini 4 models: {', '.join(GEMINI_4_MODELS)}"
        )

    original_hcl, label = _load_target_hcl(target)
    baseline_project = parse_hcl_text(original_hcl, file_path=str(target))
    baseline_findings = evaluate_rules(baseline_project)
    baseline_topo = build_topology(baseline_project, findings=baseline_findings)

    report = RemediationReport(
        target=str(target),
        model=model,
        dry_run=dry_run,
        initial_findings_count=len(baseline_findings),
        initial_critical_paths=baseline_topo.blast_radius_summary.get("critical_paths", 0),
        initial_risk_score=baseline_topo.overall_risk_score,
    )

    if not baseline_findings and report.initial_critical_paths == 0:
        report.verified = True
        report.patched_hcl = original_hcl
        report.rationale = "Target Terraform configuration already passes all posture and topology checks."
        report.verification = VerificationResult(
            passed=True,
            remaining_findings=[],
            remaining_critical_paths=0,
            remaining_risk_score=0,
            topology=baseline_topo,
        )
        return report

    if dry_run:
        report.changes_summary = [
            f"[dry-run] Would remediate {len(baseline_findings)} finding(s) across "
            f"{report.initial_critical_paths} critical exposure path(s) using {model}."
        ]
        report.controls_added = sorted({f.rule_id for f in baseline_findings})
        report.rationale = (
            "Dry-run mode: skipped Gemini Interactions API call and left Terraform files untouched."
        )
        return report

    active_client: GenAIClientProtocol = client if client is not None else genai.Client()

    system_instruction = (
        "You are an expert AWS Cloud Infrastructure Security Architect. "
        "Harden the provided Terraform HCL to eliminate all static posture findings "
        "(NET-001, STR-001, STR-002, DB-001, LOG-001) and all internet-exposed critical paths "
        "while preserving application functionality. Return strictly valid JSON matching the schema."
    )

    findings_payload = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity.value,
            "resource": f.resource_address,
            "description": f.description,
            "hint": f.remediation_hint,
        }
        for f in baseline_findings
    ]
    paths_payload = [
        {"path": ep.path, "ports": ep.exposed_ports, "severity": ep.severity.value}
        for ep in baseline_topo.exposure_paths
    ]

    prompt = (
        "Harden the following AWS Terraform HCL configuration.\n\n"
        f"Static Posture Findings:\n{json.dumps(findings_payload, indent=2)}\n\n"
        f"Critical Exposure Paths:\n{json.dumps(paths_payload, indent=2)}\n\n"
        f"Original Terraform HCL:\n```hcl\n{original_hcl}\n```"
    )

    schema = PatchProposal.model_json_schema()
    previous_id: Optional[str] = None
    last_proposal: Optional[PatchProposal] = None
    last_verification: Optional[VerificationResult] = None

    total_attempts = 1 + max(0, max_retries)
    for attempt in range(1, total_attempts + 1):
        request_kwargs: dict[str, Any] = {
            "model": model,
            "input": prompt,
            "system_instruction": system_instruction,
            "response_format": {
                "type": "text",
                "mime_type": "application/json",
                "schema": schema,
            },
            "generation_config": {
                "thinking_level": "medium",
                "max_output_tokens": 32768,
            },
        }
        if previous_id is not None:
            request_kwargs["previous_interaction_id"] = previous_id

        interaction = active_client.interactions.create(**request_kwargs)
        interaction_id = getattr(interaction, "id", None) or f"interaction-{attempt}"
        report.interaction_ids.append(interaction_id)
        report.attempts = attempt
        previous_id = interaction_id

        raw_json = _extract_interaction_text(interaction)
        proposal = PatchProposal.model_validate_json(raw_json)
        last_proposal = proposal

        verification = verify_patched_hcl(proposal.patched_hcl, source_name=label)
        last_verification = verification
        if verification.passed:
            break

        # Prepare stateful follow-up prompt via previous_interaction_id
        remaining_summary = [
            {
                "rule_id": f.rule_id,
                "resource": f.resource_address,
                "description": f.description,
            }
            for f in verification.remaining_findings
        ]
        prompt = (
            "The previous HCL patch still failed closed-loop security verification.\n"
            f"Remaining findings ({len(remaining_summary)}):\n"
            f"{json.dumps(remaining_summary, indent=2)}\n"
            f"Remaining critical exposure paths: {verification.remaining_critical_paths}\n"
            "Fix all remaining issues in patched_hcl and return the complete updated HCL."
        )

    assert last_proposal is not None and last_verification is not None
    report.patched_hcl = last_proposal.patched_hcl
    report.unified_diff = compute_unified_diff(original_hcl, last_proposal.patched_hcl, label=label)
    report.changes_summary = last_proposal.changes_summary
    report.controls_added = last_proposal.controls_added
    report.rationale = last_proposal.rationale
    report.verification = last_verification
    report.verified = last_verification.passed

    if apply and report.verified:
        target_path = Path(target)
        if target_path.is_file():
            target_path.write_text(report.patched_hcl, encoding="utf-8")

    return report
