from __future__ import annotations

from enum import Enum
from typing import Any, Optional
from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
        }[self]


class TerraformResource(BaseModel):
    """Normalized representation of a parsed Terraform HCL resource block."""

    resource_type: str
    name: str
    address: str
    file_path: str
    start_line: int
    end_line: int
    attributes: dict[str, Any] = Field(default_factory=dict)
    raw_hcl: str = ""

    def get_list_attr(self, key: str) -> list[Any]:
        val = self.attributes.get(key)
        if val is None:
            return []
        if isinstance(val, list):
            return val
        return [val]


class ParsedTerraformProject(BaseModel):
    """Collection of Terraform resources parsed from a file or directory."""

    root_path: str
    files: list[str] = Field(default_factory=list)
    resources: list[TerraformResource] = Field(default_factory=list)
    variables: dict[str, Any] = Field(default_factory=dict)
    locals: dict[str, Any] = Field(default_factory=dict)

    def by_type(self, resource_type: str) -> list[TerraformResource]:
        return [r for r in self.resources if r.resource_type == resource_type]

    def by_address(self, address: str) -> Optional[TerraformResource]:
        for r in self.resources:
            if r.address == address:
                return r
        return None


class Finding(BaseModel):
    """A single static posture security finding."""

    rule_id: str
    title: str
    severity: Severity
    resource_address: str
    resource_type: str
    file_path: str
    line: int
    description: str
    remediation_hint: str
    evidence: dict[str, Any] = Field(default_factory=dict)


class ScanReport(BaseModel):
    """Result of scanning a Terraform project."""

    target: str
    files_scanned: list[str]
    resource_count: int
    findings: list[Finding] = Field(default_factory=list)

    @property
    def counts_by_severity(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts


class TopologyNode(BaseModel):
    """A node in the network exposure topology graph."""

    id: str
    label: str
    node_type: str
    tier: str  # internet | edge | sg | compute | data
    exposed_to_internet: bool = False
    risk_score: int = 0
    findings: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)


class TopologyEdge(BaseModel):
    """A directed reachability edge in the topology graph."""

    source: str
    target: str
    relation: str
    ports: list[str] = Field(default_factory=list)
    is_public_exposure: bool = False


class ExposurePath(BaseModel):
    """An internet-to-asset attack/reachability path."""

    path: list[str]
    target_resource: str
    target_type: str
    exposed_ports: list[str] = Field(default_factory=list)
    severity: Severity
    blast_radius_score: int
    summary: str


class TopologyReport(BaseModel):
    """Full network exposure & blast-radius topology analysis."""

    target: str
    nodes: list[TopologyNode] = Field(default_factory=list)
    edges: list[TopologyEdge] = Field(default_factory=list)
    exposure_paths: list[ExposurePath] = Field(default_factory=list)
    overall_risk_score: int = 0
    internet_exposed_resources: list[str] = Field(default_factory=list)
    blast_radius_summary: dict[str, int] = Field(default_factory=dict)
    mermaid_diagram: str = ""
