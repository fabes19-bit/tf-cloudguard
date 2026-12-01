from __future__ import annotations

import re
from collections import deque
from typing import Any

from tf_cloudguard.models import (
    ExposurePath,
    Finding,
    ParsedTerraformProject,
    Severity,
    TopologyEdge,
    TopologyNode,
    TopologyReport,
)
from tf_cloudguard.parser import parse_hcl_text, parse_terraform_path
from tf_cloudguard.rules import PUBLIC_CIDRS, SENSITIVE_PORTS, evaluate_rules, extract_resource_ref

SEVERITY_WEIGHTS = {
    Severity.CRITICAL: 30,
    Severity.HIGH: 18,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
}


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    return val if isinstance(val, list) else [val]


def _mermaid_id(raw_id: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", raw_id)


def _format_port_label(from_port: Any, to_port: Any, protocol: Any) -> str:
    proto = str(protocol or "tcp").lower()
    if proto in {"-1", "all"} or (from_port == 0 and to_port == 0):
        return "ALL_PORTS"
    if from_port == to_port:
        port_num = int(from_port) if isinstance(from_port, int) else from_port
        svc = SENSITIVE_PORTS.get(port_num) if isinstance(port_num, int) else None
        return f"{port_num}/{proto} ({svc})" if svc else f"{port_num}/{proto}"
    return f"{from_port}-{to_port}/{proto}"


def _extract_all_refs(obj: Any) -> list[str]:
    refs: list[str] = []
    if isinstance(obj, str):
        for m in re.finditer(r"\b(aws_[a-z0-9_]+\.[A-Za-z0-9_-]+)\b", obj):
            refs.append(m.group(1))
    elif isinstance(obj, list):
        for item in obj:
            refs.extend(_extract_all_refs(item))
    elif isinstance(obj, dict):
        for val in obj.values():
            refs.extend(_extract_all_refs(val))
    return refs


def build_topology(
    project: ParsedTerraformProject,
    findings: list[Finding] | None = None,
) -> TopologyReport:
    """Build an exposure & blast-radius topology graph from a parsed Terraform project."""
    if findings is None:
        findings = evaluate_rules(project)

    findings_by_resource: dict[str, list[Finding]] = {}
    for f in findings:
        findings_by_resource.setdefault(f.resource_address, []).append(f)

    nodes: dict[str, TopologyNode] = {
        "internet": TopologyNode(
            id="internet",
            label="Internet (0.0.0.0/0)",
            node_type="external",
            tier="internet",
            exposed_to_internet=True,
            risk_score=0,
        )
    }
    edges: list[TopologyEdge] = []
    edge_keys: set[tuple[str, str, str]] = set()

    def add_edge(
        source: str,
        target: str,
        relation: str,
        ports: list[str] | None = None,
        is_public: bool = False,
    ) -> None:
        ports = ports or []
        key = (source, target, relation)
        if key in edge_keys:
            for existing in edges:
                if (existing.source, existing.target, existing.relation) == key:
                    for p in ports:
                        if p not in existing.ports:
                            existing.ports.append(p)
                    existing.is_public_exposure = existing.is_public_exposure or is_public
            return
        edge_keys.add(key)
        edges.append(
            TopologyEdge(
                source=source,
                target=target,
                relation=relation,
                ports=list(dict.fromkeys(ports)),
                is_public_exposure=is_public,
            )
        )

    # Register resource nodes
    tier_map = {
        "aws_lb": "edge",
        "aws_alb": "edge",
        "aws_security_group": "sg",
        "aws_instance": "compute",
        "aws_db_instance": "data",
        "aws_s3_bucket": "data",
        "aws_ebs_volume": "data",
        "aws_vpc": "network",
    }

    for res in project.resources:
        if res.resource_type not in tier_map:
            continue
        res_findings = findings_by_resource.get(res.address, [])
        res_score = min(100, sum(SEVERITY_WEIGHTS[f.severity] for f in res_findings))
        nodes[res.address] = TopologyNode(
            id=res.address,
            label=res.address,
            node_type=res.resource_type,
            tier=tier_map[res.resource_type],
            exposed_to_internet=False,
            risk_score=res_score,
            findings=[f.rule_id for f in res_findings],
            metadata={"line": res.start_line},
        )

    # Security group ingress edges (internet -> SG, SG -> SG)
    for sg in project.by_type("aws_security_group"):
        for rule in _as_list(sg.attributes.get("ingress")):
            if not isinstance(rule, dict):
                continue
            cidrs = [str(c) for c in _as_list(rule.get("cidr_blocks"))] + [
                str(c) for c in _as_list(rule.get("ipv6_cidr_blocks"))
            ]
            port_label = _format_port_label(
                rule.get("from_port"), rule.get("to_port"), rule.get("protocol")
            )
            if any(c in PUBLIC_CIDRS for c in cidrs):
                add_edge("internet", sg.address, "public_ingress", [port_label], is_public=True)
            for src_sg in _as_list(rule.get("security_groups")):
                ref = extract_resource_ref(src_sg, "aws_security_group")
                if ref and ref in nodes:
                    add_edge(ref, sg.address, "sg_ingress", [port_label], is_public=False)

    for sgr in project.by_type("aws_security_group_rule"):
        if str(sgr.attributes.get("type", "")).lower() != "ingress":
            continue
        target_sg = extract_resource_ref(sgr.attributes.get("security_group_id"), "aws_security_group")
        if not target_sg or target_sg not in nodes:
            continue
        port_label = _format_port_label(
            sgr.attributes.get("from_port"),
            sgr.attributes.get("to_port"),
            sgr.attributes.get("protocol"),
        )
        cidrs = [str(c) for c in _as_list(sgr.attributes.get("cidr_blocks"))] + [
            str(c) for c in _as_list(sgr.attributes.get("ipv6_cidr_blocks"))
        ]
        if any(c in PUBLIC_CIDRS for c in cidrs):
            add_edge("internet", target_sg, "public_ingress", [port_label], is_public=True)
        src_sg = extract_resource_ref(sgr.attributes.get("source_security_group_id"), "aws_security_group")
        if src_sg and src_sg in nodes:
            add_edge(src_sg, target_sg, "sg_ingress", [port_label], is_public=False)

    # Load Balancers
    lbs = project.by_type("aws_lb") + project.by_type("aws_alb")
    for lb in lbs:
        for sg_ref_raw in _as_list(lb.attributes.get("security_groups")):
            sg_ref = extract_resource_ref(sg_ref_raw, "aws_security_group")
            if sg_ref and sg_ref in nodes:
                add_edge(sg_ref, lb.address, "protects", [], is_public=False)
        if lb.attributes.get("internal") is not True:
            add_edge("internet", lb.address, "public_lb", ["80/443"], is_public=True)

    # Compute instances -> SGs & referenced data stores
    instances = project.by_type("aws_instance")
    for inst in instances:
        sg_attrs = _as_list(inst.attributes.get("vpc_security_group_ids")) + _as_list(
            inst.attributes.get("security_groups")
        )
        for sg_raw in sg_attrs:
            sg_ref = extract_resource_ref(sg_raw, "aws_security_group")
            if sg_ref and sg_ref in nodes:
                add_edge(sg_ref, inst.address, "protects", [], is_public=False)

        # Link instance to referenced DBs, S3 buckets, EBS volumes
        for ref in _extract_all_refs(inst.attributes):
            if ref in nodes and ref != inst.address:
                target_type = nodes[ref].node_type
                if target_type in {"aws_db_instance", "aws_s3_bucket", "aws_ebs_volume"}:
                    add_edge(inst.address, ref, "app_access", [], is_public=False)

    # Link LB -> instance if instance's SG allows LB's SG
    for lb in lbs:
        lb_sgs = {
            extract_resource_ref(s, "aws_security_group")
            for s in _as_list(lb.attributes.get("security_groups"))
        }
        for inst in instances:
            inst_sgs = {
                extract_resource_ref(s, "aws_security_group")
                for s in _as_list(inst.attributes.get("vpc_security_group_ids"))
            }
            for e in list(edges):
                if e.relation == "sg_ingress" and e.source in lb_sgs and e.target in inst_sgs:
                    add_edge(lb.address, inst.address, "forwards_to", e.ports, is_public=False)

    # RDS instances
    for db in project.by_type("aws_db_instance"):
        for sg_raw in _as_list(db.attributes.get("vpc_security_group_ids")):
            sg_ref = extract_resource_ref(sg_raw, "aws_security_group")
            if sg_ref and sg_ref in nodes:
                add_edge(sg_ref, db.address, "protects", [], is_public=False)
        if db.attributes.get("publicly_accessible") is True:
            add_edge("internet", db.address, "public_rds_endpoint", ["5432/3306"], is_public=True)

    # S3 buckets with STR-002 public exposure
    for bucket in project.by_type("aws_s3_bucket"):
        bucket_findings = {f.rule_id for f in findings_by_resource.get(bucket.address, [])}
        if "STR-002" in bucket_findings:
            add_edge("internet", bucket.address, "public_s3_access", ["HTTPS/S3"], is_public=True)

    # BFS from internet to compute directly exposed nodes and lateral compromise pivots.
    # Note: internal tier-to-tier `sg_ingress` rules (e.g. alb_sg -> app_sg -> db_sg)
    # represent segmented AWS SG references, not direct L3 internet routing.
    adj: dict[str, list[TopologyEdge]] = {}
    for edge in edges:
        adj.setdefault(edge.source, []).append(edge)

    reachable: set[str] = set()
    queue: deque[tuple[str, list[str], list[str]]] = deque([("internet", ["internet"], [])])
    visited_paths: dict[str, list[tuple[list[str], list[str]]]] = {}

    while queue:
        curr, path, ports = queue.popleft()
        for edge in adj.get(curr, []):
            if edge.target in path:
                continue
            if edge.relation in {"sg_ingress", "forwards_to"}:
                continue
            # Only pivot from compute -> data if compute itself is exposed via sensitive port or has findings
            if edge.relation == "app_access":
                curr_has_sensitive = any(
                    any(svc in p for svc in SENSITIVE_PORTS.values()) or "ALL_PORTS" in p
                    for p in ports
                )
                if not (curr_has_sensitive or findings_by_resource.get(curr)):
                    continue
            new_path = path + [edge.target]
            new_ports = ports + [p for p in edge.ports if p not in ports]
            reachable.add(edge.target)
            visited_paths.setdefault(edge.target, []).append((new_path, new_ports))
            queue.append((edge.target, new_path, new_ports))

    for nid in reachable:
        if nid in nodes:
            nodes[nid].exposed_to_internet = True

    # Classify critical/high exposure paths to non-SG assets
    exposure_paths: list[ExposurePath] = []
    for target_id, paths_info in sorted(visited_paths.items()):
        node = nodes[target_id]
        if node.tier not in {"edge", "compute", "data"}:
            continue
        best_path, combined_ports = min(paths_info, key=lambda x: len(x[0]))
        has_sensitive_port = any(
            any(svc in p for svc in SENSITIVE_PORTS.values()) or "ALL_PORTS" in p
            for p in combined_ports
        )
        path_findings = []
        for step in best_path:
            path_findings.extend(findings_by_resource.get(step, []))

        is_benign_https_lb = (
            node.node_type in {"aws_lb", "aws_alb"}
            and not has_sensitive_port
            and not any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in path_findings)
        )
        if is_benign_https_lb:
            continue

        # Determine severity and blast radius score
        if node.tier == "data" and (
            any(f.severity == Severity.CRITICAL for f in path_findings)
            or has_sensitive_port
            or node.node_type in {"aws_db_instance", "aws_s3_bucket"}
        ):
            sev = Severity.CRITICAL
        elif has_sensitive_port or any(f.severity == Severity.CRITICAL for f in path_findings):
            sev = Severity.CRITICAL
        elif any(f.severity == Severity.HIGH for f in path_findings):
            sev = Severity.HIGH
        else:
            sev = Severity.MEDIUM

        downstream_count = len(adj.get(target_id, []))
        score = min(
            100,
            SEVERITY_WEIGHTS[sev]
            + (25 if node.tier == "data" else 15 if node.tier == "compute" else 10)
            + downstream_count * 10
            + (15 if has_sensitive_port else 0),
        )
        if not any(
            f.severity in {Severity.CRITICAL, Severity.HIGH} for f in path_findings
        ) and not has_sensitive_port:
            # Skip benign non-critical app paths if hardened
            continue

        exposure_paths.append(
            ExposurePath(
                path=best_path,
                target_resource=target_id,
                target_type=node.node_type,
                exposed_ports=combined_ports,
                severity=sev,
                blast_radius_score=score,
                summary=(
                    f"{' -> '.join(best_path)} exposes {target_id} "
                    f"({', '.join(combined_ports) if combined_ports else 'direct access'})."
                ),
            )
        )

    exposure_paths.sort(key=lambda p: (-p.blast_radius_score, p.target_resource))

    exposed_data = [
        n.id for n in nodes.values() if n.tier == "data" and n.exposed_to_internet
    ]
    exposed_compute = [
        n.id for n in nodes.values() if n.tier == "compute" and n.exposed_to_internet
    ]
    critical_paths = [p for p in exposure_paths if p.severity == Severity.CRITICAL]

    if exposure_paths:
        overall_risk = min(
            100,
            max(p.blast_radius_score for p in exposure_paths)
            + min(20, len(critical_paths) * 5),
        )
    else:
        overall_risk = min(
            40,
            sum(SEVERITY_WEIGHTS[f.severity] for f in findings) // 2,
        )

    mermaid = _render_mermaid(list(nodes.values()), edges)

    return TopologyReport(
        target=project.root_path,
        nodes=list(nodes.values()),
        edges=edges,
        exposure_paths=exposure_paths,
        overall_risk_score=overall_risk,
        internet_exposed_resources=sorted(reachable),
        blast_radius_summary={
            "reachable_nodes": len(reachable),
            "critical_paths": len(critical_paths),
            "exposed_data_stores": len(exposed_data),
            "exposed_compute": len(exposed_compute),
        },
        mermaid_diagram=mermaid,
    )


def _render_mermaid(nodes: list[TopologyNode], edges: list[TopologyEdge]) -> str:
    lines = ["flowchart LR"]
    for node in nodes:
        mid = _mermaid_id(node.id)
        if node.id == "internet":
            lines.append(f'    {mid}(["{node.label}"]):::internet')
        elif node.exposed_to_internet and node.findings:
            lines.append(f'    {mid}["{node.label}"]:::critical')
        elif node.exposed_to_internet:
            lines.append(f'    {mid}["{node.label}"]:::exposed')
        else:
            lines.append(f'    {mid}["{node.label}"]:::safe')

    for edge in edges:
        src = _mermaid_id(edge.source)
        dst = _mermaid_id(edge.target)
        label_parts = [edge.relation]
        if edge.ports:
            label_parts.append(", ".join(edge.ports))
        label = " | ".join(label_parts).replace('"', "'")
        arrow = "==>" if edge.is_public_exposure else "-->"
        lines.append(f'    {src} {arrow}|"{label}"| {dst}')

    lines.extend(
        [
            "    classDef internet fill:#1e293b,stroke:#ef4444,color:#ffffff,stroke-width:2px",
            "    classDef critical fill:#7f1d1d,stroke:#ef4444,color:#ffffff,stroke-width:2px",
            "    classDef exposed fill:#78350f,stroke:#f59e0b,color:#ffffff,stroke-width:2px",
            "    classDef safe fill:#064e3b,stroke:#10b981,color:#ffffff,stroke-width:1px",
        ]
    )
    return "\n".join(lines)


def analyze_topology_path(target: str) -> TopologyReport:
    project = parse_terraform_path(target)
    return build_topology(project)


def analyze_topology_hcl(text: str, file_path: str = "<memory>") -> TopologyReport:
    project = parse_hcl_text(text, file_path=file_path)
    return build_topology(project)
