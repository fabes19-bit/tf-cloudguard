# tf-cloudguard

**Cloud Infrastructure & IaC Security — Terraform Posture, Exposure Graph & Verified Auto-Patcher**

`tf-cloudguard` is a deterministic AWS Terraform security posture engine, network exposure & blast-radius topology analyzer, and closed-loop Gemini 4 IaC auto-patcher with CIS AWS / SOC 2 / NIST 800-53 compliance reporting and CI/CD gating.

---

## Key Capabilities

1. **Deterministic Terraform HCL Parser & Static Posture Rules (`scan`)**
   - Parses AWS resources (`aws_vpc`, `aws_security_group`, `aws_s3_bucket`, `aws_s3_bucket_public_access_block`, `aws_s3_bucket_server_side_encryption_configuration`, `aws_db_instance`, `aws_ebs_volume`, `aws_instance`, `aws_lb`, `aws_flow_log`, `aws_s3_bucket_logging`).
   - Enforces security posture rules:
     - `NET-001`: Public `0.0.0.0/0` / `::/0` ingress on SSH (`22`), RDP (`3389`), database ports (`3306`, `5432`, `1433`, `1521`, `27017`, `6379`), or wildcard ports.
     - `STR-001`: Unencrypted S3 buckets, EBS volumes, and RDS instances.
     - `STR-002`: Missing S3 Public Access Block or public S3 ACL (`public-read`, `public-read-write`, `authenticated-read`).
     - `DB-001`: `publicly_accessible = true` on `aws_db_instance`.
     - `LOG-001`: Missing VPC Flow Logs, S3 server access logging, or ALB access logs.

2. **Network Exposure & Blast-Radius Topology Graph (`topology`)**
   - Models `internet -> ingress SG -> compute/LB -> RDS/S3` reachability edges and lateral compromise pivots.
   - Computes per-path blast-radius scores, overall exposure risk (`0-100`), and exports styled Mermaid topology diagrams (`flowchart LR`).

3. **Gemini 4 Interactions API Auto-Patcher & Closed-Loop Verifier (`remediate`)**
   - Uses `google-genai >= 3.5.0` `client.interactions.create(...)` with Gemini 4 models (`gemini-4-hydrogen`, `gemini-4-carbon`, `gemini-4-neon`, `gemini-4-argon`), structured JSON schema output, and `thinking_level="medium"`.
   - Re-parses every candidate patch through Phase 1 rules + Phase 2 exposure topology to prove all posture findings and critical internet-exposed paths are eliminated.
   - Supports stateful `previous_interaction_id` retry loops, unified diff output, `--dry-run`, and `--apply`.

4. **Compliance Mapping, Audit Reports & CI Gate (`audit`)**
   - Maps findings to **CIS AWS Foundations Benchmark**, **SOC 2 Trust Services Criteria**, and **NIST SP 800-53 Rev. 5**.
   - Exports **SARIF 2.1.0**, **Markdown**, and **self-contained HTML5** audit reports.
   - Enforces configurable `--fail-on` CI severity gates (`critical`, `high`, `medium`, `low`, `none`).

---

## Installation

```bash
uv sync --dev
```

---

## CLI Usage

```bash
# 1. Static Terraform posture scan
uv run tf-cloudguard scan examples/vulnerable_vpc_app.tf

# 2. Network exposure & blast-radius topology + Mermaid diagram
uv run tf-cloudguard topology examples/vulnerable_vpc_app.tf --format mermaid --out topology.mmd

# 3. AI Auto-Patcher + Closed-Loop Verifier (dry-run offline preview)
uv run tf-cloudguard remediate examples/vulnerable_vpc_app.tf --dry-run

# 4. Live Gemini 4 remediation (requires GEMINI_API_KEY)
uv run tf-cloudguard remediate examples/vulnerable_vpc_app.tf --model gemini-4-carbon --out hardened.tf

# 5. Compliance audit + SARIF / Markdown / HTML reports + CI gate
uv run tf-cloudguard audit examples/vulnerable_vpc_app.tf --fail-on high --output-dir ./audit-artifacts
uv run tf-cloudguard audit examples/hardened_vpc_app.tf --fail-on high
```

---

## Running Tests

```bash
uv run pytest -v
```
