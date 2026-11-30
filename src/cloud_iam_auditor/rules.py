"""10 deterministic Policy-as-Code security rules mapped to ISO/IEC 27001:2022 Annex A."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any

from .schemas import AuditFinding


def _fingerprint(rule_id: str, rel_path: str, evidence: str) -> str:
    raw = f"{rule_id}|{rel_path}|{evidence.strip()}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()[:12]


def _infer_environment(rel_path: str) -> str:
    lower = rel_path.lower().replace("\\", "/")
    for env in ("prod", "data-lake", "staging", "dev"):
        if f"/{env}/" in f"/{lower}/" or lower.startswith(f"{env}_") or f"_{env}." in lower:
            return env
    return "shared"


def _find_line(text: str, needle: str) -> int:
    for idx, line in enumerate(text.splitlines(), start=1):
        if needle in line:
            return idx
    return 1


def scan_iam_json(path: Path, rel_path: str) -> list[AuditFinding]:
    """Audit AWS/Azure-style IAM JSON policy documents for least-privilege & MFA violations."""
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    env = _infer_environment(rel_path)
    findings: list[AuditFinding] = []

    statements = data.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for idx, stmt in enumerate(statements):
        if stmt.get("Effect") != "Allow":
            continue
        sid = str(stmt.get("Sid", f"Statement-{idx + 1}"))
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]
        condition = stmt.get("Condition", {}) or {}

        has_wild_action = any(a in ("*", "*:*") for a in actions)
        has_wild_resource = any(r == "*" for r in resources)

        # IAM-001: Full wildcard admin (* on *)
        if has_wild_action and has_wild_resource:
            ev = f"Sid={sid}: Effect=Allow Action={actions} Resource={resources}"
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("IAM-001", rel_path, ev),
                    rule_id="IAM-001",
                    title="Wildcard Admin Privileges (*:* on *)",
                    severity="CRITICAL",
                    iso27001_control="ISO A.8.2 (Privileged Access)",
                    environment=env,
                    file_path=rel_path,
                    line_number=_find_line(text, sid),
                    evidence=ev,
                    remediation="Scope Action to explicit service verbs and restrict Resource to specific ARNs.",
                )
            )

        # IAM-002: Privileged IAM/STS/Admin policy missing MFA condition
        is_priv = has_wild_action or any(
            a.lower().startswith(("iam:", "sts:assumerole", "kms:", "organizations:")) for a in actions
        )
        cond_str = json.dumps(condition)
        if is_priv and "MultiFactorAuthPresent" not in cond_str:
            ev = f"Sid={sid}: privileged actions {actions[:3]} lack aws:MultiFactorAuthPresent condition"
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("IAM-002", rel_path, ev),
                    rule_id="IAM-002",
                    title="Privileged Policy Missing MFA Condition",
                    severity="HIGH",
                    iso27001_control="ISO A.8.5 (Secure Auth)",
                    environment=env,
                    file_path=rel_path,
                    line_number=_find_line(text, sid),
                    evidence=ev,
                    remediation='Add Condition: {"Bool": {"aws:MultiFactorAuthPresent": "true"}}.',
                )
            )

        # IAM-003: Unrestricted iam:PassRole on Resource "*"
        if any(a.lower() in ("iam:passrole", "iam:*") for a in actions) and has_wild_resource:
            ev = f"Sid={sid}: {actions} allowed on Resource='*'"
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("IAM-003", rel_path, ev),
                    rule_id="IAM-003",
                    title="Unrestricted iam:PassRole on Wildcard Resource",
                    severity="HIGH",
                    iso27001_control="ISO A.8.2 (Privileged Access)",
                    environment=env,
                    file_path=rel_path,
                    line_number=_find_line(text, sid),
                    evidence=ev,
                    remediation="Restrict iam:PassRole Resource to explicit execution role ARNs.",
                )
            )

    return findings


def scan_terraform_hcl(path: Path, rel_path: str) -> list[AuditFinding]:
    """Audit Terraform (.tf) files for network, storage, encryption, logging, TLS, backup & secret flaws."""
    text = path.read_text(encoding="utf-8")
    env = _infer_environment(rel_path)
    findings: list[AuditFinding] = []
    lines = text.splitlines()

    # NET-001: Security group ingress exposing port 22 (SSH) or 3389 (RDP) to 0.0.0.0/0
    for m in re.finditer(r"ingress\s*\{[^}]*\}", text, flags=re.DOTALL):
        block = m.group(0)
        if '"0.0.0.0/0"' in block and re.search(r"from_port\s*=\s*(22|3389)\b", block):
            port_m = re.search(r"from_port\s*=\s*(22|3389)\b", block)
            port = port_m.group(1) if port_m else "22/3389"
            line_no = text[: m.start()].count("\n") + 1
            ev = f"ingress exposes port {port} to 0.0.0.0/0"
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("NET-001", rel_path, ev),
                    rule_id="NET-001",
                    title=f"Public SSH/RDP Exposure (Port {port} to 0.0.0.0/0)",
                    severity="CRITICAL",
                    iso27001_control="ISO A.8.20 (Network Security)",
                    environment=env,
                    file_path=rel_path,
                    line_number=line_no,
                    evidence=ev,
                    remediation="Restrict cidr_blocks to corporate VPN/bastion CIDR or use SSM Session Manager.",
                )
            )

    # STG-001: Public S3/Blob bucket ACL or disabled public-access block
    for idx, line in enumerate(lines, start=1):
        if re.search(r'acl\s*=\s*"public-read(?:-write)?"', line) or re.search(
            r"block_public_acls\s*=\s*false", line
        ):
            ev = line.strip()
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("STG-001", rel_path, ev),
                    rule_id="STG-001",
                    title="Public Cloud Storage Bucket Exposure",
                    severity="CRITICAL",
                    iso27001_control="ISO A.8.12 (Data Leakage)",
                    environment=env,
                    file_path=rel_path,
                    line_number=idx,
                    evidence=ev,
                    remediation='Set acl = "private" and block_public_acls = true / block_public_policy = true.',
                )
            )

    # ENC-001: Unencrypted RDS / EBS / storage volume
    for idx, line in enumerate(lines, start=1):
        if re.search(r"\b(?:storage_encrypted|encrypted)\s*=\s*false\b", line):
            ev = line.strip()
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("ENC-001", rel_path, ev),
                    rule_id="ENC-001",
                    title="Storage / Database Encryption Disabled",
                    severity="HIGH",
                    iso27001_control="ISO A.8.24 (Cryptography)",
                    environment=env,
                    file_path=rel_path,
                    line_number=idx,
                    evidence=ev,
                    remediation="Enable storage_encrypted = true / encrypted = true with a KMS CMK.",
                )
            )

    # SEC-001: Hardcoded credential / password / API token literal in .tf
    secret_re = re.compile(
        r'\b(?:db_password|api_token|secret_key|access_key)\s*=\s*"(?!var\.|\$\{)([^"]{6,})"',
        re.IGNORECASE,
    )
    for idx, line in enumerate(lines, start=1):
        m = secret_re.search(line)
        if m:
            key_name = line.split("=")[0].strip()
            ev = f"Hardcoded literal assigned to '{key_name}' (redacted)"
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("SEC-001", rel_path, key_name),
                    rule_id="SEC-001",
                    title="Hardcoded Secret in Terraform Configuration",
                    severity="CRITICAL",
                    iso27001_control="ISO A.8.12 (Data Leakage)",
                    environment=env,
                    file_path=rel_path,
                    line_number=idx,
                    evidence=ev,
                    remediation="Inject secrets via AWS Secrets Manager / Azure Key Vault or sensitive TF variables.",
                )
            )

    # LOG-001: Audit logging disabled
    for idx, line in enumerate(lines, start=1):
        if re.search(r"\benable_logging\s*=\s*false\b", line):
            ev = line.strip()
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("LOG-001", rel_path, ev),
                    rule_id="LOG-001",
                    title="Cloud Audit Logging Disabled",
                    severity="MEDIUM",
                    iso27001_control="ISO A.8.15 (Logging)",
                    environment=env,
                    file_path=rel_path,
                    line_number=idx,
                    evidence=ev,
                    remediation="Set enable_logging = true and ship immutable logs to a dedicated audit bucket.",
                )
            )

    # TLS-001: Weak TLS version or unencrypted HTTP listener
    for idx, line in enumerate(lines, start=1):
        if re.search(r'ssl_policy\s*=\s*"[^"]*(?:TLS-1-0|TLSv1\.0)[^"]*"', line) or re.search(
            r'protocol\s*=\s*"HTTP"', line
        ):
            ev = line.strip()
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("TLS-001", rel_path, ev),
                    rule_id="TLS-001",
                    title="Insecure Transport Protocol / Legacy TLS",
                    severity="HIGH",
                    iso27001_control="ISO A.8.24 (Cryptography)",
                    environment=env,
                    file_path=rel_path,
                    line_number=idx,
                    evidence=ev,
                    remediation='Enforce HTTPS with TLS 1.2+ (e.g., "ELBSecurityPolicy-TLS13-1-2-2021-06").',
                )
            )

    # BKP-001: Automated backup retention set to 0
    for idx, line in enumerate(lines, start=1):
        if re.search(r"\bbackup_retention_period\s*=\s*0\b", line):
            ev = line.strip()
            findings.append(
                AuditFinding(
                    fingerprint=_fingerprint("BKP-001", rel_path, ev),
                    rule_id="BKP-001",
                    title="Database Automated Backups Disabled",
                    severity="MEDIUM",
                    iso27001_control="ISO A.8.13 (Backup)",
                    environment=env,
                    file_path=rel_path,
                    line_number=idx,
                    evidence=ev,
                    remediation="Set backup_retention_period >= 7 (30 days recommended for Tier-1 production DBs).",
                )
            )

    return findings
