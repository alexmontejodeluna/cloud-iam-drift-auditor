"""Pydantic v2 contracts for Policy-as-Code findings, PR drift diffs, and CI gate verdicts."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 7,
    "LOW": 2,
}


class AuditFinding(BaseModel):
    fingerprint: str
    rule_id: str
    title: str
    severity: Severity
    iso27001_control: str
    environment: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str


class AuditReport(BaseModel):
    target_dir: str
    files_scanned: int
    total_findings: int
    risk_score: int
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_iso_control: dict[str, int] = Field(default_factory=dict)
    by_environment: dict[str, int] = Field(default_factory=dict)
    by_rule: dict[str, int] = Field(default_factory=dict)
    findings: list[AuditFinding] = Field(default_factory=list)


class DriftComparison(BaseModel):
    baseline_findings: int
    pr_findings: int
    new_regressions: int
    resolved_findings: int
    unchanged_findings: int
    baseline_risk_score: int
    pr_risk_score: int
    risk_delta: int
    ci_gate_verdict: Literal["PASS", "FAIL"]
    ci_gate_reason: str
    new_findings: list[AuditFinding] = Field(default_factory=list)
    resolved: list[AuditFinding] = Field(default_factory=list)
