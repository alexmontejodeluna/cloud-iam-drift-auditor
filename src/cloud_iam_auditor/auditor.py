"""Directory scanner, risk aggregator, and PR security drift comparison engine."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from .rules import scan_iam_json, scan_terraform_hcl
from .schemas import SEVERITY_WEIGHTS, AuditFinding, AuditReport, DriftComparison


def audit_directory(target_dir: Path) -> AuditReport:
    """Recursively scan all Terraform (.tf) and IAM JSON (.json) files in a directory."""
    findings: list[AuditFinding] = []
    files = sorted(
        p for p in target_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".tf", ".json")
    )

    for path in files:
        rel_path = path.relative_to(target_dir).as_posix()
        if path.suffix.lower() == ".json":
            findings.extend(scan_iam_json(path, rel_path))
        else:
            findings.extend(scan_terraform_hcl(path, rel_path))

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda f: (sev_order[f.severity], f.environment, f.file_path, f.line_number))

    by_sev = dict(Counter(f.severity for f in findings))
    by_iso = dict(Counter(f.iso27001_control for f in findings))
    by_env = dict(Counter(f.environment for f in findings))
    by_rule = dict(Counter(f.rule_id for f in findings))
    risk_score = sum(SEVERITY_WEIGHTS[f.severity] for f in findings)

    return AuditReport(
        target_dir=str(target_dir),
        files_scanned=len(files),
        total_findings=len(findings),
        risk_score=risk_score,
        by_severity=by_sev,
        by_iso_control=by_iso,
        by_environment=by_env,
        by_rule=by_rule,
        findings=findings,
    )


def compare_drift(baseline: AuditReport, pr_report: AuditReport) -> DriftComparison:
    """Compare baseline IaC vs PR branch to isolate newly introduced security regressions."""
    base_map = {f.fingerprint: f for f in baseline.findings}
    pr_map = {f.fingerprint: f for f in pr_report.findings}

    new_findings = [f for fp, f in pr_map.items() if fp not in base_map]
    resolved = [f for fp, f in base_map.items() if fp not in pr_map]
    unchanged = [fp for fp in pr_map if fp in base_map]

    new_crit_high = [f for f in new_findings if f.severity in ("CRITICAL", "HIGH")]
    if new_crit_high:
        verdict = "FAIL"
        reason = (
            f"Blocked merge: {len(new_crit_high)} new CRITICAL/HIGH ISO 27001 security "
            f"regressions introduced (risk delta: +{pr_report.risk_score - baseline.risk_score})."
        )
    else:
        verdict = "PASS"
        reason = "No new CRITICAL or HIGH security regressions introduced by this PR."

    return DriftComparison(
        baseline_findings=baseline.total_findings,
        pr_findings=pr_report.total_findings,
        new_regressions=len(new_findings),
        resolved_findings=len(resolved),
        unchanged_findings=len(unchanged),
        baseline_risk_score=baseline.risk_score,
        pr_risk_score=pr_report.risk_score,
        risk_delta=pr_report.risk_score - baseline.risk_score,
        ci_gate_verdict=verdict,
        ci_gate_reason=reason,
        new_findings=new_findings,
        resolved=resolved,
    )
