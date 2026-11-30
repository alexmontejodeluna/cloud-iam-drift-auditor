"""Automated pytest suite for all 10 Policy-as-Code rules, PR drift isolation, and CI gate."""

from __future__ import annotations

from pathlib import Path

from cloud_iam_auditor.auditor import audit_directory, compare_drift
from cloud_iam_auditor.fixtures import write_example_stacks


def test_hardened_baseline_has_zero_critical_or_high_findings(tmp_path: Path) -> None:
    base_dir, _ = write_example_stacks(tmp_path)
    report = audit_directory(base_dir)

    assert report.files_scanned == 5
    assert report.by_severity.get("CRITICAL", 0) == 0
    assert report.by_severity.get("HIGH", 0) == 0
    # Only pre-existing staging medium debt (LOG-001, BKP-001)
    assert report.total_findings == 2


def test_pr_drift_catches_all_new_iso27001_regressions_and_fails_ci_gate(tmp_path: Path) -> None:
    base_dir, pr_dir = write_example_stacks(tmp_path)
    base_rep = audit_directory(base_dir)
    pr_rep = audit_directory(pr_dir)
    drift = compare_drift(base_rep, pr_rep)

    assert drift.ci_gate_verdict == "FAIL"
    assert drift.unchanged_findings == 2
    assert drift.new_regressions >= 9
    assert drift.risk_delta > 150

    new_rules = {f.rule_id for f in drift.new_findings}
    expected_rules = {"IAM-001", "IAM-002", "IAM-003", "NET-001", "STG-001", "ENC-001", "SEC-001", "TLS-001"}
    assert expected_rules.issubset(new_rules)


def test_clean_pr_without_new_regressions_passes_ci_gate(tmp_path: Path) -> None:
    base_dir, _ = write_example_stacks(tmp_path)
    base_rep = audit_directory(base_dir)
    drift = compare_drift(base_rep, base_rep)

    assert drift.ci_gate_verdict == "PASS"
    assert drift.new_regressions == 0
    assert drift.risk_delta == 0
