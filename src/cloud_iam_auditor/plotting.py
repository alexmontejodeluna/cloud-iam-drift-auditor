"""Publication-grade 4-panel Policy-as-Code & PR security drift visual."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import numpy as np

from .schemas import SEVERITY_WEIGHTS, AuditReport, DriftComparison


def render_drift_dashboard(
    baseline: AuditReport,
    pr_report: AuditReport,
    drift: DriftComparison,
    output_path: Path,
) -> Path:
    fig, axes = plt.subplots(2, 2, figsize=(13.8, 8.5), dpi=180)
    fig.patch.set_facecolor("#FFFFFF")

    # Panel 1 (Top-Left): Baseline vs PR Branch Findings by Severity
    ax1 = axes[0, 0]
    ax1.set_facecolor("#F8FAFC")
    sevs = ["CRITICAL", "HIGH", "MEDIUM"]
    base_counts = [baseline.by_severity.get(s, 0) for s in sevs]
    pr_counts = [pr_report.by_severity.get(s, 0) for s in sevs]
    x = np.arange(len(sevs))
    w = 0.34

    b1 = ax1.bar(x - w / 2, base_counts, w, label=f"Baseline Branch (n={baseline.total_findings})", color="#64748B", alpha=0.88)
    b2 = ax1.bar(x + w / 2, pr_counts, w, label=f"PR Branch With Drift (n={pr_report.total_findings})", color="#DC2626", alpha=0.90)
    max_s = max(base_counts + pr_counts + [1])
    for bars in (b1, b2):
        for bar in bars:
            h = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width() / 2, h + 0.15, str(int(h)), ha="center", va="bottom", fontsize=9.0, fontweight="bold", color="#0F172A")

    ax1.set_xticks(x)
    ax1.set_xticklabels(sevs, fontsize=9.0, fontweight="bold", color="#1E293B")
    ax1.set_ylim(0, max_s + 2.2)
    ax1.set_yticks(range(0, max_s + 2))
    ax1.set_ylabel("Policy Violations", fontsize=9.2, color="#334155")
    ax1.set_title(
        "1. PR Security Drift by Severity (Passes `terraform validate`)",
        fontsize=10.5,
        fontweight="bold",
        color="#0F172A",
        loc="left",
        pad=8,
    )
    ax1.grid(True, axis="y", linestyle="--", alpha=0.35, color="#94A3B8")
    ax1.legend(loc="upper right", frameon=True, facecolor="#FFFFFF", fontsize=8.0)

    # Panel 2 (Top-Right): PR Findings Mapped to ISO/IEC 27001:2022 Annex A Controls
    ax2 = axes[0, 1]
    ax2.set_facecolor("#F8FAFC")
    iso_items = sorted(pr_report.by_iso_control.items(), key=lambda kv: (-kv[1], kv[0]))
    iso_labels = [k for k, _ in iso_items]
    iso_vals = [v for _, v in iso_items]
    iy = np.arange(len(iso_labels))

    ibars = ax2.barh(iy, iso_vals, color="#2563EB", alpha=0.88, height=0.58)
    ax2.set_yticks(iy)
    ax2.set_yticklabels(iso_labels, fontsize=8.4, color="#1E293B")
    ax2.invert_yaxis()
    max_i = max(iso_vals or [1])
    ax2.set_xlim(0, max_i + 1.2)
    ax2.set_xticks(range(0, max_i + 2))
    ax2.set_xlabel("Violations Mapped to ISO/IEC 27001:2022", fontsize=9.2, color="#334155")
    for bar, val in zip(ibars, iso_vals):
        ax2.text(val + 0.1, bar.get_y() + bar.get_height() / 2, str(val), va="center", fontsize=8.8, fontweight="bold", color="#0F172A")
    ax2.set_title(
        "2. ISO/IEC 27001:2022 Annex A Control Exposure",
        fontsize=10.5,
        fontweight="bold",
        color="#0F172A",
        loc="left",
        pad=8,
    )
    ax2.grid(True, axis="x", linestyle="--", alpha=0.35, color="#94A3B8")

    # Panel 3 (Bottom-Left): Weighted Risk Exposure Score by Cloud Environment
    ax3 = axes[1, 0]
    ax3.set_facecolor("#F8FAFC")
    envs = ["prod", "data-lake", "staging"]
    base_env_risk = [
        sum(SEVERITY_WEIGHTS[f.severity] for f in baseline.findings if f.environment == e)
        for e in envs
    ]
    pr_env_risk = [
        sum(SEVERITY_WEIGHTS[f.severity] for f in pr_report.findings if f.environment == e)
        for e in envs
    ]
    ex = np.arange(len(envs))
    ew = 0.34

    eb1 = ax3.bar(ex - ew / 2, base_env_risk, ew, label="Baseline Risk Score", color="#0F766E", alpha=0.88)
    eb2 = ax3.bar(ex + ew / 2, pr_env_risk, ew, label="PR Branch Risk Score", color="#D97706", alpha=0.90)
    max_e = max(base_env_risk + pr_env_risk + [10])
    for bars in (eb1, eb2):
        for bar in bars:
            h = bar.get_height()
            ax3.text(bar.get_x() + bar.get_width() / 2, h + max_e * 0.025, str(int(h)), ha="center", va="bottom", fontsize=8.8, fontweight="bold", color="#0F172A")

    ax3.set_xticks(ex)
    ax3.set_xticklabels([e.upper() for e in envs], fontsize=9.0, fontweight="bold", color="#1E293B")
    ax3.set_ylim(0, max_e * 1.28)
    ax3.set_ylabel("Weighted Risk Score", fontsize=9.2, color="#334155")
    ax3.set_title(
        "3. Cloud Environment Risk Explosion (Baseline vs. PR)",
        fontsize=10.5,
        fontweight="bold",
        color="#0F172A",
        loc="left",
        pad=8,
    )
    ax3.grid(True, axis="y", linestyle="--", alpha=0.35, color="#94A3B8")
    ax3.legend(loc="upper right", frameon=True, facecolor="#FFFFFF", fontsize=8.0)

    # Panel 4 (Bottom-Right): Newly Introduced Regressions by Policy Rule
    ax4 = axes[1, 1]
    ax4.set_facecolor("#F8FAFC")
    new_by_rule = Counter(f.rule_id for f in drift.new_findings)
    rule_items = sorted(new_by_rule.items(), key=lambda kv: (-kv[1], kv[0]))
    r_labels = [k for k, _ in rule_items]
    r_vals = [v for _, v in rule_items]
    ry = np.arange(len(r_labels))

    sev_by_rule = {f.rule_id: f.severity for f in drift.new_findings}
    r_colors = ["#DC2626" if sev_by_rule[r] == "CRITICAL" else "#D97706" for r in r_labels]

    rbars = ax4.barh(ry, r_vals, color=r_colors, alpha=0.90, height=0.58)
    ax4.set_yticks(ry)
    ax4.set_yticklabels(r_labels, fontsize=8.6, fontweight="bold", color="#1E293B")
    ax4.invert_yaxis()
    max_r = max(r_vals or [1])
    ax4.set_xlim(0, max_r + 1.2)
    ax4.set_xticks(range(0, max_r + 2))
    ax4.set_xlabel("New Violations Introduced in PR", fontsize=9.2, color="#334155")
    for bar, val, r_id in zip(rbars, r_vals, r_labels):
        ax4.text(val + 0.08, bar.get_y() + bar.get_height() / 2, f"{val} ({sev_by_rule[r_id]})", va="center", fontsize=8.0, fontweight="bold", color="#0F172A")

    ax4.set_title(
        f"4. CI Merge Gate: {drift.ci_gate_verdict} ({drift.new_regressions} New Regressions Blocked)",
        fontsize=10.4,
        fontweight="bold",
        color="#991B1B" if drift.ci_gate_verdict == "FAIL" else "#166534",
        loc="left",
        pad=8,
    )
    ax4.grid(True, axis="x", linestyle="--", alpha=0.35, color="#94A3B8")

    fig.suptitle(
        "Cloud IAM & Terraform Drift Auditor — Policy-as-Code Gate & ISO/IEC 27001 Annex A Mapping",
        fontsize=13.0,
        fontweight="bold",
        color="#0F172A",
        y=0.985,
    )
    fig.text(
        0.5,
        0.946,
        f"Baseline: {baseline.total_findings} findings (risk {baseline.risk_score})  →  "
        f"PR Branch: {pr_report.total_findings} findings (risk {pr_report.risk_score}, +{drift.risk_delta})  |  "
        f"New Critical/High Regressions: {drift.new_regressions}  |  CI Verdict: {drift.ci_gate_verdict}",
        ha="center",
        fontsize=9.1,
        color="#475569",
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    fig.tight_layout(rect=[0.01, 0.01, 0.99, 0.93])
    fig.savefig(output_path, dpi=180, bbox_inches="tight", pad_inches=0.22)
    plt.close(fig)
    return output_path
