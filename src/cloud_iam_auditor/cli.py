"""CLI for auditing Terraform/IAM folders, computing PR drift, and enforcing CI merge gates."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .auditor import audit_directory, compare_drift
from .fixtures import write_example_stacks
from .plotting import render_drift_dashboard


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="cloud-iam-audit",
        description="Static Terraform & IAM JSON Policy-as-Code auditor and PR drift CI gate",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_demo = sub.add_parser("demo", help="Generate synthetic baseline vs PR stacks, run drift audit, and render chart")
    p_demo.add_argument("--examples-dir", type=Path, default=Path("examples"))
    p_demo.add_argument("--output-dir", type=Path, default=Path("outputs"))
    p_demo.add_argument("--chart-path", type=Path, default=Path("assets/iam_drift_overview.png"))

    p_diff = sub.add_parser("diff", help="Compare baseline IaC directory against PR branch directory")
    p_diff.add_argument("--baseline", type=Path, required=True)
    p_diff.add_argument("--pr", type=Path, required=True)
    p_diff.add_argument("--fail-on-regression", action="store_true")

    args = parser.parse_args()
    if args.command == "demo":
        base_dir, pr_dir = write_example_stacks(args.examples_dir)
        base_rep = audit_directory(base_dir)
        pr_rep = audit_directory(pr_dir)
        drift = compare_drift(base_rep, pr_rep)

        args.output_dir.mkdir(parents=True, exist_ok=True)
        render_drift_dashboard(base_rep, pr_rep, drift, output_path=args.chart_path)

        payload = {
            "baseline": base_rep.model_dump(exclude={"findings"}),
            "pr_branch": pr_rep.model_dump(exclude={"findings"}),
            "drift_comparison": drift.model_dump(),
            "chart": str(args.chart_path),
        }
        (args.output_dir / "drift_audit_report.json").write_text(
            json.dumps(payload, indent=2), encoding="utf-8"
        )
        print(json.dumps(payload, indent=2))
    elif args.command == "diff":
        base_rep = audit_directory(args.baseline)
        pr_rep = audit_directory(args.pr)
        drift = compare_drift(base_rep, pr_rep)
        print(json.dumps(drift.model_dump(), indent=2))
        if args.fail_on_regression and drift.ci_gate_verdict == "FAIL":
            sys.exit(1)


if __name__ == "__main__":
    main()
