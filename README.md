# Cloud IAM & Terraform Drift Auditor

**Static Terraform HCL and AWS/Azure IAM JSON Policy-as-Code security auditor with PR drift isolation, ISO/IEC 27001:2022 Annex A mapping, concrete remediation guidance, and a fail-fast CI merge gate.**

`terraform validate` only checks syntax—not security. A single hurried pull request can pass syntax checks cleanly while introducing `Action: "*"` / `Resource: "*"` admin wildcards, public S3 storage buckets, `0.0.0.0/0` SSH exposure, unencrypted databases, legacy TLS 1.0, or hardcoded credentials. **Cloud IAM & Terraform Drift Auditor** scans `.tf` and IAM `.json` stacks against **10 deterministic Policy-as-Code rules**, diffs a PR branch against `main` to separate pre-existing debt from newly introduced regressions, maps every violation to **ISO/IEC 27001:2022 Annex A**, and exits non-zero (`--fail-on-regression`) to block unsafe merges before deployment.

![Cloud IAM & Terraform Drift Auditor Overview](assets/iam_drift_overview.png)

---

## Quickstart (Run Locally in 30 Seconds)

```bash
git clone https://github.com/alexmontejodeluna/cloud-iam-drift-auditor.git
cd cloud-iam-drift-auditor

python -m venv .venv
# Windows (PowerShell): .venv\Scripts\Activate.ps1
# macOS / Linux:        source .venv/bin/activate

pip install -e ".[dev]"

# 1. Run the baseline vs. PR drift audit demo and regenerate the 4-panel chart
python -m cloud_iam_auditor.cli demo

# 2. Enforce the CI merge gate (returns exit code 1 when new CRITICAL/HIGH drift is detected)
python -m cloud_iam_auditor.cli diff --baseline examples/iac_baseline --pr examples/iac_pr_drift --fail-on-regression

# 3. Run the automated Policy-as-Code test suite
python -m pytest -v
```

---

## Verified PR Security Drift Audit Results (`examples/iac_baseline` → `examples/iac_pr_drift`)

| Metric | Baseline Branch | PR Branch (With Drift) | PR Delta |
| :--- | :---: | :---: | :---: |
| **Files Scanned (`.tf` + `.json`)** | 5 | 5 | — |
| **CRITICAL Violations** | 0 | **5** | **+5** |
| **HIGH Violations** | 0 | **7** | **+7** |
| **MEDIUM Violations (Pre-existing Staging Debt)** | 2 | 2 | 0 |
| **Weighted Risk Score** | 14 | **244** | **+230** |
| **CI Merge Gate Verdict** | `PASS` | **`FAIL`** | **12 new regressions blocked** |

### Policy-as-Code Ruleset & ISO/IEC 27001:2022 Mapping

| Rule ID | Severity | ISO 27001 Control | What It Catches |
| :--- | :---: | :--- | :--- |
| `IAM-001` | `CRITICAL` | A.8.2 (Privileged Access) | Wildcard `Action: "*"` on `Resource: "*"` admin policies |
| `IAM-002` | `HIGH` | A.8.5 (Secure Authentication) | Privileged IAM/STS/KMS statements missing `aws:MultiFactorAuthPresent` |
| `IAM-003` | `HIGH` | A.8.2 (Privileged Access) | Unrestricted `iam:PassRole` on wildcard `*` resource |
| `NET-001` | `CRITICAL` | A.8.20 (Network Security) | Security group ingress exposing SSH (`22`) or RDP (`3389`) to `0.0.0.0/0` |
| `STG-001` | `CRITICAL` | A.8.12 (Data Leakage) | Public storage ACL (`public-read`) or `block_public_acls = false` |
| `SEC-001` | `CRITICAL` | A.8.12 (Data Leakage) | Hardcoded password/secret/token literal in `.tf` files (auto-redacted in output) |
| `ENC-001` | `HIGH` | A.8.24 (Cryptography) | Unencrypted RDS/EBS storage (`storage_encrypted = false` / `encrypted = false`) |
| `TLS-001` | `HIGH` | A.8.24 (Cryptography) | Legacy `TLS-1-0` SSL policy or plaintext `HTTP` listener |
| `LOG-001` | `MEDIUM` | A.8.15 (Logging) | CloudTrail / audit logging disabled (`enable_logging = false`) |
| `BKP-001` | `MEDIUM` | A.8.13 (Backup) | Database automated backups disabled (`backup_retention_period = 0`) |

---

## Key Security Engineering Decisions

1. **Diff-aware drift gating (`compare_drift`):** Rather than blocking every PR on legacy staging debt (`2` unchanged medium findings), findings are fingerprinted (`SHA-1(rule_id | path | evidence)`) so CI fails strictly on **newly introduced CRITICAL/HIGH regressions**.
2. **Safe secret redaction:** When `SEC-001` catches a hardcoded literal inside `.tf` files, the report logs only the variable name and line number—never echoing the secret value into CI logs.
3. **Zero external binaries required:** Pure Python + Pydantic v2 runs in **~110 ms** inside any CI runner without needing cloud credentials or live AWS/Azure API access.

---

## Project Structure

```text
cloud-iam-drift-auditor/
├── assets/
│   └── iam_drift_overview.png       # 4-panel verified PR drift & ISO 27001 dashboard
├── examples/
│   ├── iac_baseline/                # Hardened prod + data-lake + staging IaC baseline
│   └── iac_pr_drift/                # Simulated PR introducing 12 CRITICAL/HIGH regressions
├── src/cloud_iam_auditor/
│   ├── rules.py                     # 10 Policy-as-Code rules mapped to ISO 27001 Annex A
│   ├── auditor.py                   # Recursive scanner, fingerprinting & PR drift comparator
│   ├── schemas.py                   # Pydantic v2 findings, reports & CI verdict models
│   ├── fixtures.py                  # Deterministic baseline & PR-drift IaC generator
│   ├── plotting.py                  # 4-panel Matplotlib executive drift dashboard
│   └── cli.py                       # `demo` and `diff --fail-on-regression` CLI
└── tests/
    └── test_auditor.py              # Baseline, drift isolation & CI gate tests
```

## Author

**Alejandro Montejo de Luna**

## License

MIT — see [LICENSE](LICENSE).
