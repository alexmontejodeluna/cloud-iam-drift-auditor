"""Deterministic synthetic Terraform (.tf) and IAM (.json) baseline vs PR drift fixtures."""

from __future__ import annotations

from pathlib import Path


BASELINE_FILES: dict[str, str] = {
    "prod/iam_app_role.json": """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AppReadOnlyS3",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:ListBucket"],
      "Resource": ["arn:aws:s3:::acme-prod-analytics", "arn:aws:s3:::acme-prod-analytics/*"]
    },
    {
      "Sid": "SecurityAdminWithMFA",
      "Effect": "Allow",
      "Action": ["iam:ListRoles", "kms:DescribeKey"],
      "Resource": ["arn:aws:iam::111122223333:role/audit-*"],
      "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    }
  ]
}
""",
    "prod/main.tf": """resource "aws_s3_bucket" "prod_analytics" {
  bucket = "acme-prod-analytics"
  acl    = "private"
}

resource "aws_s3_bucket_public_access_block" "prod_analytics" {
  bucket            = aws_s3_bucket.prod_analytics.id
  block_public_acls = true
}

resource "aws_db_instance" "erp_core" {
  identifier              = "erp-core-prod"
  storage_encrypted       = true
  backup_retention_period = 30
  db_password             = var.erp_db_password
}

resource "aws_lb_listener" "api_https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

resource "aws_security_group" "bastion" {
  name = "prod-bastion-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }
}
""",
    "data-lake/iam_etl.json": """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EtlScopedWrite",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject"],
      "Resource": ["arn:aws:s3:::acme-datalake-silver/*"]
    }
  ]
}
""",
    "data-lake/storage.tf": """resource "aws_s3_bucket" "datalake_silver" {
  bucket            = "acme-datalake-silver"
  acl               = "private"
  block_public_acls = true
}

resource "aws_ebs_volume" "etl_worker" {
  size      = 200
  encrypted = true
}
""",
    "staging/main.tf": """resource "aws_cloudtrail" "staging_trail" {
  name           = "staging-audit-trail"
  enable_logging = false
}

resource "aws_db_instance" "staging_db" {
  identifier              = "staging-app-db"
  storage_encrypted       = true
  backup_retention_period = 0
}
""",
}

PR_DRIFT_FILES: dict[str, str] = {
    # Prod PR introduces wildcard admin without MFA, public SSH, hardcoded dummy secret, and legacy TLS
    "prod/iam_app_role.json": """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EmergencyHotfixAdmin",
      "Effect": "Allow",
      "Action": ["*"],
      "Resource": ["*"]
    },
    {
      "Sid": "PassRoleWildcard",
      "Effect": "Allow",
      "Action": ["iam:PassRole"],
      "Resource": ["*"]
    }
  ]
}
""",
    "prod/main.tf": """resource "aws_s3_bucket" "prod_analytics" {
  bucket = "acme-prod-analytics"
  acl    = "private"
}

resource "aws_db_instance" "erp_core" {
  identifier              = "erp-core-prod"
  storage_encrypted       = false
  backup_retention_period = 30
  db_password             = "DEMO_PLACEHOLDER_VALUE_NOT_REAL"
}

resource "aws_lb_listener" "api_https" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS-1-0-2015-04"
}

resource "aws_security_group" "bastion" {
  name = "prod-bastion-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
    # Data-lake PR exposes bucket publicly and disables EBS encryption
    "data-lake/iam_etl.json": """{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "EtlAssumeAnyRole",
      "Effect": "Allow",
      "Action": ["sts:AssumeRole"],
      "Resource": ["arn:aws:iam::111122223333:role/etl-runner"]
    }
  ]
}
""",
    "data-lake/storage.tf": """resource "aws_s3_bucket" "datalake_silver" {
  bucket            = "acme-datalake-silver"
  acl               = "public-read"
  block_public_acls = false
}

resource "aws_ebs_volume" "etl_worker" {
  size      = 200
  encrypted = false
}
""",
    # Staging keeps pre-existing debt (enable_logging = false, backup_retention_period = 0)
    "staging/main.tf": BASELINE_FILES["staging/main.tf"],
}


def write_example_stacks(examples_root: Path) -> tuple[Path, Path]:
    """Write deterministic baseline and PR-drift IaC stacks for reproducible demos."""
    base_dir = examples_root / "iac_baseline"
    pr_dir = examples_root / "iac_pr_drift"

    for rel, content in BASELINE_FILES.items():
        p = base_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    for rel, content in PR_DRIFT_FILES.items():
        p = pr_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")

    return base_dir, pr_dir
