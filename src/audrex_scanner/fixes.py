"""Fix suggestions.

Each fix is a new file placed next to the code it fixes. The scanner never edits existing files,
so every change goes through your normal review, and `terraform plan` shows exactly what changes.
"""
from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Iterable, List, Optional

from .models import Fix

HEADER = "# Suggested by audrex-scanner ({rule}). Review before applying.\n"


def _tf_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "_", name)


def _beside(source_path: str, filename: str) -> str:
    parent = PurePosixPath(source_path).parent
    return str(parent / filename) if str(parent) != "." else filename


def s3_encryption(source_path: str, bucket: str) -> Fix:
    n = _tf_name(bucket)
    return Fix(
        path=_beside(source_path, f"audrex_fix_{n}_encryption.tf"),
        description=f"Declare KMS encryption for aws_s3_bucket.{bucket}",
        content=HEADER.format(rule="AUDX-TF-001") + f'''# NIS2 Art. 21(2)(h) · ISO 27001 A.8.24
resource "aws_kms_key" "{n}_s3" {{
  description         = "S3 encryption key for {bucket}"
  enable_key_rotation = true
}}

resource "aws_s3_bucket_server_side_encryption_configuration" "{n}" {{
  bucket = aws_s3_bucket.{bucket}.id

  rule {{
    apply_server_side_encryption_by_default {{
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.{n}_s3.arn
    }}
    bucket_key_enabled = true
  }}
}}
''',
    )


def s3_public_access_block(source_path: str, bucket: str) -> Fix:
    n = _tf_name(bucket)
    return Fix(
        path=_beside(source_path, f"audrex_fix_{n}_public_access_block.tf"),
        description=f"Block public access for aws_s3_bucket.{bucket}",
        content=HEADER.format(rule="AUDX-TF-002") + f'''# NIS2 Art. 21(2)(i) · ISO 27001 A.5.15, A.8.3
resource "aws_s3_bucket_public_access_block" "{n}" {{
  bucket = aws_s3_bucket.{bucket}.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}}
''',
    )


def ebs_encryption_by_default(source_path: str) -> Fix:
    return Fix(
        path=_beside(source_path, "audrex_fix_ebs_encryption_by_default.tf"),
        description="Encrypt all new EBS volumes in this account and region",
        content=HEADER.format(rule="AUDX-TF-004") + '''# NIS2 Art. 21(2)(h) · ISO 27001 A.8.24
# Applies to volumes created after this is enabled. Existing volumes must be
# re-created from an encrypted snapshot. Also set `encrypted = true` on the resource.
resource "aws_ebs_encryption_by_default" "this" {
  enabled = true
}
''',
    )


def cloudtrail(directory: str) -> Fix:
    path = "audrex_fix_cloudtrail.tf" if directory in ("", ".") else f"{directory}/audrex_fix_cloudtrail.tf"
    return Fix(
        path=path,
        description="Add a multi-region CloudTrail trail with log file validation",
        content=HEADER.format(rule="AUDX-TF-009") + '''# NIS2 Art. 21(2)(b) · ISO 27001 A.8.15, A.8.16
# The bucket needs a policy that lets CloudTrail write to it; see
# https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html
resource "aws_s3_bucket" "audit_logs" {
  bucket_prefix = "audit-logs-"
}

resource "aws_s3_bucket_public_access_block" "audit_logs" {
  bucket                  = aws_s3_bucket.audit_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_cloudtrail" "main" {
  name                          = "main"
  s3_bucket_name                = aws_s3_bucket.audit_logs.id
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
}
''',
    )


_ECOSYSTEMS = {
    "package.json": "npm",
    "requirements.txt": "pip",
    "pyproject.toml": "pip",
    "Pipfile": "pip",
    "go.mod": "gomod",
    "Cargo.toml": "cargo",
    "pom.xml": "maven",
    "build.gradle": "gradle",
    "build.gradle.kts": "gradle",
    "Gemfile": "bundler",
    "composer.json": "composer",
    "Dockerfile": "docker",
}


def dependabot(files: Iterable[str]) -> Fix:
    entries: List[tuple] = []
    seen = set()
    files = list(files)
    for f in files:
        p = PurePosixPath(f)
        eco = _ECOSYSTEMS.get(p.name)
        if p.suffix == ".tf":
            eco = "terraform"
        if not eco:
            continue
        directory = "/" + str(p.parent) if str(p.parent) != "." else "/"
        key = (eco, directory)
        if key not in seen:
            seen.add(key)
            entries.append(key)
    if any(f.startswith(".github/workflows/") for f in files):
        entries.append(("github-actions", "/"))
    if not entries:
        entries.append(("github-actions", "/"))
    body = "".join(
        f'  - package-ecosystem: "{eco}"\n    directory: "{d}"\n    schedule:\n      interval: "weekly"\n'
        for eco, d in sorted(entries)
    )
    return Fix(
        path=".github/dependabot.yml",
        description="Weekly Dependabot updates for every detected package ecosystem",
        content=(
            "# Suggested by audrex-scanner (AUDX-REPO-001). NIS2 Art. 21(2)(e) · ISO 27001 A.8.8\n"
            "version: 2\nupdates:\n" + body
        ),
    )


def security_md() -> Fix:
    return Fix(
        path="SECURITY.md",
        description="Vulnerability disclosure policy",
        content='''# Security policy

<!-- Suggested by audrex-scanner (AUDX-REPO-002). NIS2 Art. 21(2)(e) · ISO 27001 A.8.8 -->

## Reporting a vulnerability

Please report security issues privately to **security@example.com** (replace with your address)
or through GitHub's "Report a vulnerability" button. Do not open a public issue.

We acknowledge reports within 3 working days and aim to fix confirmed issues within 30 days.
We will tell you when the issue is fixed and, if you wish, credit you.

## Supported versions

Only the latest release receives security fixes.
''',
    )


def codeowners(files: Iterable[str]) -> Fix:
    sensitive: List[str] = []
    files = list(files)
    if any(f.endswith(".tf") for f in files):
        sensitive.append("*.tf")
    if any(f.startswith(".github/") for f in files):
        sensitive.append("/.github/")
    lines = "".join(f"{p:<20} @your-org/security\n" for p in sensitive)
    return Fix(
        path=".github/CODEOWNERS",
        description="Require security review for infrastructure and CI changes",
        content=(
            "# Suggested by audrex-scanner (AUDX-REPO-003). NIS2 Art. 21(2)(e) · ISO 27001 A.8.4, A.8.32\n"
            "# Replace the team names, then enable \"Require review from Code Owners\" in branch protection.\n"
            "*                    @your-org/maintainers\n" + lines
        ),
    )


def for_rule(rule_id: str, resource: Optional[str] = None, source_path: str = "main.tf") -> Optional[Fix]:
    """Build a fix for a rule outside of a scan (used by the MCP server)."""
    name = (resource or "example").split(".")[-1]
    builders = {
        "AUDX-TF-001": lambda: s3_encryption(source_path, name),
        "AUDX-TF-002": lambda: s3_public_access_block(source_path, name),
        "AUDX-TF-004": lambda: ebs_encryption_by_default(source_path),
        "AUDX-TF-009": lambda: cloudtrail(str(PurePosixPath(source_path).parent)),
        "AUDX-REPO-001": lambda: dependabot([]),
        "AUDX-REPO-002": security_md,
        "AUDX-REPO-003": lambda: codeowners([]),
    }
    build = builders.get(rule_id.upper())
    return build() if build else None
