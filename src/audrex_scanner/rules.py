"""Rule registry. Every rule is mapped to NIS2 Art. 21(2) measures and ISO 27001:2022 Annex A."""
from __future__ import annotations

from typing import Dict, List

from .models import Rule, Severity

_RULES: List[Rule] = [
    # ── Terraform / AWS ────────────────────────────────────────────────────
    Rule(
        id="AUDX-TF-001",
        title="S3 bucket has no declared server-side encryption",
        severity=Severity.MEDIUM,
        category="terraform",
        description=(
            "The bucket has no server_side_encryption_configuration. AWS applies SSE-S3 to new "
            "buckets by default since January 2023, but auditors expect encryption to be declared "
            "in code, and sensitive data usually needs a customer-managed KMS key."
        ),
        remediation="Add an aws_s3_bucket_server_side_encryption_configuration resource (aws:kms recommended).",
        nis2=("21.2.h",),
        iso27001=("A.8.24",),
    ),
    Rule(
        id="AUDX-TF-002",
        title="S3 bucket has no public access block",
        severity=Severity.HIGH,
        category="terraform",
        description=(
            "No aws_s3_bucket_public_access_block references this bucket. A public ACL or bucket "
            "policy could expose its contents."
        ),
        remediation="Add an aws_s3_bucket_public_access_block with all four settings set to true.",
        nis2=("21.2.i",),
        iso27001=("A.5.15", "A.8.3"),
    ),
    Rule(
        id="AUDX-TF-003",
        title="Security group allows ingress from the whole internet",
        severity=Severity.HIGH,
        category="terraform",
        description=(
            "An ingress rule accepts traffic from 0.0.0.0/0 or ::/0. Exposing administrative ports "
            "(SSH 22, RDP 3389) or all ports to the internet is a common breach entry point."
        ),
        remediation="Restrict the source CIDR to known ranges, or use a bastion, VPN or SSM Session Manager.",
        nis2=("21.2.e", "21.2.i"),
        iso27001=("A.8.20", "A.8.22"),
    ),
    Rule(
        id="AUDX-TF-004",
        title="EBS volume is not encrypted",
        severity=Severity.HIGH,
        category="terraform",
        description="The block storage volume is created without encryption at rest.",
        remediation="Set encrypted = true (and kms_key_id for a customer-managed key), or enable EBS encryption by default.",
        nis2=("21.2.h",),
        iso27001=("A.8.24",),
    ),
    Rule(
        id="AUDX-TF-005",
        title="RDS storage is not encrypted",
        severity=Severity.HIGH,
        category="terraform",
        description="The database instance or cluster is created without storage encryption.",
        remediation="Set storage_encrypted = true. Existing databases must be migrated via an encrypted snapshot.",
        nis2=("21.2.h",),
        iso27001=("A.8.24",),
    ),
    Rule(
        id="AUDX-TF-006",
        title="RDS database is publicly accessible",
        severity=Severity.CRITICAL,
        category="terraform",
        description="publicly_accessible = true gives the database a public endpoint.",
        remediation="Set publicly_accessible = false and reach the database through private networking.",
        nis2=("21.2.i", "21.2.e"),
        iso27001=("A.8.3", "A.8.20", "A.8.22"),
    ),
    Rule(
        id="AUDX-TF-007",
        title="KMS key rotation is disabled",
        severity=Severity.MEDIUM,
        category="terraform",
        description="Symmetric customer-managed KMS keys should rotate automatically.",
        remediation="Set enable_key_rotation = true on the aws_kms_key.",
        nis2=("21.2.h",),
        iso27001=("A.8.24",),
    ),
    Rule(
        id="AUDX-TF-008",
        title="IAM policy grants all actions on all resources",
        severity=Severity.HIGH,
        category="terraform",
        description='A policy statement allows Action "*" on Resource "*", which is full administrator access.',
        remediation="Replace the wildcard with the specific actions and resources the principal needs.",
        nis2=("21.2.i",),
        iso27001=("A.5.15", "A.5.18", "A.8.2"),
    ),
    Rule(
        id="AUDX-TF-009",
        title="No CloudTrail trail is defined",
        severity=Severity.LOW,
        category="terraform",
        description=(
            "This Terraform defines AWS resources but no aws_cloudtrail. If the trail lives in another "
            "repository (for example an organisation trail), you can ignore this finding."
        ),
        remediation="Define a multi-region aws_cloudtrail with log file validation, or document where it is managed.",
        nis2=("21.2.b",),
        iso27001=("A.8.15", "A.8.16"),
    ),
    Rule(
        id="AUDX-TF-010",
        title="Load balancer listener does not enforce modern TLS",
        severity=Severity.MEDIUM,
        category="terraform",
        description=(
            "The listener serves plain HTTP without redirecting to HTTPS, or uses an outdated SSL "
            "policy that still allows TLS 1.0/1.1."
        ),
        remediation='Redirect HTTP to HTTPS and use ssl_policy "ELBSecurityPolicy-TLS13-1-2-2021-06" or newer.',
        nis2=("21.2.h",),
        iso27001=("A.8.24", "A.5.14"),
    ),
    # ── Repository / GitHub ───────────────────────────────────────────────
    Rule(
        id="AUDX-REPO-001",
        title="No automated dependency updates",
        severity=Severity.MEDIUM,
        category="repository",
        description="No Dependabot or Renovate configuration was found, so vulnerable dependencies may go unpatched.",
        remediation="Add .github/dependabot.yml covering each package ecosystem in the repository.",
        nis2=("21.2.e", "21.2.g"),
        iso27001=("A.8.8",),
    ),
    Rule(
        id="AUDX-REPO-002",
        title="No vulnerability disclosure policy",
        severity=Severity.LOW,
        category="repository",
        description="NIS2 Art. 21(2)(e) explicitly includes vulnerability disclosure. No SECURITY.md was found.",
        remediation="Add SECURITY.md explaining how to report vulnerabilities and what response to expect.",
        nis2=("21.2.e",),
        iso27001=("A.8.8", "A.5.24"),
    ),
    Rule(
        id="AUDX-REPO-003",
        title="No code owners defined",
        severity=Severity.LOW,
        category="repository",
        description="Without CODEOWNERS, changes to sensitive paths (infrastructure, CI, auth) have no mandatory reviewer.",
        remediation="Add .github/CODEOWNERS and require code-owner review in branch protection.",
        nis2=("21.2.e", "21.2.i"),
        iso27001=("A.8.4", "A.8.32"),
    ),
    Rule(
        id="AUDX-REPO-004",
        title="Third-party GitHub Action not pinned to a commit",
        severity=Severity.LOW,
        category="repository",
        description=(
            "A third-party action is referenced by tag or branch. Tags can be moved, so a compromised "
            "upstream can run code in your pipeline with your secrets."
        ),
        remediation="Pin third-party actions to a full 40-character commit SHA and let Dependabot update it.",
        nis2=("21.2.d",),
        iso27001=("A.5.21", "A.8.30"),
    ),
    Rule(
        id="AUDX-REPO-005",
        title="pull_request_target workflow checks out untrusted code",
        severity=Severity.HIGH,
        category="repository",
        description=(
            "The workflow runs on pull_request_target (with repository secrets) and checks out the pull "
            "request head. Code from a fork can then run with write access and secrets."
        ),
        remediation="Use pull_request instead, or never check out or run the PR head in a pull_request_target job.",
        nis2=("21.2.e", "21.2.d"),
        iso27001=("A.8.25", "A.8.31"),
    ),
    Rule(
        id="AUDX-REPO-006",
        title="Workflow token permissions are not restricted",
        severity=Severity.LOW,
        category="repository",
        description="The workflow does not declare permissions, so GITHUB_TOKEN gets the repository default, often write-all.",
        remediation="Add a top-level permissions block (for example contents: read) and grant more per job only where needed.",
        nis2=("21.2.i",),
        iso27001=("A.8.2",),
    ),
    # ── Secrets ───────────────────────────────────────────────────────────
    Rule(
        id="AUDX-SEC-001",
        title="Credential committed to the repository",
        severity=Severity.CRITICAL,
        category="secrets",
        description="A value matching a known credential format is stored in a tracked file.",
        remediation=(
            "Revoke and rotate the credential first, then remove it from the code and load it from a "
            "secret manager. Removing it from git history alone is not enough."
        ),
        nis2=("21.2.h", "21.2.i"),
        iso27001=("A.5.17", "A.8.12"),
    ),
    Rule(
        id="AUDX-SEC-002",
        title="Environment file committed to the repository",
        severity=Severity.HIGH,
        category="secrets",
        description="A .env file is tracked in git. These files usually hold passwords and API keys.",
        remediation="Remove the file from git, add it to .gitignore, rotate its secrets and commit a .env.example instead.",
        nis2=("21.2.i",),
        iso27001=("A.5.17",),
    ),
]

RULES: Dict[str, Rule] = {r.id: r for r in _RULES}


def get_rule(rule_id: str) -> Rule:
    try:
        return RULES[rule_id.upper()]
    except KeyError:
        raise KeyError(f"unknown rule {rule_id!r}") from None


def all_rules() -> List[Rule]:
    return list(_RULES)
