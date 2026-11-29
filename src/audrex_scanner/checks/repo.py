"""Repository-level checks: dependency updates, disclosure policy, code owners, GitHub Actions."""
from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List

import yaml

from .. import fixes
from ..files import read_text
from ..models import Finding
from ..rules import get_rule

SHA = re.compile(r"^[0-9a-f]{40}$")
TRUSTED_OWNERS = {"actions", "github"}


def run(root: Path, files: List[str]) -> List[Finding]:
    findings: List[Finding] = []
    names = set(files)

    if not ({".github/dependabot.yml", ".github/dependabot.yaml", "renovate.json", ".renovaterc",
             ".renovaterc.json", ".github/renovate.json", "renovate.json5"} & names):
        findings.append(Finding(
            get_rule("AUDX-REPO-001"), ".github/dependabot.yml", "No Dependabot or Renovate configuration found.",
            fix=fixes.dependabot(files),
        ))
    if not ({"SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"} & names):
        findings.append(Finding(
            get_rule("AUDX-REPO-002"), "SECURITY.md", "No SECURITY.md found.", fix=fixes.security_md(),
        ))
    if not ({"CODEOWNERS", ".github/CODEOWNERS", "docs/CODEOWNERS"} & names):
        findings.append(Finding(
            get_rule("AUDX-REPO-003"), ".github/CODEOWNERS", "No CODEOWNERS file found.",
            fix=fixes.codeowners(files),
        ))

    for rel in files:
        p = PurePosixPath(rel)
        if str(p.parent) == ".github/workflows" and p.suffix in (".yml", ".yaml"):
            findings += _workflow(root, rel)
    return findings


def _line_of(text: str, needle: str) -> int:
    idx = text.find(needle)
    return text.count("\n", 0, idx) + 1 if idx >= 0 else 1


def _triggers(doc: Dict[Any, Any]) -> List[str]:
    on = doc.get("on", doc.get(True))  # PyYAML reads the bare key `on` as boolean True
    if isinstance(on, str):
        return [on]
    if isinstance(on, list):
        return [str(t) for t in on]
    if isinstance(on, dict):
        return [str(t) for t in on]
    return []


def _workflow(root: Path, rel: str) -> List[Finding]:
    text = read_text(root / rel)
    if text is None:
        return []
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict):
        return []
    out: List[Finding] = []
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}

    steps: List[Dict[str, Any]] = []
    for job in jobs.values():
        if isinstance(job, dict):
            steps += [s for s in job.get("steps", []) or [] if isinstance(s, dict)]
            if isinstance(job.get("uses"), str):  # reusable workflow call
                steps.append({"uses": job["uses"]})

    # AUDX-REPO-004: third-party actions pinned by tag or branch
    for step in steps:
        uses = step.get("uses")
        if not isinstance(uses, str) or uses.startswith(("./", "docker://")) or "@" not in uses:
            continue
        target, ref = uses.rsplit("@", 1)
        owner = target.split("/", 1)[0].lower()
        if owner in TRUSTED_OWNERS or SHA.match(ref):
            continue
        out.append(Finding(
            get_rule("AUDX-REPO-004"), rel, f"{uses} is pinned to '{ref}', not a commit SHA.",
            line=_line_of(text, uses), resource=target,
        ))

    # AUDX-REPO-005: pull_request_target + checkout of the PR head
    if "pull_request_target" in _triggers(doc):
        for step in steps:
            uses = str(step.get("uses", ""))
            ref = str((step.get("with") or {}).get("ref", ""))
            if uses.startswith("actions/checkout") and re.search(
                r"github\.event\.pull_request\.head|github\.head_ref", ref
            ):
                out.append(Finding(
                    get_rule("AUDX-REPO-005"), rel,
                    "Workflow runs on pull_request_target and checks out the pull request head.",
                    line=_line_of(text, ref),
                ))
                break

    # AUDX-REPO-006: no permissions declared at workflow or job level
    if "permissions" not in doc and jobs and not all(
        isinstance(j, dict) and "permissions" in j for j in jobs.values()
    ):
        out.append(Finding(
            get_rule("AUDX-REPO-006"), rel, "Workflow does not restrict GITHUB_TOKEN permissions.", line=1,
        ))
    return out
