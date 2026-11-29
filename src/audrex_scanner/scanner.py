"""Run all checks against a directory."""
from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .checks import repo, secrets, terraform
from .files import SKIP_DIRS, list_files
from .models import Finding, Severity


@dataclass
class ScanResult:
    root: str
    findings: List[Finding]
    files_scanned: int
    tracked_only: bool
    parse_errors: List[str] = field(default_factory=list)

    def counts(self) -> Dict[str, int]:
        counts = {s.label: 0 for s in sorted(Severity, reverse=True)}
        for f in self.findings:
            counts[f.effective_severity.label] += 1
        return counts

    def at_least(self, severity: Severity) -> List[Finding]:
        return [f for f in self.findings if f.effective_severity >= severity]


def _walk(root: Path) -> List[str]:
    found: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        found += [(Path(dirpath) / n).relative_to(root).as_posix() for n in filenames]
    return sorted(found)


def scan(
    path: str = ".",
    *,
    repo_checks: Optional[bool] = None,
    secret_checks: bool = True,
    all_files: bool = False,
    exclude: Sequence[str] = (),
    ignore_rules: Iterable[str] = (),
) -> ScanResult:
    """Scan a directory.

    repo_checks: None means "only if the directory looks like a repository root".
    all_files: scan untracked files too (by default only git-tracked files are scanned in a repo).
    """
    root = Path(path).resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"{path} is not a directory")

    if all_files:
        files, tracked = _walk(root), False
    else:
        files, tracked = list_files(root)
    if exclude:
        files = [f for f in files if not any(fnmatch.fnmatch(f, pat) for pat in exclude)]

    findings, errors = terraform.run(root, files)
    if repo_checks is None:
        repo_checks = (root / ".git").exists() or any(f.startswith(".github/") for f in files)
    if repo_checks:
        findings += repo.run(root, files)
    if secret_checks:
        findings += secrets.run(root, files, tracked)

    ignored = {r.upper() for r in ignore_rules}
    findings = [f for f in findings if f.rule.id not in ignored]
    findings.sort(key=lambda f: (-int(f.effective_severity), f.rule.id, f.path, f.line or 0))
    return ScanResult(str(root), findings, len(files), tracked, errors)


def write_fixes(result: ScanResult, out_dir: Optional[str] = None) -> List[Tuple[str, str]]:
    """Write suggested fix files. Existing files are never overwritten.

    With out_dir, fixes are written under that directory (mirroring their target paths) for review.
    Without it, they are created in place inside the scanned directory.
    Returns (path, "written" | "exists" | "duplicate") for each fix.
    """
    base = Path(out_dir).resolve() if out_dir else Path(result.root)
    done: Dict[str, str] = {}
    report: List[Tuple[str, str]] = []
    for finding in result.findings:
        fix = finding.fix
        if fix is None:
            continue
        if fix.path in done:
            continue
        target = (base / fix.path).resolve()
        if base not in target.parents and target != base:
            raise ValueError(f"refusing to write outside {base}: {fix.path}")
        if target.exists():
            status = "exists"
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(fix.content, encoding="utf-8")
            status = "written"
        done[fix.path] = status
        report.append((str(target), status))
    return report
