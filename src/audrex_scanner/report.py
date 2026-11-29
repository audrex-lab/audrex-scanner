"""Render scan results as text, JSON, SARIF 2.1.0 or Markdown."""
from __future__ import annotations

import json
from typing import Any, Dict, List

from . import __version__
from .catalogue import nis2_ref
from .models import Finding, Severity
from .rules import all_rules
from .scanner import ScanResult

REPO_URL = "https://github.com/melih-inweb/audrex-scanner"

_COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_RESET = "\033[0m"


def _where(f: Finding) -> str:
    return f"{f.path}:{f.line}" if f.line else f.path


def _mapping(f: Finding) -> str:
    nis2 = ", ".join(nis2_ref(m) for m in f.rule.nis2)
    iso = ", ".join(f.rule.iso27001)
    return f"NIS2 {nis2} · ISO 27001 {iso}"


def text(result: ScanResult, findings: List[Finding], color: bool = False) -> str:
    lines: List[str] = []
    for f in findings:
        sev = f.effective_severity
        tag = f"{sev.label.upper():8}"
        if color:
            tag = f"{_COLORS[sev]}{tag}{_RESET}"
        lines.append(f"{tag} {f.rule.id}  {f.rule.title}")
        lines.append(f"         {_where(f)}  {f.message}")
        lines.append(f"         {_mapping(f)}")
        if f.fix:
            lines.append(f"         fix: {f.fix.description} → {f.fix.path}")
        lines.append("")
    counts = result.counts()
    summary = ", ".join(f"{n} {label}" for label, n in counts.items() if n)
    scope = "tracked files" if result.tracked_only else "files"
    lines.append(f"Scanned {result.files_scanned} {scope} in {result.root}")
    lines.append(f"Findings: {summary}" if summary else "No findings.")
    for err in result.parse_errors:
        lines.append(f"warning: could not parse {err}")
    return "\n".join(lines) + "\n"


def as_json(result: ScanResult, findings: List[Finding]) -> str:
    return json.dumps(
        {
            "tool": {"name": "audrex-scanner", "version": __version__},
            "root": result.root,
            "files_scanned": result.files_scanned,
            "tracked_only": result.tracked_only,
            "summary": result.counts(),
            "findings": [f.to_dict() for f in findings],
            "parse_errors": result.parse_errors,
        },
        indent=2,
    ) + "\n"


_SARIF_LEVEL = {
    Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
    Severity.LOW: "note", Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0", Severity.INFO: "0.0",
}


def sarif(result: ScanResult, findings: List[Finding]) -> str:
    rules: List[Dict[str, Any]] = []
    for r in all_rules():
        tags = ["security", "compliance"] + [f"NIS2 {nis2_ref(m)}" for m in r.nis2] + [f"ISO27001 {c}" for c in r.iso27001]
        rules.append({
            "id": r.id,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.description},
            "help": {
                "text": r.remediation,
                "markdown": f"**Fix:** {r.remediation}\n\n**Maps to:** "
                            + ", ".join(tags[2:]),
            },
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
            "properties": {"tags": tags, "security-severity": _SECURITY_SEVERITY[r.severity]},
        })
    results: List[Dict[str, Any]] = []
    for f in findings:
        location: Dict[str, Any] = {"artifactLocation": {"uri": f.path}}
        if f.line:
            location["region"] = {"startLine": f.line}
        results.append({
            "ruleId": f.rule.id,
            "level": _SARIF_LEVEL[f.effective_severity],
            "message": {"text": f"{f.message} ({_mapping(f)})"},
            "locations": [{"physicalLocation": location}],
            "properties": {"security-severity": _SECURITY_SEVERITY[f.effective_severity]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "audrex-scanner", "version": __version__, "informationUri": REPO_URL, "rules": rules,
            }},
            "results": results,
        }],
    }
    return json.dumps(doc, indent=2) + "\n"


def markdown(result: ScanResult, findings: List[Finding]) -> str:
    counts = result.counts()
    out = ["## audrex-scanner: NIS2 & ISO 27001 findings", ""]
    if not findings:
        out.append("No findings.")
        return "\n".join(out) + "\n"
    out.append(" · ".join(f"**{n}** {label}" for label, n in counts.items() if n))
    out += ["", "| Severity | Rule | Location | Finding | NIS2 | ISO 27001 |", "|---|---|---|---|---|---|"]
    for f in findings:
        nis2 = ", ".join(nis2_ref(m) for m in f.rule.nis2)
        out.append(
            f"| {f.effective_severity.label} | `{f.rule.id}` | `{_where(f)}` | {f.message} | {nis2} | "
            f"{', '.join(f.rule.iso27001)} |"
        )
    return "\n".join(out) + "\n"


RENDERERS = {"text": text, "json": as_json, "sarif": sarif, "markdown": markdown}
