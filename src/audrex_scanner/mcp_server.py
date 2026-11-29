"""MCP server exposing the scanner and catalogue to AI assistants.

Everything runs locally: no network calls, no telemetry, no account. Install with
`pip install "audrex-scanner[mcp]"` (Python 3.10+) and run `audrex-scanner-mcp` over stdio.
"""
from __future__ import annotations

import sys
from typing import Any, Dict, List, Optional


def _server():
    try:  # mcp 2.x
        from mcp.server.mcpserver import MCPServer as Server
    except ImportError:
        try:  # mcp 1.x
            from mcp.server.fastmcp import FastMCP as Server
        except ImportError:  # pragma: no cover - optional dependency
            print('The MCP server needs the optional extra: pip install "audrex-scanner[mcp]"', file=sys.stderr)
            raise SystemExit(2)

    from . import catalogue, fixes
    from .rules import RULES, all_rules
    from .scanner import scan

    mcp = Server("audrex-scanner")

    @mcp.tool()
    def scan_directory(path: str, min_severity: str = "low", include_untracked: bool = False) -> Dict[str, Any]:
        """Scan a local directory (Terraform, GitHub workflows, committed secrets) and return findings
        mapped to NIS2 Art. 21(2) and ISO 27001:2022 Annex A. Secret values are masked."""
        from .models import Severity

        result = scan(path, all_files=include_untracked)
        shown = result.at_least(Severity.parse(min_severity))
        return {
            "root": result.root,
            "files_scanned": result.files_scanned,
            "summary": result.counts(),
            "findings": [f.to_dict() for f in shown],
            "parse_errors": result.parse_errors,
        }

    @mcp.tool()
    def list_rules() -> List[Dict[str, Any]]:
        """List every check with its severity and NIS2 / ISO 27001 mapping."""
        return [r.to_dict() for r in all_rules()]

    @mcp.tool()
    def explain_rule(rule_id: str) -> Dict[str, Any]:
        """Explain a rule (for example AUDX-TF-001), including the controls it maps to."""
        rule = RULES.get(rule_id.upper())
        if rule is None:
            return {"error": f"unknown rule {rule_id}", "known": sorted(RULES)}
        data = rule.to_dict()
        data["nis2_measures"] = [catalogue.nis2_by_id()[m] for m in rule.nis2]
        data["iso27001_controls"] = [catalogue.iso_by_id()[c] for c in rule.iso27001]
        return data

    @mcp.tool()
    def list_nis2_measures() -> List[Dict[str, Any]]:
        """NIS2 Art. 21(2)(a)-(j) with the ISO 27001 Annex A controls each maps to (indicative)."""
        return [catalogue.describe_nis2(m["id"]) for m in catalogue.nis2_measures()]

    @mcp.tool()
    def get_iso_control(control_id: str) -> Dict[str, Any]:
        """Look up an ISO 27001:2022 Annex A control (for example A.8.24) and the NIS2 measures it supports."""
        cid = control_id.upper() if control_id.upper().startswith("A.") else f"A.{control_id}"
        if cid not in catalogue.iso_by_id():
            return {"error": f"unknown control {control_id}"}
        return catalogue.describe_iso(cid)

    @mcp.tool()
    def suggest_fix(rule_id: str, resource: Optional[str] = None, source_path: str = "main.tf") -> Dict[str, Any]:
        """Return the suggested fix file for a rule, e.g. rule AUDX-TF-001 and resource aws_s3_bucket.logs."""
        fix = fixes.for_rule(rule_id, resource, source_path)
        if fix is None:
            rule = RULES.get(rule_id.upper())
            return {"error": "no generated fix for this rule", "remediation": rule.remediation if rule else None}
        return fix.to_dict()

    return mcp


def main() -> None:
    _server().run()


if __name__ == "__main__":
    main()
